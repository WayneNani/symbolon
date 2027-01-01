package api_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	validatepb "buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"buf.build/go/protovalidate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	authzv1 "github.com/WayneNani/symbolon/api/gen/symbolon/authz/v1"
	"github.com/WayneNani/symbolon/server/internal/api" // registers every served service
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

const protoRoot = "../../../api/symbolon"

// Methods reachable without a session. Adding one needs security review: each is rate limited per client
// address, and each must reveal nothing that the protocol does not already make public.
var publicAllowlist = map[protoreflect.FullName]string{
	"symbolon.v1.AuthService.CreateAccount":               "needs a single-use invite",
	"symbolon.v1.AuthService.ResolveAccount":              "handle to id, needed before any sign-in (spec/05 §2, §3, §4)",
	"symbolon.v1.AuthService.GetRelyingParty":             "the configured RP ID only, public by design (spec/02 RI-8)",
	"symbolon.v1.AuthService.BeginAuthoritySignIn":        "challenge only, no existence oracle",
	"symbolon.v1.AuthService.FinishAuthoritySignIn":       "sign-in",
	"symbolon.v1.AuthService.BeginWebAuthnLogin":          "assertion options and credential ids (PK-1)",
	"symbolon.v1.AuthService.FinishWebAuthnLogin":         "sign-in",
	"symbolon.v1.AccountService.FetchRecoveryMaterial":    "spec/05 §4 step 2, RC-K3; 10 per account and hour in the database",
	"symbolon.v1.PairingService.CreatePairing":            "the new device has no session (spec/05 §3 step 2); only while a device of the account holds the pairing window open, 8 per window (PR-11)",
	"symbolon.v1.PairingService.TakePairingResponse":      "needs the poll token of the creator",
	"symbolon.v1.MachineService.CreateMachineRequest":     "the machine has no session (spec/05 §10 step 1); only while a device of the account holds the machine window open, 8 per window (MA-7)",
	"symbolon.v1.MachineService.TakeMachineResponse":      "needs the poll token of the creator",
	"symbolon.v1.MachineService.BeginMachineSignIn":       "challenge only, no existence oracle (MA-3)",
	"symbolon.v1.MachineService.FinishMachineSignIn":      "sign-in (SV-9)",
	"symbolon.v1.ShareLinkService.OpenShareLink":          "the recipient has no account (spec/08 §5 SL-11); needs the access secret derived from the link (and password), 10 failures lock the share, own rate limit (SL-15)",
	"symbolon.v1.RequestLinkService.OpenRequestLink":      "the submitter has no account (spec/18 §7 RL-12); needs the access secret derived from the link (and password), 10 failures lock the request, the share-link rate limit (RL-15)",
	"symbolon.v1.RequestLinkService.SubmitRequestLink":    "as OpenRequestLink; at most max_submissions (≤ 10) per request, the last one ends it (RL-12)",
	"symbolon.v1.ShareLinkService.SendShareLinkCode":      "anyone with the link (and password) of a share with email: queues one code for the address the sender sealed, never another (spec/18 MC-5); one per 60 s and 10 per link, 20 per owner and day, 200 queued (MC-8, MC-12); the mailer limits per address (MC-13); only with SYMBOLON_MAIL_CONFIRM=on",
	"symbolon.v1.RequestLinkService.SendRequestLinkCode":  "as SendShareLinkCode for a request with email",
	"symbolon.v1.TransparencyService.GetTreeHead":         "witnesses have no account (spec/20 TL-12): size, root, signed checkpoint and records, no leaf; reveals the number of account-log entries of the instance",
	"symbolon.v1.TransparencyService.GetConsistencyProof": "as GetTreeHead: inner node hashes only, no leaf (TP4)",
	"symbolon.v1.TransparencyService.AddCosignature":      "a witness uploads its record (TL-14, TL-15): only listed co-signers, verified lines of the log key and of every key of the co-signer over a prefix of the tree, a time at most 600 s ahead, the newest per co-signer",
}

// Responses with a repeated field that is bounded without page_size, with the reason.
var boundedLists = map[protoreflect.FullName]string{
	"symbolon.v1.VaultService.GetItemBlobs":               "at most 256 refs per request, 512 KiB",
	"symbolon.v1.AuthService.BeginWebAuthnLogin":          "the account's credentials",
	"symbolon.v1.AccountService.FetchRecoveryMaterial":    "entries are paged by page_size; envelopes: one per recovery authority",
	"symbolon.v1.MachineService.ListMachineRequests":      "the newest 8 open machine requests of the account (a machine window takes at most 8, MA-7)",
	"symbolon.v1.MachineService.ListMachineGrants":        "at most 256 vault ids (limit in the query)",
	"symbolon.v1.PrivacyService.BeginAccountDeletion":     "at most 64 blockers (limit in the query)",
	"symbolon.v1.EmergencyService.ListEmergencyReleases":  "at most 16 releases: one per trustee and request",
	"symbolon.v1.OrgRelayService.ListOrgProposals":        "at most 32 live proposals per org, one approval per member",
	"symbolon.v1.PushService.GetPushConfig":               "the operator's push origins (configuration)",
	"symbolon.v1.AccessService.ListAccessRequests":        "at most 32 live requests per vault",
	"symbolon.v1.AccessService.ListOwnAccessRequests":     "at most 8 live requests per requester",
	"symbolon.v1.AgentService.ListAgentRequests":          "at most 32 open requests per account (limit in the query)",
	"symbolon.v1.RequestLinkService.GetRequestInbox":      "at most 10 submissions per request (max_submissions)",
	"symbolon.v1.TransparencyService.GetTreeHead":         "at most 8 records: one per listed co-signer",
	"symbolon.v1.TransparencyService.GetConsistencyProof": "at most 64 hashes (the tree height)",
	"symbolon.v1.TransparencyService.GetTreeLeaves":       "at most 1024 leaves per request (end - start)",
	"symbolon.v1.SyncService.Read":                        "one answer per query, at most 64",
	"symbolon.v1.SyncService.Write":                       "one response per command and one answer per query, at most 64 of each",
	"symbolon.v1.IdPService.GetOrgIdP":                    "one entry per linked vault of the caller and per member of one org",
}

// appMethods returns every method of every service under proto/symbolon. A proto file that is not linked into
// the server fails, so none can slip past these tests.
func appMethods(t *testing.T) []protoreflect.MethodDescriptor {
	t.Helper()
	var out []protoreflect.MethodDescriptor
	err := filepath.WalkDir(protoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".proto" {
			return err
		}
		rel, err := filepath.Rel(filepath.Dir(protoRoot), path)
		if err != nil {
			return err
		}
		fd, err := protoregistry.GlobalFiles.FindFileByPath(filepath.ToSlash(rel))
		if err != nil {
			return fmt.Errorf("%s is not linked into the server: %w", path, err)
		}
		for i := range fd.Services().Len() {
			ms := fd.Services().Get(i).Methods()
			for j := range ms.Len() {
				out = append(out, ms.Get(j))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("no services found under proto/")
	}
	return out
}

// TestMethodsForMachines (05 MA-4): the requests of devices that serve machines too, all of them reads.
func TestMethodsForMachines(t *testing.T) {
	var got []string
	for _, md := range appMethods(t) {
		if yes, _ := proto.GetExtension(md.Options(), authzv1.E_Machines).(bool); yes {
			got = append(got, string(md.Name()))
		}
	}
	slices.Sort(got)
	if want := []string{"GetAccountLog", "GetHeads", "GetItemBlobs", "GetVaultLog"}; !slices.Equal(got, want) {
		t.Errorf("machines may call %v, want %v", got, want)
	}
}

func TestEveryMethodDeclaresPrivilege(t *testing.T) {
	known := map[string]bool{auth.Public: true, auth.Authenticated: true,
		"account.read": true, "account.write": true, "vault.read": true, "vault.write": true, "machine.read": true, "agent.request": true}
	for _, md := range appMethods(t) {
		switch p := auth.Privilege(md); {
		case p == "":
			t.Errorf("%s: missing option (symbolon.authz.v1.privilege)", md.FullName())
		case !known[p]:
			t.Errorf("%s: unknown privilege %q", md.FullName(), p)
		case p == auth.Public && publicAllowlist[md.FullName()] == "":
			t.Errorf("%s: public but not on the allowlist", md.FullName())
		case p != auth.Public && publicAllowlist[md.FullName()] != "":
			t.Errorf("%s: on the public allowlist but declares %q", md.FullName(), p)
		}
	}
}

func TestDeclaredPrivilegesExistInCatalog(t *testing.T) {
	db := testdb.New(t)
	for _, md := range appMethods(t) {
		p := auth.Privilege(md)
		if p == auth.Public || p == auth.Authenticated {
			continue
		}
		var exists bool
		if err := db.Admin.QueryRow(context.Background(),
			"select exists (select 1 from app.privileges where code = $1)", p).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Errorf("%s: privilege %q is not in app.privileges", md.FullName(), p)
		}
	}
}

func fieldRules(fd protoreflect.FieldDescriptor) *validatepb.FieldRules {
	r, _ := proto.GetExtension(fd.Options(), validatepb.E_Field).(*validatepb.FieldRules)
	return r
}

// Input rules live in proto (protovalidate) and the server enforces them for every RPC. A request field without
// a rule fails here.
func TestEveryRequestFieldHasRules(t *testing.T) {
	seen := map[protoreflect.FullName]bool{}
	var walk func(protoreflect.MessageDescriptor)
	walk = func(md protoreflect.MessageDescriptor) {
		if seen[md.FullName()] || strings.HasPrefix(string(md.FullName()), "google.protobuf.") {
			return
		}
		seen[md.FullName()] = true
		for i := range md.Fields().Len() {
			fd := md.Fields().Get(i)
			if proto.Size(fieldRules(fd)) == 0 {
				t.Errorf("%s: no (buf.validate.field) rule", fd.FullName())
			}
			if fd.Message() != nil && !fd.IsMap() {
				walk(fd.Message())
			}
		}
	}
	v, err := protovalidate.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, md := range appMethods(t) {
		walk(md.Input())
		// A rule that does not fit its field fails at compile time: here, not at the first request.
		err := v.Validate(dynamicpb.NewMessage(md.Input()))
		if ce, re := new(protovalidate.CompilationError), new(protovalidate.RuntimeError); errors.As(err, &ce) || errors.As(err, &re) {
			t.Errorf("%s: %v", md.Input().FullName(), err)
		}
	}
}

// Every response that returns a list is paged with an upper bound, or bounded by construction (boundedLists).
func TestListsAreBounded(t *testing.T) {
	for _, md := range appMethods(t) {
		repeated := false
		out := md.Output().Fields()
		for i := range out.Len() {
			repeated = repeated || out.Get(i).IsList()
		}
		if !repeated {
			continue
		}
		size := md.Input().Fields().ByName("page_size")
		switch {
		case boundedLists[md.FullName()] != "":
		case size == nil || size.Kind() != protoreflect.Int32Kind:
			t.Errorf("%s: returns a list but its request has no int32 page_size", md.FullName())
		case fieldRules(size).GetInt32().GetLte() == 0:
			t.Errorf("%s: page_size needs an upper bound", md.FullName())
		}
	}
}

// A caller without a session gets Unauthenticated from every non-public method, even with an invalid request:
// validation runs after authorization, so the rules are not visible to callers who may not call the method.
// Public methods validate.
func TestValidationAfterAuthorization(t *testing.T) {
	srv := httptest.NewServer(api.NewHandler(api.Config{Log: testLog(nil, nil), ShareLinks: true, RequestLinks: true}))
	t.Cleanup(srv.Close)
	for _, md := range appMethods(t) {
		path := fmt.Sprintf("/%s/%s", md.Parent().FullName(), md.Name())
		res, err := http.Post(srv.URL+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		want := `"unauthenticated"`
		if auth.Privilege(md) == auth.Public {
			want = `"invalid_argument"`
		}
		if auth.Privilege(md) == auth.Public && md.Input().Fields().Len() == 0 {
			want = `{` // nothing to validate (GetRelyingParty): it answers
		}
		if !strings.Contains(string(body), want) {
			t.Errorf("%s: %d %s, want %s", path, res.StatusCode, body, want)
		}
	}
}
