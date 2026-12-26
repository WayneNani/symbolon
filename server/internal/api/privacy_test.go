package api_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// privacyCalls are the access-matrix rows of PrivacyService (spec/05 §15).
func privacyCalls(owner *client, vault store.ID) map[string]call {
	return map[string]call{
		"BeginAccountDeletion for the own account": {"symbolon.v1.PrivacyService.BeginAccountDeletion", func(ctx context.Context, p *client) error {
			_, err := p.privacy.BeginAccountDeletion(ctx, req(&symbolonv1.BeginAccountDeletionRequest{AuthorityId: p.authority[:]}))
			return err
		}},
		"DeleteAccount with an unknown challenge": {"symbolon.v1.PrivacyService.DeleteAccount", func(ctx context.Context, p *client) error {
			_, err := p.privacy.DeleteAccount(ctx, req(&symbolonv1.DeleteAccountRequest{ChallengeId: randBytes(16), Signature: []byte("s")}))
			return err
		}},
		"ExportAccountData of the own account": {"symbolon.v1.PrivacyService.ExportAccountData", func(ctx context.Context, p *client) error {
			_, err := p.privacy.ExportAccountData(ctx, req(&symbolonv1.ExportAccountDataRequest{}))
			return err
		}},
		"GetVaultAudit of the owner's vault": {"symbolon.v1.PrivacyService.GetVaultAudit", func(ctx context.Context, p *client) error {
			_, err := p.privacy.GetVaultAudit(ctx, req(&symbolonv1.GetVaultAuditRequest{VaultId: vault[:]}))
			return err
		}},
	}
}

// begin asks for a deletion challenge for the client's own authority.
func (c *client) beginDeletion(t *testing.T) *symbolonv1.BeginAccountDeletionResponse {
	t.Helper()
	return must(c.privacy.BeginAccountDeletion(context.Background(),
		req(&symbolonv1.BeginAccountDeletionRequest{AuthorityId: c.authority[:]}))).Msg
}

// deletion signs the deletion request of a challenge with keys as authority.
func (c *client) deletion(b *symbolonv1.BeginAccountDeletionResponse, authority store.ID, keys *crypto.AuthorityKeys,
	handle string) *symbolonv1.DeleteAccountRequest {
	msg := auth.DeletionMessage(origin, c.account[:], authority[:], b.GetChallenge(), handle)
	return &symbolonv1.DeleteAccountRequest{ChallengeId: b.GetChallengeId(), Signature: must(keys.Sign(auth.LabelDeletion, msg)).Bytes()}
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.db.Admin.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// TestAccountDeletion: blockers, the fresh authority signature (AD-1) and what the deletion removes and keeps
// (AD-3, AD-5).
func TestAccountDeletion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	personal, shared := randID(), randID()
	for _, v := range []store.ID{personal, shared} {
		must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: v[:]})))
		g, _ := appendEntry(0, nil)
		must(alice.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: v[:], Entry: g})))
		must(alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: v[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: v[:], Blob: []byte("b")}}})))
		must(alice.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: v[:], Refs: []*symbolonv1.ItemRef{{ItemId: v[:], BlobHash: blobHash("b")}}})))
	}
	if _, err := e.db.Admin.Exec(ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')",
		shared, bob.account); err != nil {
		t.Fatal(err)
	}
	must(bob.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: shared[:], Refs: []*symbolonv1.ItemRef{{ItemId: shared[:], BlobHash: blobHash("b")}}})))

	// Alice is the only admin of a vault bob reads: blocked, no challenge.
	b := alice.beginDeletion(t)
	if len(b.GetBlockers()) != 1 || b.GetBlockers()[0].GetKind() != symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_VAULT ||
		string(b.GetBlockers()[0].GetId()) != string(shared[:]) || b.GetBlockers()[0].GetMembers() != 1 || len(b.GetChallengeId()) != 0 {
		t.Fatalf("blockers %v", b)
	}
	// Handover: bob becomes admin.
	if _, err := e.db.Admin.Exec(ctx, "update app.vault_members set role = 'admin' where vault_id = $1 and account_id = $2",
		shared, bob.account); err != nil {
		t.Fatal(err)
	}
	b = alice.beginDeletion(t)
	if len(b.GetBlockers()) != 0 || len(b.GetChallenge()) != 32 {
		t.Fatalf("begin %v", b)
	}
	other := bob.beginDeletion(t)
	for name, r := range map[string]*symbolonv1.DeleteAccountRequest{
		"other key":         alice.deletion(b, alice.authority, crypto.GenerateAuthorityKeys(), "alice"),
		"other handle":      alice.deletion(b, alice.authority, alice.keys, "bob"),
		"bob's challenge":   alice.deletion(other, alice.authority, alice.keys, "alice"),
		"garbage signature": {ChallengeId: b.GetChallengeId(), Signature: []byte("garbage")},
	} {
		_, err := alice.privacy.DeleteAccount(ctx, req(r))
		expect(t, name, err, connect.CodePermissionDenied)
		b = alice.beginDeletion(t) // a refused request consumed the challenge
	}

	r := alice.deletion(b, alice.authority, alice.keys, "alice")
	must(alice.privacy.DeleteAccount(ctx, req(r)))
	_, err := alice.privacy.DeleteAccount(ctx, req(r))
	expect(t, "replayed after the deletion", err, connect.CodeUnauthenticated)
	_, err = e.anonymous().auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "alice"}))
	expect(t, "resolve the freed handle", err, connect.CodeNotFound)
	_, err = alice.signIn(alice.authority, alice.keys)
	expect(t, "sign in after the deletion", err, connect.CodeUnauthenticated)

	// Deleted: the personal vault, credentials, envelopes; kept: the shared vault with alice's objects, her account
	// log (bob still reads it), the access records in the shared vault.
	for _, c := range []struct {
		sql  string
		arg  store.ID
		want int
	}{
		{"select count(*) from app.vaults where id = $1", personal, 0},
		{"select count(*) from app.log_entries where log_kind = 'vault' and log_id = $1", personal, 0},
		{"select count(*) from app.access_log where vault_id = $1", personal, 0},
		{"select count(*) from app.authorities where account_id = $1", alice.account, 0},
		{"select count(*) from app.sessions where account_id = $1", alice.account, 0},
		{"select count(*) from app.vault_members where account_id = $1", alice.account, 0},
		{"select count(*) from app.accounts where id = $1 and handle like 'deleted.%' and deleted_at is not null", alice.account, 1},
		{"select count(*) from app.past_members where account_id = $1", alice.account, 1},
		{"select count(*) from app.item_blobs where vault_id = $1 and author_account is not null", shared, 1},
		{"select count(*) from app.log_entries where log_kind = 'account' and log_id = $1", alice.account, 1},
		{"select count(*) from app.access_log where vault_id = $1 and account_id is not null", shared, 2},
	} {
		if got := e.count(c.sql, c.arg); got != c.want {
			t.Errorf("%s: %d, want %d", c.sql, got, c.want)
		}
	}
	log := must(bob.share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: alice.account[:]})))
	if len(log.Msg.GetEntries()) != 1 {
		t.Fatalf("bob reads alice's log: %v", log.Msg)
	}
	// The handle is free again.
	e.signUp("alice")
}

// TestAccountDeletionLosesItsLog: an account that leaves nothing behind loses its account log too; a blocker that
// appears after the challenge refuses the deletion (FAILED_PRECONDITION); orgs follow the same rules.
func TestAccountDeletionLosesItsLog(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	carol, dave := e.signUp("carol"), e.signUp("dave")
	org, solo := randID(), randID()
	for _, o := range []store.ID{org, solo} {
		must(carol.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: o[:]})))
	}
	b := carol.beginDeletion(t)
	if _, err := e.db.Admin.Exec(ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
		org, dave.account); err != nil {
		t.Fatal(err)
	}
	_, err := carol.privacy.DeleteAccount(ctx, req(carol.deletion(b, carol.authority, carol.keys, "carol")))
	expect(t, "blocked after the challenge", err, connect.CodeFailedPrecondition)
	b = carol.beginDeletion(t)
	if len(b.GetBlockers()) != 1 || b.GetBlockers()[0].GetKind() != symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_ORG {
		t.Fatalf("org blocker %v", b)
	}
	if _, err := e.db.Admin.Exec(ctx, "update app.org_members set role = 'owner' where org_id = $1 and account_id = $2",
		org, dave.account); err != nil {
		t.Fatal(err)
	}
	must(carol.privacy.DeleteAccount(ctx, req(carol.deletion(carol.beginDeletion(t), carol.authority, carol.keys, "carol"))))
	for _, c := range []struct {
		sql  string
		arg  store.ID
		want int
	}{
		{"select count(*) from app.orgs where id = $1", solo, 0},
		{"select count(*) from app.orgs where id = $1", org, 1},
		{"select count(*) from app.past_members where org_id = $1", org, 2},
		{"select count(*) from app.log_entries where log_kind = 'account' and log_id = $1", carol.account, 1}, // linked to the org
	} {
		if got := e.count(c.sql, c.arg); got != c.want {
			t.Errorf("%s: %d, want %d", c.sql, got, c.want)
		}
	}

	// Eve shares nothing: her account log goes with her.
	eve := e.signUp("eve")
	must(eve.privacy.DeleteAccount(ctx, req(eve.deletion(eve.beginDeletion(t), eve.authority, eve.keys, "eve"))))
	if got := e.count("select count(*) from app.log_entries where log_kind = 'account' and log_id = $1", eve.account); got != 0 {
		t.Errorf("eve's account log: %d entries", got)
	}
}

// TestExportAccountData: the export is JSON with the documented top-level keys and contains no token hash or key.
func TestExportAccountData(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	res := must(alice.privacy.ExportAccountData(ctx, req(&symbolonv1.ExportAccountDataRequest{})))
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(res.Msg.GetDocument(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"format", "version", "generated_at", "account", "authorities", "credentials", "sessions",
		"machines", "vault_memberships", "org_memberships", "org_invites", "share_links", "gossip", "authored", "access",
		"audit", "push_subscriptions"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("export lacks %q", k)
		}
	}
	if string(doc["format"]) != `"symbolon-server-export"` {
		t.Errorf("format %s", doc["format"])
	}
}

// TestVaultAudit: vault admins page through the records of their vault, newest first, with the fetching
// authority; members who are not admins are refused (AU-4).
func TestVaultAudit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	vault := randID()
	must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]})))
	item := randID()
	must(alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Blob: []byte("b")}}})))
	if _, err := e.db.Admin.Exec(ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')",
		vault, bob.account); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		must(bob.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: vault[:], Refs: []*symbolonv1.ItemRef{{ItemId: item[:], BlobHash: blobHash("b")}}})))
	}
	page := must(alice.privacy.GetVaultAudit(ctx, req(&symbolonv1.GetVaultAuditRequest{VaultId: vault[:], PageSize: 2}))).Msg
	if len(page.GetRecords()) != 2 || !page.GetHasMore() {
		t.Fatalf("first page %v", page)
	}
	r := page.GetRecords()[0]
	if string(r.GetAccountId()) != string(bob.account[:]) || string(r.GetAuthorityId()) != string(bob.authority[:]) ||
		r.GetKind() != symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_ITEM || string(r.GetObjectId()) != string(item[:]) ||
		r.Number == nil || r.GetNumber() != 0 || len(r.GetMachineId()) != 0 {
		t.Fatalf("record %v", r)
	}
	rest := must(alice.privacy.GetVaultAudit(ctx, req(&symbolonv1.GetVaultAuditRequest{VaultId: vault[:],
		BeforeCursor: page.GetRecords()[1].GetCursor()}))).Msg
	if len(rest.GetRecords()) != 1 || rest.GetHasMore() || rest.GetRecords()[0].GetCursor() >= page.GetRecords()[1].GetCursor() {
		t.Fatalf("second page %v", rest)
	}
	_, err := bob.privacy.GetVaultAudit(ctx, req(&symbolonv1.GetVaultAuditRequest{VaultId: vault[:]}))
	expect(t, "a reader", err, connect.CodePermissionDenied)
}

// TestDeleteFormerMember: an account removed from a vault before its deletion keeps its account log, because the
// vault log still names it in its grant (VL-3 needs the log to validate it), and the vault's members keep reading
// it; the history of memberships (app.past_members) is what tells the server.
func TestDeleteFormerMember(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, dave := e.signUp("alice"), e.signUp("dave")
	vault := randID()
	must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]})))
	for _, stmt := range []string{"insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')",
		"delete from app.vault_members where vault_id = $1 and account_id = $2"} {
		if _, err := e.db.Admin.Exec(ctx, stmt, vault, dave.account); err != nil {
			t.Fatal(err)
		}
	}
	must(dave.privacy.DeleteAccount(ctx, req(dave.deletion(dave.beginDeletion(t), dave.authority, dave.keys, "dave"))))
	if got := e.count("select count(*) from app.log_entries where log_kind = 'account' and log_id = $1", dave.account); got != 1 {
		t.Fatalf("dave's account log: %d entries", got)
	}
	log := must(alice.share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: dave.account[:]})))
	if len(log.Msg.GetEntries()) != 1 {
		t.Fatalf("alice reads dave's log: %v", log.Msg)
	}
	if log.Msg.GetTruncated() {
		t.Fatal("dave's log (AD-5) marked as a prefix")
	}
	// A live account that left the vault stays readable for its former co-members only up to the moment it left
	// (SH-2a, OI-59); what it writes later does not reach them.
	erin := e.signUp("erin")
	for _, stmt := range []string{"insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')",
		"delete from app.vault_members where vault_id = $1 and account_id = $2"} {
		if _, err := e.db.Admin.Exec(ctx, stmt, vault, erin.account); err != nil {
			t.Fatal(err)
		}
	}
	erin.grow(t, 2)
	if n, truncated := peerPrefix(t, alice, erin.account); n != 1 || !truncated {
		t.Fatalf("alice reads %d entries of erin's log (truncated %v), want the prefix of 1", n, truncated)
	}
	// Erin deletes her account: AD-5 alone decides (alice is a member of the vault that named her: all of it).
	must(erin.privacy.DeleteAccount(ctx, req(erin.deletion(erin.beginDeletion(t), erin.authority, erin.keys, "erin"))))
	if got := e.count("select count(*) from app.former_peers where reader_account = $1 or account_id = $1", erin.account); got != 0 {
		t.Fatalf("cut-offs of the deleted erin: %d", got)
	}
	if n, truncated := peerPrefix(t, alice, erin.account); n != 3 || truncated {
		t.Fatalf("alice reads %d entries of the deleted erin's log (truncated %v), want all 3", n, truncated)
	}
}

// TestVaultAuditEnvelopeRecord: the fetch of a vault envelope is recorded without a number (only item revisions
// and attachment chunks have one), and the record says so instead of reporting revision 0.
func TestVaultAuditEnvelopeRecord(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	vault := randID()
	must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]})))
	if _, err := e.db.Admin.Exec(ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')",
		vault, bob.account); err != nil {
		t.Fatal(err)
	}
	envelope := randID()
	must(alice.share.PutVaultEnvelope(ctx, req(&symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:], AccountId: bob.account[:],
		EnvelopeId: envelope[:], Payload: []byte("tk")})))
	must(bob.share.GetVaultEnvelopes(ctx, req(&symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:]})))
	records := must(alice.privacy.GetVaultAudit(ctx, req(&symbolonv1.GetVaultAuditRequest{VaultId: vault[:]}))).Msg.GetRecords()
	if len(records) != 1 {
		t.Fatalf("%d records", len(records))
	}
	r := records[0]
	if r.GetKind() != symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_VAULT_ENVELOPE || string(r.GetAccountId()) != string(bob.account[:]) ||
		string(r.GetObjectId()) != string(envelope[:]) || r.Number != nil {
		t.Fatalf("record %v", r)
	}
}

// TestPrivacyStorageFailures: when the database fails a step of a deletion or an export, the request fails with
// Internal and changes nothing; in particular a deletion is not mistaken for a refused one, and the account stays.
func TestPrivacyStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: randBytes(16)})))
	must(alice.acct.PutGossip(ctx, req(&symbolonv1.PutGossipRequest{AuthorityId: alice.authority[:], Record: []byte("g")})))
	if err := e.st.AddCredential(ctx, store.Identity{Account: alice.account, Privileges: store.AllPrivileges},
		store.Credential{CredentialID: randBytes(16), JSON: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	begin := func() error {
		_, err := alice.privacy.BeginAccountDeletion(ctx, req(&symbolonv1.BeginAccountDeletionRequest{AuthorityId: alice.authority[:]}))
		return err
	}
	// A deletion with a wrong signature passes every lookup and is refused at the signature check.
	var b *symbolonv1.BeginAccountDeletionResponse
	unsigned := func() error {
		_, err := alice.privacy.DeleteAccount(ctx, req(&symbolonv1.DeleteAccountRequest{ChallengeId: b.GetChallengeId(),
			Signature: make([]byte, 64)}))
		return err
	}
	list := func() error {
		_, err := alice.auth.ListAuthorities(ctx, req(&symbolonv1.ListAuthoritiesRequest{}))
		return err
	}
	export := func() error {
		_, err := alice.privacy.ExportAccountData(ctx, req(&symbolonv1.ExportAccountDataRequest{}))
		return err
	}
	// Each case first passes the step (before: the code it ends with), then fails it with the table broken.
	for _, tc := range []struct {
		name, table, role string
		do                func() error
		before            connect.Code
	}{
		{"deletion blockers", "vault_members", "app_owner", begin, 0},
		{"deletion challenge", "auth_challenges", "app_owner", begin, 0},
		{"deletion: age of the authority", "authorities", "app_rw", begin, 0},
		{"authorities", "authorities", "app_rw", list, 0},
		{"credentials", "webauthn_credentials", "app_rw", list, 0},
		{"deletion: handle", "accounts", "app_rw", unsigned, connect.CodePermissionDenied},
		{"export", "gossip", "app_owner", export, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b = alice.beginDeletion(t)
			expect(t, "before", tc.do(), tc.before)
			b = alice.beginDeletion(t)
			restore := e.sabotage(tc.table, tc.role)
			err := tc.do()
			restore()
			expect(t, "with "+tc.table+" broken for "+tc.role, err, connect.CodeInternal)
		})
	}
	// Taking the challenge fails: not reported as an unknown challenge.
	b = alice.beginDeletion(t)
	restore := e.sabotage("auth_challenges", "app_owner")
	_, err := alice.privacy.DeleteAccount(ctx, req(&symbolonv1.DeleteAccountRequest{ChallengeId: b.GetChallengeId(),
		Signature: make([]byte, 64)}))
	restore()
	expect(t, "deletion with the challenges broken", err, connect.CodeInternal)

	// A stored bundle that does not parse (validated at registration, so only a damaged database has one) fails
	// the deletion as Internal, not as a refused signature.
	broken := randID()
	if err := e.st.RegisterAuthority(ctx, store.Identity{Account: alice.account, Privileges: store.AllPrivileges}, broken,
		"device", randBytes(32), randBytes(64)); err != nil {
		t.Fatal(err)
	}
	e.age(t, broken, 8*24*time.Hour)
	b = must(alice.privacy.BeginAccountDeletion(ctx, req(&symbolonv1.BeginAccountDeletionRequest{AuthorityId: broken[:]}))).Msg
	_, err = alice.privacy.DeleteAccount(ctx, req(&symbolonv1.DeleteAccountRequest{ChallengeId: b.GetChallengeId(),
		Signature: make([]byte, 64)}))
	expect(t, "deletion with a damaged bundle", err, connect.CodeInternal)

	if n := e.count("select count(*) from app.accounts where id = $1", alice.account); n != 1 {
		t.Fatal("account deleted by a failed deletion")
	}
	expect(t, "export after the failures", export(), 0)
}
