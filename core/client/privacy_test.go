package client_test

import (
	"errors"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const (
	beginDeletion = "/symbolon.v1.PrivacyService/BeginAccountDeletion"
	deleteAccount = "/symbolon.v1.PrivacyService/DeleteAccount"
	exportData    = "/symbolon.v1.PrivacyService/ExportAccountData"
	vaultAudit    = "/symbolon.v1.PrivacyService/GetVaultAudit"
)

// failingSigner signs everything but deletion requests.
type failingSigner struct{ *crypto.AuthorityKeys }

var errDeletionSigner = errors.New("signer refused")

func (f failingSigner) Sign(label string, msg []byte) (*crypto.Signature, error) {
	if label == "account-delete" {
		return nil, errDeletionSigner
	}
	return f.AuthorityKeys.Sign(label, msg)
}

// TestDeleteAccount: blockers, the signed request (checked by the fake like server/) and the end of the account's
// sessions (spec/05 §15.1).
func TestDeleteAccount(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a, b := create(t, f, c, "alice"), create(t, f, c, "bob")
	v := logs.NewID()
	ok(t, a.s.CreateVault(ctx, v))
	f.mem.SetRole(v, b.id, memserver.RoleRead)
	blockers, err := a.s.DeleteAccount(ctx, "alice")
	is(t, "blocked", err, client.ErrBlocked)
	if len(blockers) != 1 || blockers[0].Org || blockers[0].ID != v || blockers[0].Members != 1 {
		t.Fatalf("blockers %+v", blockers)
	}
	f.mem.SetRole(v, b.id, memserver.RoleAdmin)
	is(t, "wrong handle", second(a.s.DeleteAccount(ctx, "bob")), sync.ErrForbidden)
	is(t, "anonymous", second(c.Anonymous().DeleteAccount(ctx, "alice")), client.ErrUnauthenticated)
	s, err := c.SignIn(ctx, a.id, a.device, failingSigner{a.keys})
	ok(t, err)
	is(t, "signer fails", second(s.DeleteAccount(ctx, "alice")), errDeletionSigner)

	_, err = a.s.DeleteAccount(ctx, "alice")
	ok(t, err)
	if !f.mem.Deleted(a.id) {
		t.Fatal("not deleted")
	}
	is(t, "after the deletion", second(a.s.ExportServerData(ctx)), client.ErrUnauthenticated)
	_, err = c.SignIn(ctx, a.id, a.device, a.keys)
	if err == nil {
		t.Fatal("sign-in after the deletion")
	}
}

// TestDeleteAccountMaliciousResponses: malformed blockers and challenges are refused before anything is signed; a
// blocker that appears after the challenge is ErrBlocked; refusals pass through.
func TestDeleteAccountMaliciousResponses(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	for name, tc := range map[string]struct {
		res  *symbolonv1.BeginAccountDeletionResponse
		want error
	}{
		"unknown blocker kind": {&symbolonv1.BeginAccountDeletionResponse{Blockers: []*symbolonv1.DeletionBlocker{{Id: make([]byte, 16)}}},
			client.ErrProtocol},
		"short blocker id": {&symbolonv1.BeginAccountDeletionResponse{Blockers: []*symbolonv1.DeletionBlocker{{
			Kind: symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_ORG, Id: []byte{1}}}}, client.ErrProtocol},
		"short challenge": {&symbolonv1.BeginAccountDeletionResponse{ChallengeId: make([]byte, 16), Challenge: []byte{1}},
			client.ErrProtocol},
	} {
		f.hook(beginDeletion, func(connect.AnyRequest) (connect.AnyResponse, error) { return connect.NewResponse(tc.res), nil })
		is(t, name, second(a.s.DeleteAccount(ctx, "alice")), tc.want)
	}
	f.hook(beginDeletion, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.BeginAccountDeletionResponse{Blockers: []*symbolonv1.DeletionBlocker{{
			Kind: symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_ORG, Id: make([]byte, 16), Members: 3}}}), nil
	})
	blockers, err := a.s.DeleteAccount(ctx, "alice")
	is(t, "org blocker", err, client.ErrBlocked)
	if len(blockers) != 1 || !blockers[0].Org || blockers[0].Members != 3 {
		t.Fatalf("org blocker %+v", blockers)
	}
	f.hook(beginDeletion, nil)
	f.hook(deleteAccount, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("blocked"))
	})
	is(t, "blocked after the challenge", second(a.s.DeleteAccount(ctx, "alice")), client.ErrBlocked)
	f.hook(deleteAccount, nil)
	is(t, "begin refused", second(f.refuse(beginDeletion, func() (any, error) { return a.s.DeleteAccount(ctx, "alice") })),
		sync.ErrForbidden)
	if f.mem.Deleted(a.id) {
		t.Fatal("deleted")
	}
}

// TestExportServerData: the server's JSON comes back as it is; a document that is not JSON is refused.
func TestExportServerData(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	doc, err := a.s.ExportServerData(ctx)
	ok(t, err)
	if len(doc) == 0 || doc[0] != '{' {
		t.Fatalf("export %s", doc)
	}
	f.hook(exportData, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ExportAccountDataResponse{Document: []byte("{not json")}), nil
	})
	is(t, "not JSON", second(a.s.ExportServerData(ctx)), client.ErrProtocol)
	f.hook(exportData, nil)
	is(t, "refused", second(f.refuse(exportData, func() (any, error) { return a.s.ExportServerData(ctx) })), sync.ErrForbidden)
}

// TestVaultAudit: records newest first over several pages, cut at the limit; only admins (AU-4).
func TestVaultAudit(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a, b := create(t, f, c, "alice"), create(t, f, c, "bob")
	v, item := logs.NewID(), logs.NewID()
	ok(t, a.s.CreateVault(ctx, v))
	ok(t, a.s.PutBlobs(ctx, v, sync.BlobData{Item: item, Bytes: []byte{1}}))
	f.mem.SetRole(v, b.id, memserver.RoleRead)
	for range 5 {
		ok(t, second(b.s.GetBlobs(ctx, v, []sync.BlobRef{{Item: item, Hash: crypto.Hash([]byte{1})}})))
	}
	recs, err := a.s.VaultAudit(ctx, v, 4)
	ok(t, err)
	if len(recs) != 4 || recs[0].Account != b.id || recs[0].Kind != "item" || recs[0].Object != item ||
		recs[0].Number == nil || recs[0].Cursor <= recs[1].Cursor {
		t.Fatalf("records %+v", recs)
	}
	all, err := a.s.VaultAudit(ctx, v, 100)
	ok(t, err)
	if len(all) != 5 {
		t.Fatalf("all records: %d", len(all))
	}
	is(t, "a reader", second(b.s.VaultAudit(ctx, v, 10)), sync.ErrForbidden)

	rec := func(cursor uint64, mod func(*symbolonv1.AuditRecord)) *symbolonv1.AuditRecord {
		r := &symbolonv1.AuditRecord{Cursor: cursor, ObjectId: make([]byte, 16)}
		if mod != nil {
			mod(r)
		}
		return r
	}
	for name, tc := range map[string]struct {
		res  *symbolonv1.GetVaultAuditResponse
		want error
	}{
		"cursor 0":          {&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(0, nil)}}, client.ErrProtocol},
		"cursor goes up":    {&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(5, nil), rec(5, nil)}}, client.ErrProtocol},
		"short account id":  {&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(5, func(r *symbolonv1.AuditRecord) { r.AccountId = []byte{1} })}}, client.ErrProtocol},
		"short machine id":  {&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(5, func(r *symbolonv1.AuditRecord) { r.MachineId = []byte{1} })}}, client.ErrProtocol},
		"empty page, more":  {&symbolonv1.GetVaultAuditResponse{HasMore: true}, client.ErrProtocol},
		"long authority id": {&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(5, func(r *symbolonv1.AuditRecord) { r.AuthorityId = make([]byte, 17) })}}, client.ErrProtocol},
		"short object id":   {&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(5, func(r *symbolonv1.AuditRecord) { r.ObjectId = []byte{1} })}}, client.ErrProtocol},
	} {
		f.hook(vaultAudit, func(connect.AnyRequest) (connect.AnyResponse, error) { return connect.NewResponse(tc.res), nil })
		is(t, name, second(a.s.VaultAudit(ctx, v, 10)), tc.want)
	}
	// Pages that repeat a cursor of an earlier page are refused as well.
	f.hook(vaultAudit, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(5, nil)}, HasMore: true}), nil
	})
	is(t, "repeated page", second(a.s.VaultAudit(ctx, v, 10)), client.ErrProtocol)
	f.hook(vaultAudit, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.GetVaultAuditResponse{Records: []*symbolonv1.AuditRecord{rec(9, func(r *symbolonv1.AuditRecord) {
			r.Kind = 42
			r.MachineId = []byte{7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}
		})}}), nil
	})
	got, err := a.s.VaultAudit(ctx, v, 10)
	ok(t, err)
	if len(got) != 1 || got[0].Kind != "unknown" || got[0].Machine == (logs.ID{}) || got[0].Account != (logs.ID{}) {
		t.Fatalf("unknown kind %+v", got)
	}
	f.hook(vaultAudit, nil)
}
