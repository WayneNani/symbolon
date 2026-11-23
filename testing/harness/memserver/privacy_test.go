package memserver_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestDeleteAccount mirrors the deletion rules of server/ (spec/05 §15.1): blockers, the handle check, what goes
// and what stays.
func TestDeleteAccount(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, b := logs.ID{1}, logs.ID{2}
	s.SetHandle(a, "alice")
	s.SetHandle(b, "bob")
	sa, sb := s.Session(a), s.Session(b)
	shared, personal, org := logs.ID{8}, logs.ID{9}, logs.ID{7}
	h0 := logs.Hash{1}
	for _, v := range []logs.ID{shared, personal} {
		is(t, "create", sa.CreateVault(ctx, v), nil)
		is(t, "genesis", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
		is(t, "blob", sa.PutBlob(ctx, v, sync.BlobData{Item: v, Bytes: []byte{1}}), nil)
	}
	is(t, "account genesis", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: a}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	s.SetRole(shared, b, memserver.RoleRead)
	is(t, "org", sa.CreateOrg(ctx, org), nil)
	if _, err := sb.GetBlobs(ctx, shared, []sync.BlobRef{{Item: shared, Hash: sync.Hash(crypto.Hash([]byte{1}))}}); err != nil {
		t.Fatal(err)
	}

	blockers, err := sa.DeleteAccount(ctx, "alice")
	is(t, "blocked", err, memserver.ErrBlocked)
	if len(blockers) != 1 || blockers[0].Org || blockers[0].ID != shared || blockers[0].Members != 1 {
		t.Fatalf("blockers %+v", blockers)
	}
	_, _, err = sb.VaultAudit(ctx, shared, 0, 10)
	is(t, "audit by a reader", err, sync.ErrForbidden)
	recs, more, err := sa.VaultAudit(ctx, shared, 0, 10)
	if err != nil || len(recs) != 1 || more || recs[0].Account != b || recs[0].Kind != "item" {
		t.Fatalf("audit %+v %v %v", recs, more, err)
	}

	s.SetRole(shared, b, memserver.RoleAdmin)
	if len(sa.DeletionBlockers(ctx)) != 0 {
		t.Fatal("blockers after the handover")
	}
	_, err = sa.DeleteAccount(ctx, "bob")
	is(t, "other handle", err, sync.ErrForbidden)
	if _, err := sa.DeleteAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	_, err = sa.DeleteAccount(ctx, "alice")
	is(t, "twice", err, sync.ErrForbidden)
	if !s.Deleted(a) || s.Deleted(b) {
		t.Fatal("Deleted")
	}
	if got, err := sb.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: a}, 0); err != nil || len(got) != 1 {
		t.Fatalf("bob reads alice's log: %d %v", len(got), err)
	}
	if _, err := sb.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: personal}, 0); err != nil {
		t.Fatalf("personal vault: %v", err) // gone: reads as empty
	}
	if s.Log(logs.LogID{Kind: logs.KindVault, ID: personal}) != nil {
		t.Fatal("personal vault log kept")
	}
	recs, _, err = sb.VaultAudit(ctx, shared, recs[0].Cursor+1, 10)
	if err != nil || len(recs) != 1 {
		t.Fatalf("audit before a cursor %+v %v", recs, err)
	}
	recs, more, err = sb.VaultAudit(ctx, shared, 0, 0)
	if err != nil || len(recs) != 0 || !more {
		t.Fatalf("audit page of 0 %+v %v %v", recs, more, err)
	}

	// Carol leaves nothing behind: her account log goes too.
	c := logs.ID{3}
	s.SetHandle(c, "carol")
	sc := s.Session(c)
	is(t, "carol genesis", sc.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: c}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	if _, err := sc.DeleteAccount(ctx, "carol"); err != nil {
		t.Fatal(err)
	}
	if s.Log(logs.LogID{Kind: logs.KindAccount, ID: c}) != nil {
		t.Fatal("carol's account log kept")
	}
}

// TestExportServerData: JSON with the caller's handle, memberships and access records.
func TestExportServerData(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a := logs.ID{1}
	s.SetHandle(a, "alice")
	sa := s.Session(a)
	is(t, "create", sa.CreateVault(ctx, logs.ID{9}), nil)
	is(t, "org", sa.CreateOrg(ctx, logs.ID{7}), nil)
	if _, err := sa.PutEnvelope(ctx, sync.Envelope{ID: logs.ID{5}, Recipient: []byte{1}, Payload: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := sa.GetEnvelopes(ctx, []byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	doc, err := sa.ExportServerData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Format  string            `json:"format"`
		Account map[string]string `json:"account"`
		Vaults  []any             `json:"vault_memberships"`
		Orgs    []any             `json:"org_memberships"`
		Access  struct {
			Records []memserver.AccessRecord `json:"records"`
		} `json:"access"`
	}
	if err := json.Unmarshal(doc, &got); err != nil || got.Format != "symbolon-server-export" ||
		got.Account["handle"] != "alice" || len(got.Vaults) != 1 || len(got.Orgs) != 1 || len(got.Access.Records) != 1 {
		t.Fatalf("export %s %v", doc, err)
	}
	if len(s.Access()) != 1 {
		t.Fatal("Access")
	}
}

// TestDeleteFormerMember: an account that was removed from a vault before its deletion keeps its account log (the
// vault log still names it in the grant, VL-3), and the remaining members read it; a clone keeps the deletion.
func TestDeleteFormerMember(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, d := logs.ID{1}, logs.ID{4}
	s.SetHandle(d, "dave")
	sa, sd := s.Session(a), s.Session(d)
	v := logs.ID{9}
	is(t, "create", sa.CreateVault(ctx, v), nil)
	h0 := logs.Hash{1}
	is(t, "dave genesis", sd.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: d}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	s.SetRole(v, d, memserver.RoleRead)
	s.SetRole(v, d, "")
	if _, err := sd.DeleteAccount(ctx, "dave"); err != nil {
		t.Fatal(err)
	}
	if got, err := sa.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: d}, 0); err != nil || len(got) != 1 {
		t.Fatalf("alice reads the former member's log: %d %v", len(got), err)
	}
	if !s.Clone().Deleted(d) {
		t.Fatal("clone lost the deletion")
	}
}
