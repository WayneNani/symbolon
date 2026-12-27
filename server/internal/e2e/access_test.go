package e2e_test

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestTemporaryAccessEndToEnd (spec/15) over TLS against the API server and Postgres, with an injectable client
// clock: alice grants bob temporary read access; bob's client stops at until by its own clock and alice's client
// revokes and rotates; carol requests access through the server and alice approves with a grant that names the
// request; bob is designated break-glass responder, files a request, and alice's client releases it only after the
// waiting period on its own clock, as a temporary grant; the server holds no request afterwards.
func TestTemporaryAccessEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	now := uint64(1_800_000_000)
	a, b, c := w.clockedAccount("alice", &now), w.clockedAccount("bob", &now), w.clockedAccount("carol", &now)
	ref, err := a.e.CreateOrg(ctx, a.d)
	ok(t, err)
	w.join(a, b, ref.Org)
	w.join(a, c, ref.Org)
	vault, err := a.e.CreateVault(ctx, a.d, logs.VaultShared, &ref.Org)
	ok(t, err)
	_, err = a.e.SyncVault(ctx, vault)
	ok(t, err)
	a.writeIn(vault, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "db", URLs: []string{"https://example.org"}})

	// Temporary grant (TG-5, TG-6).
	until := now + 3600
	ok(t, a.e.Grant(ctx, a.d, vault, []sync.Share{{Account: b.d.Log().Account(), Role: logs.RoleRead, Until: until}}))
	if titles, err := b.titles(vault); err != nil || len(titles) != 1 {
		t.Fatalf("bob before until: %v %v", titles, err)
	}
	now = until
	if _, err := b.titles(vault); !errors.Is(err, sync.ErrGrantExpired) {
		t.Fatalf("bob after until: %v", err)
	}
	revoked, err := a.e.ExpireGrants(ctx, a.d, vault)
	ok(t, err)
	if len(revoked) != 1 || revoked[0] != b.d.Log().Account() {
		t.Fatalf("revoked %v", revoked)
	}

	// Access request (AR-2…AR-4).
	id, err := c.e.RequestAccess(ctx, c.d, c.s, access.Params{Vault: vault, Mode: access.ModeRequest,
		Role: logs.RoleRead, Reason: "audit"})
	ok(t, err)
	if own, err := c.s.ListOwnAccessRequests(ctx); err != nil || len(own) != 1 {
		t.Fatalf("own requests %+v %v", own, err)
	}
	vs, err := a.e.AccessRequests(ctx, a.s, vault)
	ok(t, err)
	if len(vs) != 1 || vs[0].Err != nil || vs[0].Status != access.StatusOpen {
		t.Fatalf("views %+v", vs)
	}
	ok(t, a.e.ApproveAccess(ctx, a.d, a.s, vault, id, vs[0].Request.Hash(), logs.RoleRead, 0))
	if titles, err := c.titles(vault); err != nil || len(titles) != 1 {
		t.Fatalf("carol after the approval: %v %v", titles, err)
	}

	// Break-glass (BG-1…BG-5).
	const wait = 600
	ok(t, a.e.SetupBreakGlass(ctx, a.d, vault, b.d.Log().Account(), logs.RoleRead, wait, 900))
	_, err = b.e.RequestAccess(ctx, b.d, b.s, access.Params{Vault: vault, Mode: access.ModeBreakGlass,
		Role: logs.RoleRead, Reason: "incident"})
	ok(t, err)
	rel, err := a.e.ReleaseBreakGlass(ctx, a.d, a.s, vault)
	ok(t, err)
	if len(rel) != 0 {
		t.Fatalf("released before the waiting period: %+v", rel)
	}
	now += wait
	rel, err = a.e.ReleaseBreakGlass(ctx, a.d, a.s, vault)
	ok(t, err)
	if len(rel) != 1 || rel[0].Until != now+900 {
		t.Fatalf("release %+v", rel)
	}
	if titles, err := b.titles(vault); err != nil || len(titles) != 1 {
		t.Fatalf("bob after the release: %v %v", titles, err)
	}
	if vs, err := a.e.AccessRequests(ctx, a.s, vault); err != nil || len(vs) != 0 {
		t.Fatalf("requests left at the server: %+v %v", vs, err)
	}
}
