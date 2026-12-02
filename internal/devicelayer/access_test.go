package devicelayer

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// listing is an access transport whose listing fails from the n-th call on (0: never).
type listing struct {
	sync.AccessTransport
	calls, failFrom int
}

func (l *listing) ListAccessRequests(ctx context.Context, v logs.ID) ([]sync.AccessRecord, error) {
	l.calls++
	if l.failFrom > 0 {
		if l.calls >= l.failFrom {
			return nil, errInjected
		}
	}
	return l.AccessTransport.ListAccessRequests(ctx, v)
}

// TestAccessFollowups (15 TG-6, BG-5, BG-6; OI-151): in the vaults the account administers, a due break-glass request
// is released, open requests are listed, an expired grant is revoked; vaults it does not administer and a read-only
// device are left alone; failures are reported per vault.
func TestAccessFollowups(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	v, err := w.eng.CreateVault(ctx, w.d, logs.VaultShared, &w.org)
	must(t, err)
	inv, err := w.eng.Invite(ctx, w.org)
	must(t, err)
	must(t, w.bobEng.JoinOrg(ctx, inv))
	_, err = w.eng.SyncOrg(ctx, w.org)
	must(t, err)
	must(t, w.eng.AddMember(ctx, w.d, w.org, w.bob))
	must(t, w.eng.SetupBreakGlass(ctx, w.d, v, w.bob, logs.RoleRead, 0, 900))
	bobAT := w.srv.Session(w.bob)
	_, err = w.bobEng.RequestAccess(ctx, w.bobD, bobAT, access.Params{Vault: v, Mode: access.ModeBreakGlass,
		Role: logs.RoleRead, Reason: "pager"})
	must(t, err)
	at := &listing{AccessTransport: w.srv.Session(w.d.Log().Account())}
	vaults := []logs.ID{w.secrets, w.shared, v}

	s := w.session()
	s.Writable = func() error { return logs.ErrUnconfirmed }
	if res := s.AccessFollowups(ctx, at, vaults); res != nil {
		t.Fatalf("a read-only device: %+v", res)
	}
	s = w.session()
	res := s.AccessFollowups(ctx, at, vaults)
	if len(res) != 2 || res[0].Vault != w.secrets || res[1].Vault != v || len(res[1].Released) != 1 ||
		res[1].Released[0].Responder != w.bob || len(res[1].Open) != 0 || res[0].Released != nil {
		t.Fatalf("results %+v", res)
	}
	until := res[1].Released[0].Until

	// Listing failures: before the releases, and after them.
	at.calls, at.failFrom = 0, 1
	res = s.AccessFollowups(ctx, at, vaults)
	if !errors.Is(res[1].ReleaseErr, errInjected) || res[1].ListErr != nil || res[1].Open != nil {
		t.Fatalf("release failure %+v", res[1])
	}
	at.calls, at.failFrom = 0, 2
	res = s.AccessFollowups(ctx, at, vaults)
	if res[1].ReleaseErr != nil || !errors.Is(res[1].ListErr, errInjected) || res[1].Open != nil {
		t.Fatalf("listing failure %+v", res[1])
	}
	at.failFrom = 0

	// The break-glass grant expires: its revocation fails once, then succeeds.
	w.now = until
	w.tr.fail["AppendLog"] = errInjected
	res = s.AccessFollowups(ctx, at, vaults)
	if !errors.Is(res[1].ExpireErr, errInjected) {
		t.Fatalf("expiry failure %+v", res[1])
	}
	delete(w.tr.fail, "AppendLog")
	res = s.AccessFollowups(ctx, at, vaults)
	if res[1].ExpireErr != nil {
		t.Fatalf("expiry %+v", res[1])
	}
	if p, ok := w.eng.VaultLog(v).Principal(w.bob); ok && p.RoleAt(w.eng.VaultLog(v).Head().Seq) != logs.RoleNone {
		t.Fatal("the expired grant stays")
	}

	// An open request of normal mode is listed.
	_, err = w.bobEng.RequestAccess(ctx, w.bobD, bobAT, access.Params{Vault: v, Mode: access.ModeRequest,
		Role: logs.RoleWrite, Reason: "audit"})
	must(t, err)
	res = s.AccessFollowups(ctx, at, vaults)
	if len(res[1].Open) != 1 || res[1].Open[0].Request.Reason != "audit" {
		t.Fatalf("open %+v", res[1].Open)
	}
}
