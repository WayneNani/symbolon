package sync_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestPeerLogTransportFailure: a transport failure while fetching a signer's account log stays fail closed (the
// replay refuses the entry as an unauthorised signer, SR-2) but names the failed fetch first (sync.ErrPeerLog with
// the transport's error); a direct fetch reports it once.
func TestPeerLogTransportFailure(t *testing.T) {
	f := newFam(t)
	a := f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b)
	b.mustRead(t, v, 1)
	a.grant(t, v, logs.RoleRead, c) // a new entry signed by alice that bob has not validated yet
	s := b.withSpy()
	s.getLog = func(id logs.LogID, _ uint64) error {
		if id.Kind == logs.KindAccount && id.ID == acct(a) {
			return errBoom
		}
		return nil
	}
	err := b.e.SyncVaultLog(f.w.ctx, v)
	want(t, err, sync.ErrPeerLog, logs.ErrUnauthorised, errBoom)
	if msg := err.Error(); !strings.HasPrefix(msg, string(sync.ErrPeerLog)) || !strings.Contains(msg, "boom") ||
		!strings.Contains(msg, "SR-2") {
		t.Fatalf("message %q", msg)
	}
	_, err = b.e.Contact(f.w.ctx, acct(a))
	want(t, err, sync.ErrPeerLog, errBoom)
	if n := strings.Count(err.Error(), string(sync.ErrPeerLog)); n != 1 {
		t.Fatalf("direct fetch: %q", err)
	}
	// Bytes that do not decode are a malformed log, not a failed fetch.
	b.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindAccount && id.ID == acct(a) {
			return [][]byte{{0xff}}
		}
		return out
	}})
	err = b.e.SyncVaultLog(f.w.ctx, v)
	want(t, err, logs.ErrMalformed)
	if errors.Is(err, sync.ErrPeerLog) {
		t.Fatalf("malformed log reported as a failed fetch: %v", err)
	}
	b.withRewriter(&rewriter{})
	ok(t, b.e.SyncVaultLog(f.w.ctx, v))
}

// freshDevice opens a new engine with an empty client state for x's account device (a fresh device of the same
// account: no pins, no high-water marks) over tr, and loads its keyring.
func freshDevice(t testing.TB, x *dev, tr sync.Transport) *dev {
	t.Helper()
	y := x.w.device(x.d, tr, sync.JoinedGenesis)
	_, err := y.e.LoadKeyring(x.w.ctx, x.d)
	ok(t, err)
	return y
}

// former builds the scenario of OI-59: bob rotated once (so the identity alice grants him first appears at seq 1
// of his log), alice shares a vault with him, revokes him and removes him from the org; they share nothing any
// more. It returns bob and the length of his log at that moment (the prefix alice keeps reading, 05 SH-2a).
func former(t *testing.T, f *fam, v logs.ID) (*dev, uint64) {
	t.Helper()
	w, a := f.w, f.a
	b := f.join(t, "bob")
	rotate(t, b)
	a.grant(t, v, logs.RoleRead, b)
	b.mustRead(t, v, 1)
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, f.org.Org, acct(b))))
	return b, b.d.Log().Len()
}

// TestFormerMemberPrefix (05 SH-2a, 03 VL-3a, OI-59): a fresh device of alice validates a vault whose log names bob
// in a grant and a revoke after the two stopped sharing anything. The server serves alice only the prefix of bob's
// log up to that moment; it holds the granted identity, and the client needs nothing after it. Without the prefix
// (the rule before OI-59) the vault does not validate; a prefix that ends before the granted identity fails
// closed; a longer log validates as usual.
func TestFormerMemberPrefix(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	v := a.sharedVault(t)
	b, cut := former(t, f, v)
	rotate(t, b) // after the cut: alice does not learn it
	if b.d.Log().Len() <= cut {
		t.Fatal("bob's log did not grow")
	}
	bobLog := logs.LogID{Kind: logs.KindAccount, ID: acct(b)}
	served, err := a.tr.GetLog(w.ctx, bobLog, 0)
	ok(t, err)
	if uint64(len(served)) != cut {
		t.Fatalf("alice reads %d entries of bob's log, want the prefix of %d", len(served), cut)
	}

	// The honest server: the prefix validates the vault on a fresh device; its copy of bob's log ends at the cut.
	y := freshDevice(t, a, a.tr)
	y.mustRead(t, v, 1)
	pin, found := y.e.Pin(acct(b))
	if !found || pin.Seen.Seq != cut-1 {
		t.Fatalf("pin of bob %+v %v, want seen at %d", pin, found, cut-1)
	}

	// Only the prefix decides: withheld (NotFound, as before OI-59) the vault does not validate.
	withheld := freshDevice(t, a, goneLog{Transport: a.tr, gone: acct(b)})
	_, err = withheld.read(v)
	want(t, err, sync.ErrPeerLog, logs.ErrUnauthorised, sync.ErrNotFound)

	// A prefix that ends before the granted identity fails closed (VL-3), on a fresh device and on one that holds
	// the high-water mark (a rollback).
	short := func(id logs.LogID, out [][]byte) [][]byte {
		if id == bobLog {
			return out[:min(len(out), 1)]
		}
		return out
	}
	z := freshDevice(t, a, a.tr)
	z.withRewriter(&rewriter{log: short})
	_, err = z.read(v)
	want(t, err, logs.ErrMalformed)
	y.withRewriter(&rewriter{log: short})
	_, err = y.read(v)
	want(t, err, sync.ErrRollback)

	// A server that serves more than the prefix (privacy, not security): the client validates it as usual.
	long := func(id logs.LogID, out [][]byte) [][]byte {
		if id != bobLog {
			return out
		}
		all, err := w.srv.Session(acct(b)).GetLog(w.ctx, id, 0)
		ok(t, err)
		return all
	}
	l := freshDevice(t, a, a.tr)
	l.withRewriter(&rewriter{log: long})
	l.mustRead(t, v, 1)
	if pin, _ := l.e.Pin(acct(b)); pin.Seen.Seq != b.d.Log().Len()-1 {
		t.Fatalf("pin of bob after the longer log %+v", pin)
	}

	// Nothing is relaxed for a current member: carol (granted, sharing the org and the vault) is read in full, and a
	// prefix of her log fails exactly as before (VL-3 on a fresh device, a rollback below the high-water mark).
	c := f.join(t, "carol")
	rotate(t, c)
	a.grant(t, v, logs.RoleRead, c)
	carolLog := logs.LogID{Kind: logs.KindAccount, ID: acct(c)}
	if all, err := a.tr.GetLog(w.ctx, carolLog, 0); err != nil || uint64(len(all)) != c.d.Log().Len() {
		t.Fatalf("alice reads %d entries of carol's log (%v), want all", len(all), err)
	}
	cur := freshDevice(t, a, a.tr)
	cur.mustRead(t, v, 1)
	carolShort := func(id logs.LogID, out [][]byte) [][]byte {
		if id == carolLog {
			return out[:min(len(out), 1)]
		}
		return out
	}
	cur.withRewriter(&rewriter{log: carolShort})
	_, err = cur.read(v)
	want(t, err, sync.ErrRollback)
	cf := freshDevice(t, a, a.tr)
	cf.withRewriter(&rewriter{log: carolShort})
	_, err = cf.read(v)
	want(t, err, logs.ErrMalformed)
}

// TestVaultHistoryLaterJoiner (05 SH-2b, 03 VL-3a, OI-80): carol joins the org and the vault only after bob was
// revoked and left the org, so she never shared anything with him. The server serves her the prefix of bob's log
// up to the end of his vault membership; her device validates the vault log, whose grant and revoke name bob, with
// the client unchanged. Withheld (the rule before OI-80) the vault does not validate; a prefix that ends before the
// granted identity fails closed; a longer log validates as usual.
func TestVaultHistoryLaterJoiner(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	v := a.sharedVault(t)
	b, cut := former(t, f, v)
	rotate(t, b) // after he left: carol does not learn it
	c := f.join(t, "carol")
	a.grant(t, v, logs.RoleRead, c)
	bobLog := logs.LogID{Kind: logs.KindAccount, ID: acct(b)}
	served, err := c.tr.GetLog(w.ctx, bobLog, 0)
	ok(t, err)
	if uint64(len(served)) != cut || b.d.Log().Len() <= cut {
		t.Fatalf("carol reads %d of %d entries of bob's log, want the prefix of %d", len(served), b.d.Log().Len(), cut)
	}
	c.mustRead(t, v, 1)
	if pin, found := c.e.Pin(acct(b)); !found || pin.Seen.Seq != cut-1 {
		t.Fatalf("pin of bob %+v %v, want seen at %d", pin, found, cut-1)
	}

	withheld := freshDevice(t, c, goneLog{Transport: c.tr, gone: acct(b)})
	withheld.accepts(a)
	_, err = withheld.read(v)
	want(t, err, sync.ErrPeerLog, logs.ErrUnauthorised, sync.ErrNotFound)

	short := func(id logs.LogID, out [][]byte) [][]byte {
		if id == bobLog {
			return out[:min(len(out), 1)]
		}
		return out
	}
	z := freshDevice(t, c, c.tr)
	z.accepts(a)
	z.withRewriter(&rewriter{log: short})
	_, err = z.read(v)
	want(t, err, logs.ErrMalformed)
	c.withRewriter(&rewriter{log: short})
	_, err = c.read(v)
	want(t, err, sync.ErrRollback)

	long := func(id logs.LogID, out [][]byte) [][]byte {
		if id != bobLog {
			return out
		}
		all, err := w.srv.Session(acct(b)).GetLog(w.ctx, id, 0)
		ok(t, err)
		return all
	}
	l := freshDevice(t, c, c.tr)
	l.accepts(a)
	l.withRewriter(&rewriter{log: long})
	l.mustRead(t, v, 1)
	if pin, _ := l.e.Pin(acct(b)); pin.Seen.Seq != b.d.Log().Len()-1 {
		t.Fatalf("pin of bob after the longer log %+v", pin)
	}
}

// goneLog answers every fetch of one account's log with sync.ErrNotFound (an account the caller may not read).
type goneLog struct {
	sync.Transport
	gone logs.ID
}

func (g goneLog) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if id.Kind == logs.KindAccount && id.ID == g.gone {
		return nil, sync.ErrNotFound
	}
	return g.Transport.GetLog(ctx, id, from)
}
