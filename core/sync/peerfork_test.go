package sync_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// logEdit rewrites the served entries of one log (a server that serves another branch or a broken one).
type logEdit struct {
	sync.Transport
	id   logs.LogID
	edit func([][]byte) [][]byte
}

func (l *logEdit) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	raw, err := l.Transport.GetLog(ctx, id, from)
	if err == nil && id == l.id && l.edit != nil {
		raw = l.edit(raw)
	}
	return raw, err
}

// swap is a transport whose server can be exchanged while an engine uses it.
type swap struct{ sync.Transport }

// hasLogCopy reports whether the state holds a copy of a log that ends at its mark (07 CS-16).
func hasLogCopy(st *sync.ClientState, id logs.LogID) bool {
	for _, c := range st.Copies {
		if c.Log == id {
			return true
		}
	}
	return false
}

// peerForked is a fork of a pinned account's log (03 FR-12): account X (laptop x, phone y) shares a vault with zoe
// (z). The server shows y and zoe a branch A on which y adds a credential and then either a second one or, with
// removeCode, removes codes[1] (and rotates); zoe's pin of X moves to A's head. Then the server serves the main
// branch B, on which x adds a credential at A's first entry's seq (the fork point). onA are A's account entries.
func peerForked(t *testing.T, removeCode bool) (w *world, x, y, z *dev, v *sharedVault, onA []*logs.Entry, codes []string) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	z = w.create("zoe")
	sw := &swap{Transport: z.tr}
	z.tr = sw
	z.reopen()
	v = share(t, x, z)
	y = x.pair("phone")
	_, err = z.e.Contact(w.ctx, acct(x))
	ok(t, err)
	branch := w.srv.Clone()
	o, err := y.d.AddCredential([]byte("y1"), "y1")
	ok(t, err)
	ok(t, y.e.Publish(w.ctx, o))
	onA = append(onA, o.Account...)
	if removeCode {
		o, err = y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), codeAuthority(t, y.d.Log(), codes[1]))
	} else {
		o, err = y.d.AddCredential([]byte("y2"), "y2")
	}
	ok(t, err)
	ok(t, y.e.Publish(w.ctx, o))
	onA = append(onA, o.Account...)
	_, err = z.e.Contact(w.ctx, acct(x))
	ok(t, err)
	if p, _ := z.e.Pin(acct(x)); p.Seen != onA[len(onA)-1].Ref() {
		t.Fatal("setup: zoe's pin is not at A's head")
	}
	w.srv = branch
	x.tr, y.tr = branch.Session(acct(x)), branch.Session(acct(x))
	sw.Transport = branch.Session(acct(z)) // zoe's engine keeps its copy of A in memory
	x.reopen()
	y.reopen()
	o, err = x.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, o))
	return w, x, y, z, v, onA, codes
}

// TestPeerFork (03 FR-12, OI-189): a fork of a pinned account's log stops the pin; a sync never moves it; the fork is
// shown with the safety number; the pin moves only to a branch that resolves the fork against the pinned branch, and
// only on the user's yes; afterwards the account validates again, also after a restart.
func TestPeerFork(t *testing.T) {
	w, x, _, z, _, onA, codes := peerForked(t, false)
	before, _ := z.e.Pin(acct(x))
	_, err := z.e.Contact(w.ctx, acct(x)) // B ends below the pin: a rollback (FR-2)
	want(t, err, sync.ErrRollback)
	if p, _ := z.e.Pin(acct(x)); p.Seen != onA[1].Ref() {
		t.Fatal("a fork moved the pin")
	}
	sn, err := z.e.SafetyNumber(acct(x))
	ok(t, err)
	f, err := z.e.PeerForkOf(w.ctx, acct(x))
	ok(t, err)
	if f.Account != acct(x) || f.Seq != onA[0].Seq || f.Own.Hash() != onA[0].Hash() || f.Served == nil ||
		len(f.OwnSigners) != 1 || len(f.ServedSigners) != 1 || f.OwnHead != onA[1].Ref() ||
		f.ServedHead != x.d.Log().Head() || f.SafetyNumber != sn || f.Resolved() || f.ResolveSigners != nil {
		t.Fatalf("fork shown: %+v", f)
	}
	// Without a resolution the user is not asked.
	asked := func(sync.PeerFork) bool { t.Fatal("asked"); return true }
	want(t, z.e.AcceptPeerResolution(w.ctx, acct(x), asked), logs.ErrFork)

	resolve(t, w, x, onA[0].Ref(), codes[0])
	_, err = z.e.Contact(w.ctx, acct(x)) // a sync never moves the pin (FR-2)
	want(t, err, sync.ErrFork, logs.ErrFork)
	f, err = z.e.PeerForkOf(w.ctx, acct(x))
	ok(t, err)
	if !f.Resolved() || len(f.ResolveSigners) != 1 || f.ServedHead != x.d.Log().Head() {
		t.Fatalf("resolution shown: %+v", f)
	}
	var shown sync.PeerFork
	want(t, z.e.AcceptPeerResolution(w.ctx, acct(x), func(f sync.PeerFork) bool { shown = f; return false }),
		sync.ErrDeclined)
	if shown.Resolve != f.Resolve {
		t.Fatalf("asked with %+v", shown)
	}
	if p, _ := z.e.Pin(acct(x)); p.Seen != onA[1].Ref() {
		t.Fatal("a declined resolution moved the pin")
	}
	ok(t, z.e.AcceptPeerResolution(w.ctx, acct(x), func(sync.PeerFork) bool { return true }))
	st := z.e.State()
	if !hasLogCopy(st, logs.LogID{Kind: logs.KindAccount, ID: acct(x)}) {
		t.Fatal("no copy of the accepted branch")
	}
	p, _ := z.e.Pin(acct(x))
	if p.Seen != x.d.Log().Head() || p.State != before.State || p.Account != before.Account {
		t.Fatalf("pin %+v", p)
	}
	sw := st.Switches[len(st.Switches)-1]
	if sw.Abandoned != onA[0].Ref() || sw.Resolve != f.Resolve || sw.Log == nil ||
		*sw.Log != (logs.LogID{Kind: logs.KindAccount, ID: acct(x)}) {
		t.Fatalf("switch %+v", sw)
	}
	_, err = z.e.Contact(w.ctx, acct(x)) // the pin validates again (the vault waits for x's re-anchoring, AN-1)
	ok(t, err)
	_, err = z.e.PeerForkOf(w.ctx, acct(x))
	want(t, err, sync.ErrInvalid) // nothing left to resolve
	z.reopen()
	_, err = z.e.Contact(w.ctx, acct(x))
	ok(t, err)
	if n := len(z.e.State().Switches); n != len(st.Switches) {
		t.Fatalf("switches after a restart: %d", n)
	}
	// Without a copy a log that holds the pin is no fork either (a state written before the copies existed).
	z.resealState(func(s *sync.ClientState) { s.Copies = nil })
	_, err = z.e.PeerForkOf(w.ctx, acct(x))
	want(t, err, sync.ErrInvalid)
}

// TestPeerForkRefusals: the own account, an account that is not pinned, a pin without a copy or with a fork before
// the copy, a changed genesis kid, a served branch that does not replay, a served log that ends before the fork, a
// resolution that does not hold against the pinned branch and transport failures.
func TestPeerForkRefusals(t *testing.T) {
	yes := func(sync.PeerFork) bool { return true }
	w, x, _, z, _, onA, codes := peerForked(t, false)
	xl := logs.LogID{Kind: logs.KindAccount, ID: acct(x)}
	_, err := z.e.PeerForkOf(w.ctx, acct(z))
	want(t, err, sync.ErrInvalid)
	want(t, z.e.AcceptPeerResolution(w.ctx, logs.NewID(), yes), sync.ErrNotFound)
	z.withFaults(failOn("GetLog", acct(x)))
	_, err = z.e.PeerForkOf(w.ctx, acct(x))
	want(t, err, errBoom)
	z.tr = w.srv.Session(acct(z))

	// A copy that starts shortly before the fork point compares as well.
	z.resealState(func(s *sync.ClientState) {
		for i := range s.Copies {
			if s.Copies[i].Log == xl {
				s.Copies[i].Entries = s.Copies[i].Entries[len(s.Copies[i].Entries)-3:]
			}
		}
	})
	f, err := z.e.PeerForkOf(w.ctx, acct(x))
	ok(t, err)
	if f.Seq != onA[0].Seq || f.Own.Hash() != onA[0].Hash() {
		t.Fatalf("fork with a short copy: %+v", f)
	}
	// Without a copy, and with a copy that starts after the fork point.
	for _, c := range []struct {
		name string
		keep int
	}{{"fork before the copy", 1}, {"no copy", 0}} {
		name, keep := c.name, c.keep
		z.resealState(func(s *sync.ClientState) {
			for i := range s.Copies {
				if s.Copies[i].Log == xl {
					s.Copies[i].Entries = s.Copies[i].Entries[len(s.Copies[i].Entries)-keep:]
				}
			}
			if keep == 0 {
				s.Copies = nil
			}
		})
		_, err = z.e.PeerForkOf(w.ctx, acct(x))
		if !errors.Is(err, sync.ErrNoCopy) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// A served genesis kid other than the pinned one is a key change (PN-3), not a fork.
	w2, x2, _, z2, _, _, _ := peerForked(t, false)
	z2.resealState(func(s *sync.ClientState) {
		for i := range s.Peers {
			if s.Peers[i].Account.Account == acct(x2) {
				s.Peers[i].Account.Genesis = crypto.Kid{1}
			}
		}
	})
	_, err = z2.e.PeerForkOf(w2.ctx, acct(x2))
	want(t, err, crypto.ErrKeyChanged)
	// A readable account that is not pinned.
	z2.resealState(func(s *sync.ClientState) {
		s.Peers = slices.DeleteFunc(s.Peers, func(p sync.Pin) bool { return p.Account.Account == acct(x2) })
		s.Copies = nil
	})
	_, err = z2.e.PeerForkOf(w2.ctx, acct(x2))
	want(t, err, sync.ErrNotFound)

	// A served branch that does not replay is refused before anything is shown.
	w, x, _, z, _, onA, codes = peerForked(t, false)
	xl = logs.LogID{Kind: logs.KindAccount, ID: acct(x)}
	edit := &logEdit{Transport: z.tr, id: xl, edit: func(raw [][]byte) [][]byte { return append(raw[:1], raw[2:]...) }}
	z.tr = edit
	z.reopen()
	_, err = z.e.PeerForkOf(w.ctx, acct(x))
	want(t, err, logs.ErrChain)
	// A served entry with a signature of an unknown key: the replay refuses it, whatever the copy says.
	edit.edit = func(raw [][]byte) [][]byte {
		out := slices.Clone(raw)
		e, err := logs.Decode(out[len(out)-1])
		ok(t, err)
		e.Sigs = nil
		out[len(out)-1] = e.Sign(crypto.GenerateAuthorityKeys()).Encode()
		return out
	}
	_, err = z.e.PeerForkOf(w.ctx, acct(x))
	want(t, err, logs.ErrUnauthorised)
	// A served log that ends before the fork point (a rollback): shown without a served entry, not resolved.
	edit.edit = func(raw [][]byte) [][]byte { return raw[:onA[0].Seq] }
	f, err = z.e.PeerForkOf(w.ctx, acct(x))
	ok(t, err)
	if f.Served != nil || f.ServedSigners != nil || f.Resolved() {
		t.Fatalf("rollback shown as %+v", f)
	}
	want(t, z.e.AcceptPeerResolution(w.ctx, acct(x), yes), logs.ErrFork)
	edit.edit = nil

	// A resolution that does not hold against the pinned branch (FR-5): signed by the code that A removed (the
	// server and a stolen code), or by another code without carrying A's removal over.
	for _, code := range []int{1, 0} {
		w, x, _, z, _, onA, codes = peerForked(t, true)
		resolve(t, w, x, onA[0].Ref(), codes[code])
		f, err = z.e.PeerForkOf(w.ctx, acct(x))
		ok(t, err)
		if f.Resolved() {
			t.Fatalf("code %d: the resolution was accepted", code)
		}
		err = z.e.AcceptPeerResolution(w.ctx, acct(x), yes)
		want(t, err, sync.ErrFork, logs.ErrFork)
		if re := (*logs.RuleError)(nil); !errors.As(err, &re) || re.Rule != "FR-5" {
			t.Fatalf("code %d: refusal %v", code, err)
		}
		if p, _ := z.e.Pin(acct(x)); p.Seen != onA[len(onA)-1].Ref() {
			t.Fatalf("code %d: the pin moved", code)
		}
	}
}

// TestPeerForkTransparency (20 TL-7a for a moved pin): the server logged both branches of the pinned account's log;
// after the user moved the pin the account's conflicts are acknowledged and its positions of the fork waived, and the
// waiver survives an acknowledgement of the tree (TL-7).
func TestPeerForkTransparency(t *testing.T) {
	w, x, _, z, _, onA, codes := peerForked(t, false)
	for _, e := range onA { // the server logged A's entries as well (it showed them to y and zoe)
		w.srv.LogLeaf(acct(x), e.Seq, e.Hash())
	}
	tt := &tl{s: w.srv.Session(acct(z))}
	z.reopenWith(tt)
	want(t, z.e.AcknowledgePeerSwitch(w.ctx, acct(x)), sync.ErrInvalid) // no switch of the pin yet
	resolve(t, w, x, onA[0].Ref(), codes[0])
	ok(t, z.e.AcceptPeerResolution(w.ctx, acct(x), func(sync.PeerFork) bool { return true }))
	_, err := z.e.SyncTransparency(w.ctx)
	want(t, err, sync.ErrTransparency)
	ok(t, z.e.AcknowledgePeerSwitch(w.ctx, acct(x)))
	st, err := z.e.SyncTransparency(w.ctx)
	ok(t, err)
	if st.Alarm != nil || len(st.Conflicts) == 0 {
		t.Fatalf("after the switch %+v", st)
	}
	ok(t, z.e.AcceptTransparency(w.ctx))
	_, err = z.e.SyncTransparency(w.ctx)
	ok(t, err)
	// The own account has no switch: nothing to acknowledge.
	want(t, z.e.AcknowledgeSwitch(w.ctx), sync.ErrInvalid)
}
