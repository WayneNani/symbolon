package devicelayer

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// bobFork forks bob's account log for the device (03 FR-12): a copy of bob's device appends an entry that the server
// shows only to the device, whose pin of bob moves there; bob then writes at that seq on the main branch and
// resolves the fork with a recovery code.
func (w *world) bobFork() {
	w.t.Helper()
	codes, out, err := w.bobD.AddRecoveryCodes()
	must(w.t, err)
	must(w.t, w.bobEng.Publish(w.ctx, out))
	ghost, err := account.Restore(w.bobD.Log(), w.bobD.Saved(), account.Options{Platform: platform(),
		Storage: logs.StorageSoftware, Name: "bob", Now: w.clock})
	must(w.t, err)
	gout, err := ghost.AddCredential([]byte("ghost"), "ghost")
	must(w.t, err)
	branch := w.srv.Clone()
	en := gout.Account[0]
	must(w.t, branch.Session(w.bob).AppendLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.bob},
		sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
	w.tr.Transport = branch.Session(w.d.Log().Account())
	_, err = w.eng.Contact(w.ctx, w.bob)
	must(w.t, err)
	w.tr.Transport = w.srv.Session(w.d.Log().Account())
	out, err = w.bobD.AddCredential([]byte("main"), "main")
	must(w.t, err)
	must(w.t, w.bobEng.Publish(w.ctx, out))
	r, err := w.bobEng.PrepareResolution(w.ctx, w.bobD, ghost.Log().Entries())
	must(w.t, err)
	out, err = w.bobD.ResolveFork(r.Params(codes[0], nil))
	must(w.t, err)
	must(w.t, w.bobEng.PublishResolution(w.ctx, r, out))
}

// withTransparency opens the device's engine again with a transparency transport.
func (w *world) withTransparency(tt sync.TransparencyTransport) {
	w.t.Helper()
	e, err := sync.Open(sync.Config{Transport: w.tr, Store: w.estore, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: w.d, Holder: w.d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock, Transparency: tt})
	must(w.t, err)
	w.eng = e
}

// failingTree is a transparency transport whose tree head cannot be fetched.
type failingTree struct{ sync.TransparencyTransport }

func (failingTree) GetTreeHead(context.Context, string) (tlog.Served, error) {
	return tlog.Served{}, errInjected
}

// TestAcceptPeerResolution (03 FR-12, 20 TL-7a): the pin moves to the resolved branch and the switch is acknowledged
// in the transparency view; a failing acknowledgement is a notice, an engine without transparency acknowledges
// nothing, and a refused move is the engine's error.
func TestAcceptPeerResolution(t *testing.T) {
	yes := func(f sync.PeerFork) bool { return f.Resolved() }
	for _, c := range []struct {
		name   string
		tt     func(w *world) sync.TransparencyTransport
		notice bool
	}{
		{"no transparency", nil, false},
		{"acknowledged", func(w *world) sync.TransparencyTransport { return w.srv.Session(w.d.Log().Account()) }, false},
		{"failing tree", func(w *world) sync.TransparencyTransport {
			return failingTree{w.srv.Session(w.d.Log().Account())}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.bobFork()
			if c.tt != nil {
				w.withTransparency(c.tt(w))
			}
			s := w.session()
			if err := s.AcceptPeerResolution(w.ctx, logs.NewID(), yes); err == nil {
				t.Fatal("moved the pin of an account that is not pinned")
			}
			must(t, s.AcceptPeerResolution(w.ctx, w.bob, yes))
			if p, _ := w.eng.Pin(w.bob); p.Seen != w.bobD.Log().Head() {
				t.Fatalf("pin %+v", p)
			}
			if got := len(w.notices) > 0 && strings.Contains(w.notices[0], "described"); got != c.notice {
				t.Fatalf("notices %v", w.notices)
			}
		})
	}
}
