package harness_test

// Attack-matrix row "Fork of a pinned account's log" (OI-189, 03 FR-12): what the server can do to a co-member
// whose pin of an account stands on a branch the account later abandoned.

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// TestRule_FR_PeerResolution (03 FR-12, FR-5, FR-2): the server shows the phone of an account and the co-member bob
// a branch A on which the phone removes the recovery code codes[1]; then it serves everyone the main branch B, on
// which the laptop wrote at the fork point. Bob's pin stops and no sync moves it. A "resolution" the server builds
// with the removed code (it holds the code) is refused before bob is asked, and the pin stays. After the phone
// resolves the fork honestly (its resolution carries A's removal over), bob's pin still does not move on a sync; it
// moves only on bob's yes, keeps its state, and the account's log validates again.
func TestRule_FR_PeerResolution(t *testing.T) {
	n := newNet(t)
	laptop := n.create("laptop")
	codes, out, err := laptop.d.AddRecoveryCodes()
	noErr(t, err)
	noErr(t, laptop.e.Publish(n.ctx, out))
	bob := n.create("bob")
	shareVault(t, n, laptop, bob)
	phone := laptop.pair("phone")
	acct := n.acct(laptop.d)
	_, err = bob.e.Contact(n.ctx, acct)
	noErr(t, err)
	removed := codeAuthority(t, laptop.d.Log(), codes[1])

	// Branch A, shown to the phone and bob.
	n.srv.Add(harness.Fork([]string{"phone", "bob"}, n.back.Clone()))
	out, err = phone.d.AddCredential([]byte("p"), "p")
	noErr(t, err)
	noErr(t, phone.e.Publish(n.ctx, out))
	abandoned := out.Account[0]
	out, err = phone.d.RemoveAndRotate(logs.ReasonRemoval, phone.e.VaultLog(phone.vault), removed)
	noErr(t, err)
	noErr(t, phone.e.Publish(n.ctx, out))
	_, err = bob.e.Contact(n.ctx, acct)
	noErr(t, err)
	pinA, _ := bob.e.Pin(acct)
	if pinA.Seen != phone.d.Log().Head() {
		t.Fatal("setup: bob's pin is not on A")
	}
	n.srv.Reset()

	// Branch B: the laptop writes at the fork point. Bob's pin stops; a sync does not move it.
	out, err = laptop.d.AddCredential([]byte("l"), "l")
	noErr(t, err)
	noErr(t, laptop.e.Publish(n.ctx, out))
	_, err = bob.e.Contact(n.ctx, acct)
	wantAny(t, "pin on B", err, sync.ErrFork, sync.ErrRollback)
	stays := func(name string) {
		t.Helper()
		if p, _ := bob.e.Pin(acct); p != pinA {
			t.Fatalf("%s: the pin moved to %+v", name, p)
		}
	}
	stays("sync")

	// 1. The server forges a resolution with the code A removed: refused before bob is asked (FR-5).
	secret, err := crypto.ParseCode(codes[1])
	noErr(t, err)
	stolen, err := crypto.DeriveAuthorityKeysOf(testGen(), secret, removed[:])
	noErr(t, err)
	forged := next(t, acct, laptop.d.Log().Entries(), logs.TypeResolveFork,
		logs.ResolveForkBody{Abandoned: abandoned.Ref()}).Sign(stolen)
	n.srv.Add(harness.Inject(harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog, Kind: logs.KindAccount,
		ID: acct}, -1, forged.Encode()))
	f, err := bob.e.PeerForkOf(n.ctx, acct)
	noErr(t, err)
	if f.Resolved() || f.Seq != abandoned.Seq || f.Own.Hash() != abandoned.Hash() {
		t.Fatalf("forged resolution shown as %+v", f)
	}
	err = bob.e.AcceptPeerResolution(n.ctx, acct, func(sync.PeerFork) bool { t.Fatal("asked"); return true })
	wantAny(t, "forged resolution", err, logs.ErrFork)
	stays("forged resolution")
	n.srv.Reset()

	// 2. The phone resolves the fork from its branch with another code; the resolution carries A's removal over.
	_, err = phone.e.SyncAccount(n.ctx)
	wantAny(t, "phone on B", err, sync.ErrFork, sync.ErrRollback)
	r, err := phone.e.PrepareResolution(n.ctx, phone.d, nil)
	noErr(t, err)
	out, err = phone.d.ResolveFork(r.Params(codes[3], nil))
	noErr(t, err)
	noErr(t, phone.e.PublishResolution(n.ctx, r, out))
	_, err = bob.e.Contact(n.ctx, acct)
	wantAny(t, "resolved B", err, sync.ErrFork, sync.ErrRollback)
	stays("sync after the resolution")
	err = bob.e.AcceptPeerResolution(n.ctx, acct, func(f sync.PeerFork) bool { return !f.Resolved() })
	wantAny(t, "declined", err, sync.ErrDeclined)
	stays("declined")
	noErr(t, bob.e.AcceptPeerResolution(n.ctx, acct, func(f sync.PeerFork) bool { return f.Resolved() }))
	p, _ := bob.e.Pin(acct)
	if p.Seen != phone.d.Log().Head() || p.State != pinA.State || p.Account != pinA.Account {
		t.Fatalf("pin after the switch %+v", p)
	}
	_, err = bob.e.Contact(n.ctx, acct)
	noErr(t, err)
}
