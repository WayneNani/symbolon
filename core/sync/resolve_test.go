package sync_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// codeAuthority returns the id of the recovery authority of l that a code derives.
func codeAuthority(t *testing.T, l *logs.AccountLog, code string) logs.ID {
	t.Helper()
	secret, err := crypto.ParseCode(code)
	ok(t, err)
	for _, a := range l.Authorities() {
		k, err := crypto.DeriveAuthorityKeysOf(testGen(), secret, a.ID[:])
		ok(t, err)
		if a.Kind == logs.AuthorityRecovery && k.Kid() == a.Kid() {
			return a.ID
		}
	}
	t.Fatal("no recovery authority for the code")
	return logs.ID{}
}

// resolveWorld: laptop x and phone y (a tablet was paired and removed before). y removes the recovery authority of codes[1] and rotates; the server
// acknowledged that and then withheld it (y's acknowledged copy, branch A). x removed codes[2] and rotated at the
// same position (branch B, served). y stops with the fork (FR-4). It returns the first differing seq.
func resolveWorld(t *testing.T) (w *world, x, y *dev, codes []string, f uint64) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	// A removed device on both branches: its envelopes are not recovery envelopes.
	tablet := x.pair("tablet")
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), tablet.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y = x.pair("phone")
	f = x.d.Log().Len()
	offline, err := y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), codeAuthority(t, y.d.Log(), codes[1]))
	ok(t, err)
	ok(t, y.d.Acknowledge(offline.Account[len(offline.Account)-1].Ref()))
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), codeAuthority(t, x.d.Log(), codes[2]))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork)
	return w, x, y, codes, f
}

// TestResolveForkAbandonedBranch (05 §5, OI-66): y stands on the abandoned branch and keeps the served one with a
// recovery code. The resolution carries y's removal over, the switch is recorded with the mark on the new branch,
// and x adopts the rotation.
func TestResolveForkAbandonedBranch(t *testing.T) {
	w, x, y, codes, f := resolveWorld(t)
	own, _ := y.d.Log().Entry(f)
	r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	ok(t, err)
	// y signed the abandoned entries itself; the rotate's identity names no authority.
	if !r.Switch || r.Seq != f || r.Own.Hash() != own.Hash() || r.Abandoned != nil || len(r.Remove) != 0 ||
		len(r.Envelopes) == 0 || len(r.OwnSigners) != 1 || r.Served.Type != logs.TypeRemoveAuthority {
		t.Fatalf("prepared: %+v", r)
	}
	// Only the envelopes of active recovery authorities of the kept branch (05 §4 steps 4–6).
	keep, err := logs.ReplayAccount(x.d.Log().Account(), r.Keep)
	ok(t, err)
	for k := range r.Envelopes {
		a, active := keep.ActiveByKid(k.Recipient)
		if !active || a.Kind != logs.AuthorityRecovery {
			t.Fatalf("envelope of %v", a)
		}
	}
	out, err := y.d.ResolveFork(r.Params(codes[3], r.Remove))
	ok(t, err)
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	st := y.e.State()
	if len(st.Switches) != 1 || st.Switches[0].Abandoned != own.Ref() || st.Logs.Account != y.d.Log().Head() ||
		st.Switches[0].Resolve != out.Account[0].Ref() {
		t.Fatalf("switch: %+v, mark %+v", st.Switches, st.Logs.Account)
	}
	if !y.d.AKCurrent() || y.d.Forked() || len(y.d.Pending()) != 0 {
		t.Fatal("device after the resolution")
	}
	y.reopen()
	if len(y.e.State().Switches) != 1 {
		t.Fatal("switch not persisted")
	}
	_, err = x.e.Sync(w.ctx)
	ok(t, err)
	if !x.d.AKCurrent() || x.d.AKEpoch() != y.d.AKEpoch() {
		t.Fatal("x did not adopt the resolution's rotation")
	}
	if a, _ := x.d.Log().Authority(codeAuthority(t, y.d.Log(), codes[1])); !a.Removed {
		t.Fatal("the removal of the abandoned branch was not carried over")
	}
	// Nothing left to resolve.
	_, err = y.e.PrepareResolution(w.ctx, y.d, nil)
	want(t, err, sync.ErrInvalid)
}

// TestResolveForkReported (05 §5, OI-66): x stands on the served branch and resolves the fork y reported with y's
// branch. y's device is pre-selected for removal (it signed the abandoned entries); the user keeps it. No switch is
// recorded on x; y accepts the resolution (FR-5: the removal is carried over).
func TestResolveForkReported(t *testing.T) {
	w, x, y, codes, f := resolveWorld(t)
	_, err := x.e.PrepareResolution(w.ctx, x.d, nil)
	want(t, err, sync.ErrInvalid)
	branch := y.d.Log().Entries()
	_, err = x.e.PrepareResolution(w.ctx, x.d, branch[:f]) // a prefix of the served log: no fork
	want(t, err, sync.ErrInvalid)
	bob := w.create("bob")
	_, err = x.e.PrepareResolution(w.ctx, x.d, bob.d.Log().Entries()) // another account's log
	want(t, err, logs.ErrMalformed)
	// A device on the served branch holds no kept positions (07 CS-13a): an older one is cleared.
	x.resealState(func(st *sync.ClientState) { st.Kept = &sync.Kept{Abandoned: logs.LogRef{Seq: 1}} })
	r, err := x.e.PrepareResolution(w.ctx, x.d, branch)
	ok(t, err)
	if x.e.State().Kept != nil || r.Kept != nil {
		t.Fatal("kept positions on the served branch")
	}
	if r.Switch || r.Seq != f || !slices.Equal(r.Remove, []logs.ID{y.holder}) || len(r.Abandoned) != len(branch) {
		t.Fatalf("prepared: %+v", r)
	}
	out, err := x.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	ok(t, x.e.PublishResolution(w.ctx, r, out))
	if len(x.e.State().Switches) != 0 || x.e.State().Logs.Account != x.d.Log().Head() {
		t.Fatal("x recorded a switch")
	}
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	if !y.d.AKCurrent() || x.d.AKEpoch() != y.d.AKEpoch() {
		t.Fatal("y after accepting")
	}
}

// TestResolveForkNewDevice: z was paired on the abandoned branch only (offline on y's side, then withheld); the
// served branch never knew it. z resolves with a recovery code, which adds z to the kept branch first (05 §5 step 3).
func TestResolveForkNewDevice(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y := x.pair("phone")
	acct := x.d.Log().Account()
	n, err := account.StartPairing(acct, opts("tablet"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := y.d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, paired, err := y.d.ApprovePairing(req, emptyHandover(1))
	ok(t, err)
	ok(t, y.d.Acknowledge(paired.Account[0].Ref()))
	zd, _, err := n.Finish(*resp, y.d.Log().Entries())
	ok(t, err)
	out, err = x.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	z := w.device(zd, w.srv.Session(acct), sync.JoinedPairing)
	r, err := z.e.PrepareResolution(w.ctx, z.d, nil)
	ok(t, err)
	if !slices.Equal(r.Remove, []logs.ID{y.holder}) {
		t.Fatalf("pre-selected %v", r.Remove)
	}
	out, err = z.d.ResolveFork(r.Params(codes[0], nil))
	ok(t, err)
	if out.Account[0].Type != logs.TypeAddAuthority {
		t.Fatalf("first entry %s", out.Account[0].Type)
	}
	ok(t, z.e.PublishResolution(w.ctx, r, out))
	if st := z.e.State(); len(st.Switches) != 1 || st.Switches[0].Resolve != out.Account[1].Ref() {
		t.Fatalf("switch: %+v", st.Switches)
	}
	if !z.d.AKCurrent() {
		t.Fatal("z holds no current AK")
	}
}

// TestResolveForkFailures: transport failures, a served log that does not replay, a mark the copy does not hold,
// envelopes the server mislabels and a failed upload, which leaves the state unchanged.
func TestResolveForkFailures(t *testing.T) {
	w, x, y, codes, _ := resolveWorld(t)
	y.withFaults(failOn("GetLog"))
	_, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	want(t, err, errBoom)
	y.withFaults(failOn("GetLog", y.vault)) // the personal vault log
	_, err = y.e.PrepareResolution(w.ctx, y.d, nil)
	want(t, err, errBoom)
	y.withFaults(failOn("GetEnvelopes"))
	_, err = y.e.PrepareResolution(w.ctx, y.d, nil)
	want(t, err, errBoom)
	// Envelopes without a position or with a position beyond the log are ignored.
	rid := codeAuthority(t, x.d.Log(), codes[3])
	a, _ := x.d.Log().Authority(rid)
	kid := a.Kid()
	beyond := uint64(999)
	for _, seq := range []*uint64{nil, &beyond} {
		_, err = x.tr.PutEnvelope(w.ctx, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], LogSeq: seq, Payload: []byte{1}})
		ok(t, err)
	}
	y.reopen()
	r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	ok(t, err)
	// A failed upload leaves the state as it was; one whose entries landed but whose envelopes did not reports it.
	before := y.e.State()
	out, err := y.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	y.withFaults(failOn("AppendLog"))
	want(t, y.e.PublishResolution(w.ctx, r, out), errBoom)
	if st := y.e.State(); len(st.Switches) != 0 || st.Logs.Account != before.Logs.Account {
		t.Fatal("a failed upload changed the state")
	}
	y.withFaults(failOn("PutEnvelope")) // a wrap: before the entries (05 §6 step 3)
	want(t, y.e.PublishResolution(w.ctx, r, out), errBoom)
	if st := y.e.State(); len(st.Switches) != 0 || len(w.srv.Log(out.Account[0].Log)) != int(out.Account[0].Seq) {
		t.Fatal("the entries were uploaded without the wraps")
	}
	fl := y.withFaults(nil)
	fl.hook = func(op string, _ logs.ID) error {
		if op == "AppendLog" {
			fl.hook = failOn("PutEnvelope")
		}
		return nil
	}
	want(t, y.e.PublishResolution(w.ctx, r, out), errBoom)
	if st := y.e.State(); len(st.Switches) != 1 {
		t.Fatal("the switch was not recorded with the entries")
	}
	// The entries land, but the account log does not load afterwards: reported, the state stays as it was.
	w4, _, y4, codes4, _ := resolveWorld(t)
	r4, err := y4.e.PrepareResolution(w4.ctx, y4.d, nil)
	ok(t, err)
	out4, err := y4.d.ResolveFork(r4.Params(codes4[3], nil))
	ok(t, err)
	y4.withFaults(failOn("GetLog", y4.d.Log().Account())) // the account log only: the switch is not recorded
	want(t, y4.e.PublishResolution(w4.ctx, r4, out4), errBoom)
	if len(y4.e.State().Switches) != 0 {
		t.Fatal("a failed sync recorded the switch")
	}
	// A mark beyond the copy: rollback before anything is fetched further.
	w2, _, z, _, _ := resolveWorld(t)
	z.resealState(func(s *sync.ClientState) { s.Logs.Account = logs.LogRef{Seq: 40, Hash: logs.Hash{1}} })
	_, err = z.e.PrepareResolution(w2.ctx, z.d, nil)
	want(t, err, sync.ErrRollback)
	// A served personal vault log that does not replay against the kept branch (an entry of another account).
	w5, x5, y5, _, _ := resolveWorld(t)
	bob := w5.create("bob")
	pv := x5.e.VaultLog(x5.vault)
	last, _ := pv.Entry(pv.Len() - 1)
	bad5 := vaultEntry(t, x5.vault, last, bob, logs.TypeAnchor, logs.AnchorBody{})
	lh := last.Hash()
	ok(t, x5.tr.AppendLog(w5.ctx, logs.LogID{Kind: logs.KindVault, ID: x5.vault},
		sync.Append{Seq: bad5.Seq, Prev: &lh, Hash: bad5.Hash(), Bytes: bad5.Encode()}))
	_, err = y5.e.PrepareResolution(w5.ctx, y5.d, nil)
	want(t, err, logs.ErrUnauthorised)
	// A served log that does not replay.
	w3, x3, z3, _, _ := resolveWorld(t)
	served := x3.d.Log().Entries()
	bad := accountEntry(t, x3.d.Log().Account(), served[len(served)-1], logs.TypeAddCredential,
		logs.AddCredentialBody{CredentialID: []byte("c"), Name: []byte("n")}, crypto.GenerateAuthorityKeys())
	head := x3.d.Log().Head()
	ok(t, x3.tr.AppendLog(w3.ctx, logs.LogID{Kind: logs.KindAccount, ID: x3.d.Log().Account()},
		sync.Append{Seq: bad.Seq, Prev: &head.Hash, Hash: bad.Hash(), Bytes: bad.Encode()}))
	_, err = z3.e.PrepareResolution(w3.ctx, z3.d, nil)
	want(t, err, logs.ErrUnauthorised)
}

// servedWorld: x and y; y works on a branch the server acknowledged (offline runs against the server's current
// state, including y's syncs and heads) and then lost: the server is replaced by its snapshot from before, on which
// x removes codes[2] and rotates. y's mark and copies lie on its own branch.
func servedWorld(t *testing.T, offline func(y *dev)) (w *world, x, y *dev, codes []string) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y = x.pair("phone")
	y.write(logs.NewID(), login("before"))
	_, err = y.e.Sync(w.ctx)
	ok(t, err)
	snap := w.srv.Clone()
	offline(y)
	acct := x.d.Log().Account()
	w.srv = snap
	x.tr, y.tr = snap.Session(acct), snap.Session(acct)
	x.reopen()
	y.reopen()
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	_, err = x.e.Sync(w.ctx)
	ok(t, err)
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), codeAuthority(t, x.d.Log(), codes[2]))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork)
	return w, x, y, codes
}

// TestResolveForkDropsOwnEntries (FR-9, FR-10): y rotated on its lost branch (the personal vault's rotate is in its
// copy and its mark) and resolves: the mark moves to the kept branch, y's own personal-vault rotate of the abandoned
// branch is dropped and the resolution's personal rotate is appended.
func TestResolveForkDropsOwnEntries(t *testing.T) {
	w, x, y, codes := servedWorld(t, func(y *dev) {
		out, err := y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), y.d.Log().Authorities()[1].ID)
		ok(t, err)
		ok(t, y.e.Publish(y.w.ctx, out))
	})
	r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	ok(t, err)
	out, err := y.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	if len(y.e.Dropped()) != 1 || y.e.State().Logs.Account != y.d.Log().Head() {
		t.Fatalf("dropped %+v", y.e.Dropped())
	}
	// Without kept positions the switch still drops the own entries of the personal vault (FR-9).
	w2, _, y2, codes2 := servedWorld(t, func(y *dev) {
		out, err := y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), y.d.Log().Authorities()[1].ID)
		ok(t, err)
		ok(t, y.e.Publish(y.w.ctx, out))
	})
	r2, err := y2.e.PrepareResolution(w2.ctx, y2.d, nil)
	ok(t, err)
	out2, err := y2.d.ResolveFork(r2.Params(codes2[3], nil))
	ok(t, err)
	y2.resealState(func(st *sync.ClientState) { st.Kept = nil })
	ok(t, y2.e.PublishResolution(w2.ctx, r2, out2))
	if len(y2.e.Dropped()) != 1 {
		t.Fatalf("dropped without kept positions %+v", y2.e.Dropped())
	}
	_, err = x.e.Sync(w.ctx)
	ok(t, err)
	if x.e.VaultLog(x.vault).Epoch() != y.e.VaultLog(y.vault).Epoch() {
		t.Fatal("the resolution's personal rotate is missing")
	}
}

// TestResolveForkDropsHeads (FR-10): y wrote a head on its lost branch at an account position after the fork point;
// the switch drops the vault's head state.
func TestResolveForkDropsHeads(t *testing.T) {
	w, _, y, codes := servedWorld(t, func(y *dev) {
		out, err := y.d.AddCredential([]byte("y"), "y")
		ok(t, err)
		ok(t, y.e.Publish(y.w.ctx, out))
		y.write(logs.NewID(), login("lost"))
	})
	r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	ok(t, err)
	out, err := y.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	for _, h := range y.e.State().Heads {
		if h.Vault == y.vault {
			t.Fatal("the head state of the abandoned branch was kept")
		}
	}
}
