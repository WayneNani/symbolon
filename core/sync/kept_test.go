package sync_test

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// keptWorld (05 §5, OI-271): laptop x owns an org with member bob, an account-owned shared vault (bob reads it) and
// an org-owned vault; phone y synced all of them and wrote in the personal vault. y removes codes[1] and rotates on
// a branch the server acknowledged and then lost (resolveWorld); x removes codes[2], rotates and re-anchors on the
// served branch: an org anchor, vault rotations and heads in every vault, all by the identity that y's resolution
// will supersede.
type kept struct {
	w            *world
	x, y         *dev
	codes        []string
	org          logs.OrgRef
	shared, team logs.ID
	bob          *dev
}

func keptWorld(t *testing.T) *kept {
	t.Helper()
	f := newFam(t)
	k := &kept{w: f.w, x: f.a, org: f.org}
	w, x := k.w, k.x
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	k.codes = codes
	bob := f.join(t, "bob")
	k.bob = bob
	k.shared = x.sharedVault(t)
	x.grant(t, k.shared, logs.RoleRead, bob)
	k.team, err = x.e.CreateVault(w.ctx, x.d, logs.VaultShared, &k.org.Org)
	ok(t, err)
	_, err = x.e.SyncVault(w.ctx, k.team)
	ok(t, err)
	x.writeIn(k.team, logs.NewID(), login("team"))
	y := x.pair("phone")
	k.y = y
	_, err = y.e.SyncOrg(w.ctx, k.org.Org)
	ok(t, err)
	y.mustRead(t, k.shared, 1)
	y.mustRead(t, k.team, 1)
	y.write(logs.NewID(), login("before"))
	offline, err := y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), codeAuthority(t, y.d.Log(), codes[1]))
	ok(t, err)
	ok(t, y.d.Acknowledge(offline.Account[len(offline.Account)-1].Ref()))
	_, err = x.e.Sync(w.ctx) // the pre-rotation sync (05 §6 step 1)
	ok(t, err)
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), codeAuthority(t, x.d.Log(), codes[2]))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	ok(t, x.e.AnchorOrg(w.ctx, x.d, k.org.Org))
	for _, v := range []logs.ID{k.shared, k.team} {
		ok(t, x.e.RotateVault(w.ctx, x.d, v))
		x.mustRead(t, v, 1)
		x.writeIn(v, logs.NewID(), login("after"))
	}
	x.write(logs.NewID(), login("x after"))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork)
	return k
}

// resolve prepares y's resolution (with the given tampering of what the server serves, nil for none) and signs it.
func (k *kept) resolve(t *testing.T) (sync.Resolution, *account.Output) {
	t.Helper()
	r, err := k.y.e.PrepareResolution(k.w.ctx, k.y.d, nil)
	ok(t, err)
	out, err := k.y.d.ResolveFork(r.Params(k.codes[3], nil))
	ok(t, err)
	return r, out
}

// TestResolveForkKeptPositions (05 §5, 03 AN-2, OI-271): y resolves from the abandoned branch. Its positions of the
// kept branch, taken before the resolution, become its pre-rotation positions: it anchors the org log, rotates the
// vaults and writes in every vault at once, without waiting for x, and x accepts everything.
func TestResolveForkKeptPositions(t *testing.T) {
	k := keptWorld(t)
	w, x, y := k.w, k.x, k.y
	r, out := k.resolve(t)
	kp := r.Kept
	if kp == nil || kp.Abandoned != r.Own.Ref() || len(kp.Orgs) != 1 || len(kp.Vaults) != 3 || len(kp.Heads) != 3 {
		t.Fatalf("kept: %+v", kp)
	}
	if st := y.e.State(); st.Kept == nil || st.Kept.Abandoned != kp.Abandoned {
		t.Fatal("the kept positions are not in the state")
	}
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	st := y.e.State()
	if st.Kept != nil || len(st.Switches) != 1 || len(st.Switches[0].Heads) != 3 {
		t.Fatalf("after the switch: kept %+v, switches %+v", st.Kept, st.Switches)
	}
	// The kept positions are the marks (the personal vault's moved on with the resolution's personal rotate).
	for _, v := range []logs.ID{k.shared, k.team} {
		if m, _ := lookupHWM(st.Logs.Vaults, v); m.HWM != kp.Vaults[keptIndex(kp.Vaults, v)].HWM {
			t.Fatalf("vault mark %+v", m)
		}
	}
	if m, _ := lookupHWM(st.Logs.Orgs, k.org.Org); m.HWM != kp.Orgs[0].HWM {
		t.Fatalf("org mark %+v", m)
	}
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	if !hasCopy(st, k.shared) || !hasCopy(st, k.org.Org) {
		t.Fatal("no copy of a kept log")
	}
	revs, err := y.e.SyncVault(w.ctx, y.vault)
	ok(t, err) // the kept branch's heads are accepted up to the mark (AN-1 against the log before the resolution)
	if len(revs) != 1 {
		t.Fatalf("%d revisions of the kept branch", len(revs))
	}
	y.write(logs.NewID(), login("y after"))
	ok(t, y.e.AnchorOrg(w.ctx, y.d, k.org.Org))
	for _, v := range []logs.ID{k.shared, k.team} {
		ok(t, y.e.RotateVault(w.ctx, y.d, v))
		y.mustRead(t, v, 2)
		y.writeIn(v, logs.NewID(), login("y"))
		ok(t, y.e.RotateVault(w.ctx, y.d, v)) // beyond the head mark now: AN-2 compares from the accepted head
	}
	_, err = x.e.SyncAccount(w.ctx) // x adopts the resolution's rotation
	ok(t, err)
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	if n := len(x.e.VaultState(x.vault).Triples()); n != 3 {
		t.Fatalf("x sees %d items in the personal vault", n)
	}
	x.mustRead(t, k.shared, 3)
	x.mustRead(t, k.team, 3)
	_, err = x.e.SyncOrg(w.ctx, k.org.Org)
	ok(t, err)
}

// TestResolveForkLateHead (05 §5, §6 step 5, AN-2): a head the kept branch's identity signs after y took its
// positions (x writes once more before it sees the resolution, or a removed authority forges one) is not anchored by
// y: the chain after y's accepted head waits, also its part up to the mark, and y's accepted state stays as it was
// and readable, also after a restart (every accepted item opens: no part of the chain is accepted without its blobs).
// StaleHeads reports the late head, so no empty head is written on it. A later write by x, which adopts the
// rotation, anchors it.
func TestResolveForkLateHead(t *testing.T) {
	k := keptWorld(t)
	w, x, y := k.w, k.x, k.y
	r, out := k.resolve(t)
	x.write(logs.NewID(), login("late"))
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	y.reopen()
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	before, _ := y.e.VaultState(y.vault).Head()
	if mark := headOf(r.Kept.Heads, y.vault); mark.Seq <= before.Seq {
		t.Fatalf("the mark %d is not after the accepted head %d", mark.Seq, before.Seq)
	}
	_, err = y.e.SyncVault(w.ctx, y.vault)
	want(t, err, logs.ErrAnchorPending)
	if h, _ := y.e.VaultState(y.vault).Head(); h != before {
		t.Fatalf("accepted head %d, was %d", h.Seq, before.Seq)
	}
	triples := y.e.VaultState(y.vault).Triples()
	if len(triples) == 0 {
		t.Fatal("no accepted item")
	}
	for _, tr := range triples {
		_, err := y.e.Open(y.vault, logs.ID(tr.Item))
		ok(t, err)
	}
	want(t, y.e.StaleHeads(w.ctx, y.vault), logs.ErrStaleIdentity)
	y.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte { return append(out, []byte{1}) }})
	want(t, y.e.StaleHeads(w.ctx, y.vault), logs.ErrStaleIdentity) // also before a record that does not decode
	y.reopen()
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	x.write(logs.NewID(), login("anchor"))
	_, err = y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)
	ok(t, y.e.StaleHeads(w.ctx, y.vault))
}

func headOf(list []sync.HeadRef, vault logs.ID) sync.HeadRef {
	for _, h := range list {
		if h.Vault == vault {
			return h
		}
	}
	return sync.HeadRef{}
}

// tampered serves what log and heads make of the honest responses.
type tampered struct {
	sync.Transport
	log   func(id logs.LogID, raw [][]byte) [][]byte
	heads func(vault logs.ID, raw [][]byte) [][]byte
}

func (t *tampered) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	raw, err := t.Transport.GetLog(ctx, id, from)
	if err != nil || t.log == nil {
		return raw, err
	}
	return t.log(id, raw), nil
}

func (t *tampered) GetHeads(ctx context.Context, vault logs.ID, from uint64) (sync.HeadPage, error) {
	raw, err := t.Transport.GetHeads(ctx, vault, from)
	if err != nil || t.heads == nil {
		return raw, err
	}
	raw.Records = t.heads(vault, raw.Records)
	return raw, nil
}

// withTamper reopens the device's engine over a tampering transport.
func (x *dev) withTamper(tp *tampered) {
	x.w.t.Helper()
	tp.Transport = x.tr
	cfg := x.config()
	cfg.Transport, cfg.Ahead = tp, nil
	e, err := sync.Open(cfg)
	ok(x.w.t, err)
	x.e = e
}

// crashAfterUpload publishes y's resolution with a store that refuses the state write: the account entries reach the
// server, the switch is not recorded (a process that stops there). It returns the device state the journal holds.
func crashAfterUpload(t *testing.T, w *world, y *dev, r sync.Resolution, out *account.Output) *account.Saved {
	t.Helper()
	saved := y.d.Saved()
	cfg := y.config()
	cfg.Store = failingStore{Store: y.store, save: errBoom}
	e, err := sync.Open(cfg)
	ok(t, err)
	want(t, e.PublishResolution(w.ctx, r, out), errBoom)
	return saved
}

// restart restores y from the journal's device state on the served account log and opens its engine on the stored
// state, as the next run does (devicelayer.ResolutionLog, RestoreWithJournal).
func restart(t *testing.T, w *world, y *dev, saved *account.Saved) {
	t.Helper()
	raw, err := y.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: y.d.Log().Account()}, 0)
	ok(t, err)
	var served []*logs.Entry
	for _, b := range raw {
		e, err := logs.Decode(b)
		ok(t, err)
		served = append(served, e)
	}
	l, err := logs.ReplayAccount(y.d.Log().Account(), served)
	ok(t, err)
	d, err := account.Restore(l, saved, opts("phone"))
	ok(t, err)
	y.d = d
	y.reopen()
}

// TestRecoverResolution (05 §5, RB-4, OI-271): y rotated on a branch the server acknowledged and then lost (its mark
// lies on it) and resolves; the process stops after the resolution's account entries reached the server and before
// the state write that records the switch. The next run restores from the journal's state on the served log and
// records the switch with the kept positions (dropping y's own personal-vault rotate of the abandoned branch, FR-9);
// then it uploads the rest and writes at once. A second recovery finds nothing to record.
func TestRecoverResolution(t *testing.T) {
	w, x, y, codes := servedWorld(t, func(y *dev) {
		out, err := y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), y.d.Log().Authorities()[1].ID)
		ok(t, err)
		ok(t, y.e.Publish(y.w.ctx, out))
	})
	_, err := x.e.LoadKeyring(w.ctx, x.d) // x re-anchors the personal vault's heads after its rotation (AN-2)
	ok(t, err)
	x.write(logs.NewID(), login("x after"))
	r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	ok(t, err)
	out, err := y.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	saved := crashAfterUpload(t, w, y, r, out)
	restart(t, w, y, saved)
	if st := y.e.State(); len(st.Switches) != 0 || st.Kept == nil {
		t.Fatal("the crash recorded the switch")
	}
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork) // the state's mark is on the abandoned branch until the switch is recorded
	// Entries that do not hold a resolve-fork, or that the device's log does not hold: nothing is recorded.
	want(t, y.e.RecoverResolution(w.ctx, out.Account[len(out.Account)-1:]), sync.ErrInvalid)
	other := out.Account[0].WithSigs(nil)
	other.Time++
	want(t, y.e.RecoverResolution(w.ctx, []*logs.Entry{other}), sync.ErrInvalid)
	// The switch's account sync fails: the error comes back and the state write records nothing.
	f := y.withFaults(failOn("GetLog"))
	want(t, y.e.RecoverResolution(w.ctx, out.Account), errBoom)
	if st := y.e.State(); len(st.Switches) != 0 || st.Kept == nil {
		t.Fatal("a failed recovery recorded the switch")
	}
	f.hook = func(string, logs.ID) error { return nil }
	genesis, _ := y.d.Log().Entry(0) // the resolve-fork need not come first
	ok(t, y.e.RecoverResolution(w.ctx, append([]*logs.Entry{genesis}, out.Account...)))
	st := y.e.State()
	if len(st.Switches) != 1 || st.Kept != nil || st.Logs.Account != y.d.Log().Head() || len(st.Switches[0].Heads) != 1 ||
		len(y.e.Dropped()) != 1 {
		t.Fatalf("recovered: switches %+v, kept %+v, dropped %+v", st.Switches, st.Kept, y.e.Dropped())
	}
	ok(t, y.e.RecoverResolution(w.ctx, out.Account)) // recorded already: the kept positions are consumed
	if len(y.e.State().Switches) != 1 {
		t.Fatal("the switch was recorded twice")
	}
	ok(t, y.e.Publish(w.ctx, &account.Output{Envelopes: out.Envelopes, Blobs: out.Blobs, Vault: out.Vault}))
	ok(t, y.e.LoadIdentity(w.ctx, y.d))
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)
	y.write(logs.NewID(), login("after the crash"))
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
}

// TestRecovers: only kept positions of exactly the resolution's abandoned entry let a recovery record a switch.
func TestRecovers(t *testing.T) {
	body := func(ab logs.LogRef) *logs.Entry {
		e, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount}, Type: logs.TypeResolveFork,
			Body: logs.ResolveForkBody{Abandoned: ab}})
		ok(t, err)
		return e
	}
	ab := logs.LogRef{Seq: 3, Hash: logs.Hash{3}}
	st := &sync.ClientState{Kept: &sync.Kept{Abandoned: ab}}
	if !sync.Recovers(st, body(ab)) || sync.Recovers(st, body(logs.LogRef{Seq: 3})) ||
		sync.Recovers(&sync.ClientState{}, body(ab)) {
		t.Fatal("recovers")
	}
	bad := body(ab)
	bad.Body = []byte{0xff}
	if sync.Recovers(st, bad) || sync.Recovers(&sync.ClientState{Kept: &sync.Kept{}}, bad) {
		t.Fatal("a body that does not decode")
	}
}

// TestKeptPositionsFailures (OI-271): what the server serves while y takes its positions. A transport error stops
// the preparation; a log the server refuses, that does not decode or validate, or whose head chain gives no head is
// left out (it keeps its mark), and the resolution still goes through.
func TestKeptPositionsFailures(t *testing.T) {
	k := keptWorld(t)
	w, y, org, shared := k.w, k.y, k.org, k.shared
	for _, target := range []logs.ID{org.Org, shared} {
		y.withFaults(failOn("GetLog", target))
		_, err := y.e.PrepareResolution(w.ctx, y.d, nil)
		want(t, err, errBoom)
	}
	y.withFaults(failOn("GetHeads", shared))
	_, err := y.e.PrepareResolution(w.ctx, y.d, nil)
	want(t, err, errBoom)
	refuse := func(err error, id logs.ID) func(string, logs.ID) error {
		return func(op string, got logs.ID) error {
			if op == "GetLog" && got == id {
				return err
			}
			return nil
		}
	}
	// Without the org log, the org-owned vault does not validate either (VL-7).
	for _, c := range []struct {
		err  error
		id   logs.ID
		logs int
	}{{sync.ErrForbidden, org.Org, 2}, {sync.ErrNotFound, shared, 3}} {
		y.withFaults(refuse(c.err, c.id))
		r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
		ok(t, err)
		if len(r.Kept.Orgs)+len(r.Kept.Vaults) != c.logs {
			t.Fatalf("refused %v: kept %+v", c.id, r.Kept)
		}
	}
	first := func(raw [][]byte) [][]byte { return [][]byte{raw[0], raw[0]} } // does not chain
	// An org log of the same id that validates but has another genesis than the pin (PN-4).
	bl := k.bob.d.Log()
	forged, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindOrg, ID: org.Org}, Type: logs.TypeGenesis,
		Body:    logs.OrgGenesisBody{Org: org.Org, Owner: bl.Ref(), Threshold: 1},
		Signers: []logs.Signer{{Account: bl.Account(), Ref: bl.Head()}}})
	ok(t, err)
	forgedRaw := [][]byte{forged.Sign(k.bob.d.Identity()).Encode()}
	vaultRaw, err := y.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: shared}, 0)
	ok(t, err)
	for name, c := range map[string]struct {
		tp   *tampered
		logs int
	}{
		"org undecodable": {&tampered{log: onlyFor(org.Org, func([][]byte) [][]byte { return [][]byte{{0xff}} })}, 2},
		"org genesis":     {&tampered{log: onlyFor(org.Org, func([][]byte) [][]byte { return vaultRaw[:1] })}, 2},
		"org forged":      {&tampered{log: onlyFor(org.Org, func([][]byte) [][]byte { return forgedRaw })}, 2},
		"org chain":       {&tampered{log: onlyFor(org.Org, first)}, 2},
		"vault chain":     {&tampered{log: onlyFor(shared, first)}, 3},
		"vault empty":     {&tampered{log: onlyFor(shared, func([][]byte) [][]byte { return [][]byte{} })}, 3},
	} {
		y.withTamper(c.tp)
		r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
		ok(t, err)
		if len(r.Kept.Orgs)+len(r.Kept.Vaults) != c.logs {
			t.Fatalf("%s: kept %+v", name, r.Kept)
		}
	}
	garbage := (&sync.HeadRecord{Head: []byte{1}}).Encode()
	for name, heads := range map[string]func([][]byte) [][]byte{
		"none":        func([][]byte) [][]byte { return nil },
		"record":      func(raw [][]byte) [][]byte { return append(raw, []byte{0xff}) },
		"signed head": func(raw [][]byte) [][]byte { return append(raw, garbage) },
	} {
		y.withTamper(&tampered{heads: func(v logs.ID, raw [][]byte) [][]byte {
			if v != shared {
				return raw
			}
			return heads(raw)
		}})
		r, err := y.e.PrepareResolution(w.ctx, y.d, nil)
		ok(t, err)
		if len(r.Kept.Heads) != 2 {
			t.Fatalf("%s: heads %+v", name, r.Kept.Heads)
		}
	}
}

// onlyFor applies fn to the served log of one id.
func onlyFor(id logs.ID, fn func([][]byte) [][]byte) func(logs.LogID, [][]byte) [][]byte {
	return func(got logs.LogID, raw [][]byte) [][]byte {
		if got.ID != id {
			return raw
		}
		return fn(raw)
	}
}

func keptIndex(list []sync.LogHWM, id logs.ID) int {
	for i, h := range list {
		if h.ID == id {
			return i
		}
	}
	return -1
}

// TestKeepPositionsFailures (05 §5, OI-271): what happens to the kept positions at the switch. A transport error
// fails the switch (nothing recorded; RecoverResolution completes it later); a log the server no longer serves up
// to its position, one without a position, or one whose mark the kept prefix does not hold keeps its mark; kept
// positions of another resolution, or none, are not used.
func TestKeepPositionsFailures(t *testing.T) {
	sharedMark := func(y *dev, shared logs.ID) logs.LogRef {
		m, _ := lookupHWM(y.e.State().Logs.Vaults, shared)
		return m.HWM
	}
	publish := func(t *testing.T, k *kept, r sync.Resolution, out *account.Output) {
		t.Helper()
		ok(t, k.y.e.PublishResolution(k.w.ctx, r, out))
	}

	// Transport errors at the switch: the kept log's fetch, and FR-9's fetch of it.
	for _, nth := range []int{1, 2} {
		k := keptWorld(t)
		r, out := k.resolve(t)
		n := 0
		k.y.withFaults(func(op string, id logs.ID) error {
			if op != "GetLog" || id != k.shared {
				return nil
			}
			if n++; n == nth {
				return errBoom
			}
			return nil
		})
		want(t, k.y.e.PublishResolution(k.w.ctx, r, out), errBoom)
		if len(k.y.e.State().Switches) != 0 {
			t.Fatal("a failed switch was recorded")
		}
	}

	// The served log does not reach the position, or holds another entry there: the mark stays.
	for name, cut := range map[string]func([][]byte) [][]byte{
		"short":   func(raw [][]byte) [][]byte { return raw[:len(raw)-1] },
		"shorter": func(raw [][]byte) [][]byte { return raw[:1] },
		"another": func(raw [][]byte) [][]byte { return append(raw[:len(raw)-1:len(raw)-1], raw[0]) },
	} {
		k := keptWorld(t)
		r, out := k.resolve(t)
		before := sharedMark(k.y, k.shared)
		k.y.withTamper(&tampered{log: onlyFor(k.shared, cut)})
		publish(t, k, r, out)
		if sharedMark(k.y, k.shared) != before {
			t.Fatalf("%s: the mark moved", name)
		}
	}

	// Another valid entry at the position (the server forked the log after y took it): the mark stays.
	k := keptWorld(t)
	r, out := k.resolve(t)
	kept := r.Kept.Vaults[keptIndex(r.Kept.Vaults, k.shared)].HWM
	served := k.x.e.VaultLog(k.shared).Entries()
	alt := vaultEntry(t, k.shared, served[kept.Seq-1], k.x, logs.TypeAnchor, logs.AnchorBody{})
	before := sharedMark(k.y, k.shared)
	k.y.withTamper(&tampered{log: onlyFor(k.shared, func(raw [][]byte) [][]byte {
		return append(raw[:kept.Seq:kept.Seq], alt.Encode())
	})})
	publish(t, k, r, out)
	if sharedMark(k.y, k.shared) != before {
		t.Fatal("a mark moved to another entry at the position")
	}

	// A log without a position (it did not validate when y prepared) keeps its mark.
	k = keptWorld(t)
	k.y.withTamper(&tampered{log: onlyFor(k.shared, func(raw [][]byte) [][]byte { return [][]byte{raw[0], raw[0]} })})
	r, out = k.resolve(t)
	k.y.reopen()
	before = sharedMark(k.y, k.shared)
	publish(t, k, r, out)
	if sharedMark(k.y, k.shared) != before {
		t.Fatal("a log without a position moved")
	}

	// Marks the kept prefix does not hold stay; a zero mark takes the position.
	for name, c := range map[string]struct {
		mark  logs.LogRef
		moves bool
	}{
		"beyond":  {logs.LogRef{Seq: 99, Hash: logs.Hash{9}}, false},
		"end":     {logs.LogRef{Hash: logs.Hash{9}}, false}, // Seq set to the position's seq + 1 below
		"other":   {logs.LogRef{Seq: 1, Hash: logs.Hash{9}}, false},
		"nothing": {logs.LogRef{}, true},
	} {
		k := keptWorld(t)
		r, out := k.resolve(t)
		mark := c.mark
		if name == "end" {
			mark.Seq = r.Kept.Vaults[keptIndex(r.Kept.Vaults, k.shared)].HWM.Seq + 1
		}
		k.y.resealState(func(st *sync.ClientState) {
			for i := range st.Logs.Vaults {
				if st.Logs.Vaults[i].ID == k.shared {
					st.Logs.Vaults[i].HWM = mark
				}
			}
			st.Copies = nil
		})
		publish(t, k, r, out)
		if moved := sharedMark(k.y, k.shared) != mark; moved != c.moves {
			t.Fatalf("%s: moved %v", name, moved)
		}
	}

	// Kept positions of another abandoned entry, or none: the switch carries no head marks, no mark moves.
	for name, mod := range map[string]func(*sync.ClientState){
		"none":  func(st *sync.ClientState) { st.Kept = nil },
		"other": func(st *sync.ClientState) { st.Kept.Abandoned.Seq++ },
	} {
		k := keptWorld(t)
		r, out := k.resolve(t)
		before := sharedMark(k.y, k.shared)
		k.y.resealState(mod)
		publish(t, k, r, out)
		st := k.y.e.State()
		if len(st.Switches) != 1 || st.Switches[0].Heads != nil || st.Kept != nil || sharedMark(k.y, k.shared) != before {
			t.Fatalf("%s: switches %+v", name, st.Switches)
		}
	}
}

// TestHeadMarks (05 §5, OI-271): the head chain after a switch. A head mark that the served chain does not hold (a
// hash of no served head) gives no pre-rotation acceptance; a record that does not decode is judged with
// the chain; a switch of a vault log after the account switch does not hide the marks; a mark of a switch whose
// account log before the resolution does not validate the heads fails the sync. RotateVault compares from the mark
// when no head is accepted.
func TestHeadMarks(t *testing.T) {
	setup := func(t *testing.T) *kept {
		t.Helper()
		k := keptWorld(t)
		r, out := k.resolve(t)
		ok(t, k.y.e.PublishResolution(k.w.ctx, r, out))
		return k
	}
	keys := func(t *testing.T, k *kept) {
		t.Helper()
		_, err := k.y.e.LoadKeyring(k.w.ctx, k.y.d)
		ok(t, err)
	}
	personal := func(mod func(h *sync.HeadRef, sw *sync.Switch)) func(*sync.ClientState) {
		return func(st *sync.ClientState) {
			sw := &st.Switches[len(st.Switches)-1]
			for i := range sw.Heads {
				h := &sw.Heads[i]
				mod(h, sw)
			}
		}
	}
	for name, c := range map[string]struct {
		mod func(*sync.ClientState)
		err error
	}{
		"other hash": {personal(func(h *sync.HeadRef, _ *sync.Switch) { h.Hash = logs.Hash{9} }), logs.ErrAnchorPending},
		"before":     {personal(func(_ *sync.HeadRef, sw *sync.Switch) { sw.Resolve.Seq = 1 }), logs.ErrRollback},
		"vault switch": {func(st *sync.ClientState) {
			id := logs.LogID{Kind: logs.KindVault, ID: logs.ID{1}}
			st.Switches = append(st.Switches, sync.Switch{Log: &id})
		}, nil},
	} {
		k := setup(t)
		k.y.resealState(c.mod)
		keys(t, k)
		_, err := k.y.e.SyncVault(k.w.ctx, k.y.vault)
		if c.err == nil {
			ok(t, err)
			continue
		}
		if !errors.Is(err, c.err) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	k := setup(t)
	garbage := (&sync.HeadRecord{Head: []byte{1}}).Encode()
	k.y.withTamper(&tampered{heads: func(v logs.ID, raw [][]byte) [][]byte {
		if v != k.y.vault || len(raw) == 0 {
			return raw
		}
		return append([][]byte{garbage}, raw...)
	}})
	keys(t, k)
	_, err := k.y.e.SyncVault(k.w.ctx, k.y.vault)
	want(t, err, items.ErrUnknownFormat)
	// No accepted head of the shared vault: AN-2 compares the chain from the mark.
	k = setup(t)
	k.y.resealState(func(st *sync.ClientState) {
		for i, h := range st.Heads {
			if h.Vault == k.shared {
				st.Heads = append(st.Heads[:i], st.Heads[i+1:]...)
				break
			}
		}
	})
	ok(t, k.y.e.RotateVault(k.w.ctx, k.y.d, k.shared))
}

func hasCopy(st *sync.ClientState, id logs.ID) bool {
	for _, c := range st.Copies {
		if c.Log.ID == id {
			return true
		}
	}
	return false
}

// TestStaleHeadsAfterMark (AN-2, OI-271): once y accepted heads beyond its head mark (here a late head of the kept
// branch's identity that x anchored afterwards), AN-2 compares the chain from the accepted head, not from the mark.
func TestStaleHeadsAfterMark(t *testing.T) {
	k := keptWorld(t)
	w, x, y := k.w, k.x, k.y
	r, out := k.resolve(t)
	x.writeIn(k.shared, logs.NewID(), login("late"))
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	ok(t, x.e.RotateVault(w.ctx, x.d, k.shared)) // x re-anchors the vault log for the resolution's rotation
	x.mustRead(t, k.shared, 3)
	x.writeIn(k.shared, logs.NewID(), login("anchor"))
	y.mustRead(t, k.shared, 4)
	ok(t, y.e.RotateVault(w.ctx, y.d, k.shared))
}
