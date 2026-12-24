package sync_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// dropping is a server that acknowledges writes and does not keep those for which drop returns true (04 SY-9).
type dropping struct {
	sync.Transport
	drop func(op string) bool
}

func (d *dropping) drops(op string) bool { return d.drop != nil && d.drop(op) }

func (d *dropping) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if d.drops("AppendLog") {
		return nil
	}
	return d.Transport.AppendLog(ctx, id, e)
}

func (d *dropping) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	if d.drops("PutHead") {
		return nil
	}
	return d.Transport.PutHead(ctx, v, h)
}

func (d *dropping) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	if d.drops("PutEnvelope") {
		return 1, nil
	}
	return d.Transport.PutEnvelope(ctx, e)
}

// dropsOp drops every call of one operation.
func dropsOp(op string) func(string) bool { return func(o string) bool { return o == op } }

// withDrops reopens the device's engine over a dropping server that keeps everything for now.
func (x *dev) withDrops() *dropping {
	x.w.t.Helper()
	dr := &dropping{Transport: x.tr}
	e, err := x.open(func(cfg *sync.Config) { cfg.Transport = dr })
	ok(x.w.t, err)
	x.e = e
	return dr
}

// notStored checks that an operation reports a dropped write, and nothing that reads as another failure.
func notStored(t testing.TB, name string, err error) {
	t.Helper()
	if !errors.Is(err, sync.ErrNotStored) {
		t.Fatalf("%s: got %v, want %v", name, err, sync.ErrNotStored)
	}
}

// TestDroppedVaultEntries: a grant, a revocation, a rotation and a new vault whose entries the server acknowledged and
// did not keep are not reported as done; the same operation succeeds later.
func TestDroppedVaultEntries(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	dr := a.withDrops()
	_, err := a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	_, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	ops := []struct {
		name string
		op   func() error
	}{
		{"grant", func() error {
			return a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}})
		}},
		{"rotate", func() error { return a.e.RotateVault(w.ctx, a.d, v) }},
		{"new vault", func() error { _, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil); return err }},
		{"new org", func() error { _, err := a.e.CreateOrg(w.ctx, a.d); return err }},
		{"group", func() error { return a.e.SetGroup(w.ctx, a.d, org, logs.NewID(), []logs.ID{acct(c)}, nil) }},
		{"revoke", func() error { _, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)}); return err }},
	}
	for _, o := range ops {
		dr.drop = dropsOp("AppendLog")
		notStored(t, o.name, o.op())
		if !f.member(b, v) {
			t.Fatalf("%s: bob is out", o.name)
		}
		dr.drop = nil
		ok(t, o.op())
	}
	if f.member(b, v) {
		t.Fatal("bob is still a member")
	}
}

// TestDroppedBreakGlass: a vault entry without follow-ups.
func TestDroppedBreakGlass(t *testing.T) {
	o := newOffice(t)
	dr := o.a.withDrops()
	_, err := o.a.e.LoadVaultKeys(o.w.ctx, o.a.d, o.vault)
	ok(t, err)
	dr.drop = dropsOp("AppendLog")
	op := func() error {
		return o.a.e.SetupBreakGlass(o.w.ctx, o.a.d, o.vault, acct(o.carol), logs.RoleRead, 3600, 3600)
	}
	notStored(t, "setup", op())
	dr.drop = nil
	ok(t, op())
}

// TestDroppedRotateOfRevoke: the server keeps the revocation and drops the rotation after it.
func TestDroppedRotateOfRevoke(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	dr := a.withDrops()
	n := 0
	dr.drop = func(op string) bool {
		if op == "AppendLog" {
			n++
		}
		return op == "AppendLog" && n > 1
	}
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	notStored(t, "revoke", err)
	dr.drop = nil
	if p, own := a.e.OwesRotation(v); !p || !own {
		t.Fatal("no rotation is pending")
	}
	_, err = a.e.Keys().TK(items.ID(v), a.e.VaultLog(v).LastEpoch()+1)
	want(t, err, sync.ErrNoKey) // the key of a rotation that is not stored is not used
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
}

// TestDroppedEntryReplaced: the server drops the own entry and keeps another one at its position.
func TestDroppedEntryReplaced(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	b.mustRead(t, v, 1)
	dr := a.withDrops()
	dr.drop = func(op string) bool {
		if op != "AppendLog" {
			return false
		}
		dr.drop = nil
		b.grant(t, v, logs.RoleRead, c)
		ok(t, b.e.RotateVault(w.ctx, b.d, v))
		return true
	}
	notStored(t, "rotate", a.e.RotateVault(w.ctx, a.d, v))
}

// TestDroppedHead: a head that the server acknowledged and did not keep, or for which it keeps another one, is not
// written, also when the chain goes on past its position. An honest head after the own one changes nothing.
func TestDroppedHead(t *testing.T) {
	f := newFam(t)
	a := f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	dr := a.withDrops()
	a.mustRead(t, v, 1)
	dr.drop = dropsOp("PutHead")
	_, err := a.tryWrite(v, logs.NewID(), login("dropped"))
	notStored(t, "head", err)
	dr.drop = func(op string) bool {
		if op != "PutHead" {
			return false
		}
		dr.drop = nil
		b.writeIn(v, logs.NewID(), login("bob 1"))
		b.writeIn(v, logs.NewID(), login("bob 2"))
		return true
	}
	_, err = a.tryWrite(v, logs.NewID(), login("replaced"))
	notStored(t, "replaced head", err)
	if n := len(a.e.VaultState(v).Triples()); n != 3 {
		t.Fatalf("%d items after the failed write", n)
	}
	// Bob writes between the upload and the sync: the own head is in the chain, not at its end.
	fl := a.withFaults(nil)
	a.mustRead(t, v, 3)
	fl.hook = during("GetHeads", func() { fl.hook = nil; b.mustRead(t, v, 4); b.writeIn(v, logs.NewID(), login("bob 3")) })
	_, err = a.tryWrite(v, logs.NewID(), login("kept"))
	ok(t, err)
	if n := len(a.e.VaultState(v).Triples()); n != 5 {
		t.Fatalf("%d items", n)
	}
	fl.hook = failOn("GetHeads")
	_, err = a.tryWrite(v, logs.NewID(), login("unknown"))
	want(t, err, errBoom)
}

// TestDroppedAccountEntries (05 §18): the device's own copy holds the entries of an account operation from the start;
// what counts is what the server serves. Nothing after the entries is uploaded.
func TestDroppedAccountEntries(t *testing.T) {
	w := newWorld(t)
	a := w.create("laptop")
	b := a.pair("phone")
	dr := a.withDrops()
	ok(t, a.e.SyncVaultLog(w.ctx, a.vault))
	dr.drop = dropsOp("AppendLog")
	out, err := a.d.RemoveAndRotate(logs.ReasonRemoval, a.e.VaultLog(a.vault), b.holder)
	ok(t, err)
	n := len(w.srv.Envelopes(acct(a)))
	notStored(t, "remove device", a.e.Publish(w.ctx, out))
	if len(w.srv.Envelopes(acct(a))) != n+len(out.Blobs) {
		t.Fatal("envelopes uploaded") // the wraps precede the entries (05 §6 step 3)
	}
	_, err = a.e.AppendAccount(w.ctx, out.Account)
	notStored(t, "append account", err)
	ok(t, a.d.Discard())
	if p, _ := a.d.Log().Authority(b.holder); p.Removed {
		t.Fatal("the phone counts as removed")
	}
	dr.drop = nil
	out, err = a.d.RemoveAndRotate(logs.ReasonRemoval, a.e.VaultLog(a.vault), b.holder)
	ok(t, err)
	fl := &faulty{Transport: dr.Transport}
	dr.Transport = fl
	fl.hook = failOn("GetLog", acct(a))
	_, err = a.e.AppendAccount(w.ctx, nil)
	want(t, err, errBoom)
	fl.hook = nil
	_, err = a.e.AppendAccount(w.ctx, out.Account)
	ok(t, err)
}

// TestDroppedAccountEntry: a single entry right after the acknowledged part.
func TestDroppedAccountEntry(t *testing.T) {
	w := newWorld(t)
	a := w.create("laptop")
	dr := a.withDrops()
	dr.drop = dropsOp("AppendLog")
	out, err := a.d.AddPasskey(bytes.Repeat([]byte{1}, 32), logs.NewID(), []byte("c"), true, "key")
	ok(t, err)
	if len(out.Account) != 1 {
		t.Fatalf("%d entries", len(out.Account))
	}
	_, err = a.e.AppendAccount(w.ctx, out.Account)
	notStored(t, "append account", err)
}

// TestDroppedParts: what follows the account-log entries of an operation. The change itself is on the server, so the
// error does not say that it is not.
func TestDroppedParts(t *testing.T) {
	for _, kind := range []string{"envelope", "wrap", "vault entry"} {
		w := newWorld(t)
		a := w.create("laptop")
		a.pair("phone")
		dr := a.withDrops()
		ok(t, a.e.SyncVaultLog(w.ctx, a.vault))
		out, err := a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
		ok(t, err)
		envs, appends := 0, 0
		dr.drop = func(op string) bool {
			switch op {
			case "PutEnvelope":
				envs++
				return (kind == "envelope" && envs > len(out.Blobs)) || kind == "wrap"
			default:
				appends++
				return kind == "vault entry" && appends > len(out.Account)
			}
		}
		if kind == "wrap" { // before the entries: nothing of the change is there
			n := len(w.srv.Log(out.Account[0].Log))
			notStored(t, kind, a.e.Publish(w.ctx, out))
			if len(w.srv.Log(out.Account[0].Log)) != n {
				t.Fatal("a rotation was uploaded without its wraps")
			}
			out = &account.Output{Blobs: out.Blobs} // the rest of a change whose entries are there already
		}
		err = a.e.Publish(w.ctx, out)
		want(t, err, sync.ErrMissing)
		if errors.Is(err, sync.ErrNotStored) {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

// TestStoredWrapBeforeEntry: a wrap that cannot be fetched again fails the operation before its entry is uploaded.
func TestStoredWrapBeforeEntry(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	v := a.sharedVault(t)
	n := len(w.srv.Log(vaultID(v)))
	dr := a.withDrops()
	dr.drop = dropsOp("PutEnvelope")
	notStored(t, "wrap", a.e.RotateVault(w.ctx, a.d, v))
	a.withFaults(failOn("GetEnvelopes"))
	want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
	if len(w.srv.Log(vaultID(v))) != n {
		t.Fatal("a rotate without its wrap was uploaded")
	}
}

// TestDroppedWhileWaiting: a vault log that waits for another account's anchor after the upload is no copy of the
// engine; whether it holds the own entries is read from the server.
func TestDroppedWhileWaiting(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	b.mustRead(t, v, 1)
	ok(t, b.e.RotateVault(w.ctx, b.d, v))
	rotate(t, b) // the entry above waits for bob's anchor
	dr := a.withDrops()
	dr.drop = dropsOp("AppendLog")
	notStored(t, "rotate", a.e.RotateVault(w.ctx, a.d, v))
	dr.drop = nil
	want(t, a.e.RotateVault(w.ctx, a.d, v), logs.ErrAnchorPending)
	fl := a.withFaults(nil)
	fl.hook = func(op string, id logs.ID) error {
		if op == "AppendLog" { // the sync after the upload still works, the look at the server fails
			n := 0
			fl.hook = func(op string, id logs.ID) error {
				if op == "GetLog" && id == v {
					if n++; n == 2 {
						return errBoom
					}
				}
				return nil
			}
		}
		return nil
	}
	want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
}

// TestDroppedResolution: the entries of a fork resolution. The client moves its mark to them, so it does so only when
// the server serves them.
func TestDroppedResolution(t *testing.T) {
	f, _, _, _, v := vaultForkFam(t)
	a, ctx := f.a, f.w.ctx
	dr := a.withDrops()
	before := a.e.State().Logs.Vaults[0]
	dr.drop = dropsOp("AppendLog")
	_, err := a.e.ResolveLogFork(ctx, a.d, vaultID(v), yesFork)
	notStored(t, "vault log", err)
	if a.e.State().Logs.Vaults[0] != before {
		t.Fatal("mark moved")
	}
	dr.drop = nil
	_, err = a.e.ResolveLogFork(ctx, a.d, vaultID(v), yesFork)
	ok(t, err)

	// Another entry stands at the position of the dropped ones.
	f, _, _, _, v = vaultForkFam(t)
	dr = f.a.withDrops()
	n := 0
	dr.drop = func(op string) bool {
		if op != "AppendLog" {
			return false
		}
		if n++; n > 1 {
			return true
		}
		log := f.w.srv.Log(vaultID(v))
		last, err := logs.Decode(log[len(log)-1])
		ok(t, err)
		for range 5 { // as many as the resolution has, or more
			last = vaultEntry(t, v, last, f.a, logs.TypeAnchor, logs.AnchorBody{})
			ok(t, f.a.tr.AppendLog(ctx, vaultID(v), sync.Append{Seq: last.Seq, Prev: last.Prev, Hash: last.Hash(),
				Bytes: last.Encode()}))
		}
		return true
	}
	_, err = f.a.e.ResolveLogFork(ctx, f.a.d, vaultID(v), yesFork)
	notStored(t, "replaced", err)

	w, _, y, codes, _ := resolveWorld(t)
	y.resealState(func(st *sync.ClientState) { st.Written = []sync.HeadRef{{Vault: logs.ID{0xff}, Seq: 1}} })
	dr = y.withDrops()
	r, err := y.e.PrepareResolution(ctx, y.d, nil)
	ok(t, err)
	out, err := y.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	fl := &faulty{Transport: dr.Transport}
	dr.Transport = fl
	fl.hook = func(op string, _ logs.ID) error {
		if op != "AppendLog" {
			return nil
		}
		fl.hook = func(op string, _ logs.ID) error { t.Fatalf("%s after the failed upload", op); return nil }
		return errBoom
	}
	want(t, y.e.PublishResolution(w.ctx, r, out), errBoom)
	fl.hook = nil
	dr.drop = dropsOp("AppendLog")
	notStored(t, "account log", y.e.PublishResolution(w.ctx, r, out))
	if len(y.e.State().Switches) != 0 {
		t.Fatal("switch recorded")
	}
	dr.drop = nil
	ok(t, y.e.PublishResolution(w.ctx, r, out))
	if got := y.e.State().Written; len(got) != 0 { // signed on the abandoned branch (07 CS-13b)
		t.Fatalf("own heads %v", got)
	}

	// The entries are on the server, but reading them back fails: the error is that one, not "not stored".
	w, _, y, codes, _ = resolveWorld(t)
	r, err = y.e.PrepareResolution(ctx, y.d, nil)
	ok(t, err)
	out, err = y.d.ResolveFork(r.Params(codes[3], nil))
	ok(t, err)
	fl = y.withFaults(nil)
	fl.hook = func(op string, _ logs.ID) error {
		if op != "GetLog" {
			return nil
		}
		fl.hook = nil // what follows would succeed
		return errBoom
	}
	want(t, y.e.PublishResolution(w.ctx, r, out), errBoom)
}

// TestDroppedWhileOrgWaits: as TestDroppedWhileWaiting for an org log. A release that the server acknowledged and dropped
// leaves the log waiting as before, but it is reported as not stored: the user interfaces take ErrAnchorPending for a
// release that is stored.
func TestDroppedWhileOrgWaits(t *testing.T) {
	f, _ := selfDemoted(t)
	w, a, org := f.w, f.a, f.org.Org
	r, err := a.e.Releasable(w.ctx, org)
	ok(t, err)
	dr := a.withDrops()
	dr.drop = dropsOp("AppendLog")
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, r.Head)
	notStored(t, "release", err)
	if errors.Is(err, logs.ErrAnchorPending) {
		t.Fatal(err)
	}
	dr.drop = nil
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, r.Head)
	ok(t, err)
}

// TestOrgWaitsAfterUpload (SH-9, SY-9): bob's phone, which does not know that bob rotated, appends an entry right after
// alice's removal of carol. The org log waits for bob's anchor. Alice's entry is stored, so carol's server-side role is
// dropped all the same, as for a vault: otherwise she keeps it until bob anchors. If the server dropped alice's entry
// instead, the removal is not stored and carol keeps her role.
func TestOrgWaitsAfterUpload(t *testing.T) {
	for _, dropped := range []bool{false, true} {
		f := newFam(t)
		w, a, org := f.w, f.a, f.org.Org
		b, c, d := f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
		ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, org, acct(b), logs.OrgAdmin)))
		phone := b.pair("phone")
		_, err := phone.e.SyncOrg(w.ctx, org)
		ok(t, err)
		rotate(t, b)
		dr := &dropping{Transport: a.tr}
		if dropped {
			dr.drop = dropsOp("AppendLog")
		}
		uploaded, removed := false, false
		s := &faulty{Transport: dr, hook: func(op string, id logs.ID) error {
			switch {
			case op == "AppendLog" && id == org:
				uploaded = true
			case op == "GetLog" && id == org && uploaded:
				uploaded = false // only before the first read of the log after the upload
				ok(t, qerr(phone.e.SetOrgRole(w.ctx, phone.d, org, acct(d), logs.OrgAdmin)))
			case op == "SetOrgMember":
				removed = true
			}
			return nil
		}}
		a.e, err = a.open(func(cfg *sync.Config) { cfg.Transport = s })
		ok(t, err)
		err = qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(c)))
		if dropped {
			notStored(t, "removal", err)
		} else {
			want(t, err, logs.ErrAnchorPending)
		}
		if removed == dropped {
			t.Fatalf("dropped %v: carol's server-side role removed: %v", dropped, removed)
		}
	}
}
