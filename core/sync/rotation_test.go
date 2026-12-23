package sync_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// rotates counts the rotate entries of a served vault log.
func (f *fam) rotates(t testing.TB, v logs.ID) int {
	t.Helper()
	n := 0
	for _, raw := range f.w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}) {
		e, err := logs.Decode(raw)
		ok(t, err)
		if e.Type == logs.TypeRotate {
			n++
		}
	}
	return n
}

// member reports whether the server lists x as a member of the vault.
func (f *fam) member(x *dev, v logs.ID) bool {
	list, _ := f.w.srv.Session(acct(x)).ListVaults(f.w.ctx)
	return slices.ContainsFunc(list, func(m sync.Membership) bool { return m.ID == v })
}

// lostReply performs the n-th AppendLog and then reports a failure, as when the connection breaks before the answer.
type lostReply struct {
	sync.Transport
	n int
}

func (l *lostReply) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	err := l.Transport.AppendLog(ctx, id, e)
	l.n--
	if l.n == 0 {
		return errBoom
	}
	return err
}

// interrupted returns a vault of alice from which bob was removed by a run that broke off before the rotate, with carol
// as a further admin, and the key bob holds.
func interrupted(t *testing.T) (f *fam, b, c *dev, v logs.ID, bobTK []byte) {
	t.Helper()
	f = newFam(t)
	b, c = f.join(t, "bob"), f.join(t, "carol")
	v = f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleAdmin, b, c)
	b.mustRead(t, v, 1)
	c.mustRead(t, v, 1)
	tk, err := b.e.Keys().TK(items.ID(v), 0)
	ok(t, err)
	f.a.withFaults(failNth("AppendLog", 2)) // the revoke lands, the rotate does not
	f.a.mustRead(t, v, 1)
	_, err = f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b)})
	want(t, err, errBoom)
	f.a.withFaults(nil)
	return f, b, c, v, tk
}

// TestInterruptedVaultRotation (VL-4, VL-8, RV-7): while a removal waits for its rotation, an admin's device writes no
// revision under the old key; the completion rotates once, drops the removed account's server-side membership also when
// another admin's device completes, and the new item is out of the removed member's reach.
func TestInterruptedVaultRotation(t *testing.T) {
	f, b, c, v, bobTK := interrupted(t)
	if pending, own := f.a.e.OwesRotation(v); pending || own {
		t.Fatal("the copy before the sync shows a pending rotation")
	}
	f.a.mustRead(t, v, 1)
	c.mustRead(t, v, 1)
	for _, x := range []*dev{f.a, c} {
		if pending, own := x.e.OwesRotation(v); !pending || !own {
			t.Fatalf("pending %v, own %v", pending, own)
		}
		_, err := x.tryWrite(v, logs.NewID(), login("under the old key"))
		want(t, err, sync.ErrRotationPending)
	}
	// An empty head moves the position only (HD-8): allowed.
	step, err := f.a.e.NextHead(v, f.a.d.Identity(), nil)
	ok(t, err)
	_, err = f.a.e.WriteHead(f.w.ctx, v, step, nil)
	ok(t, err)
	if !f.member(b, v) {
		t.Fatal("setup: the membership was already dropped")
	}

	done, err := c.e.CompleteVaultRotation(f.w.ctx, c.d, v) // alice's device never comes back
	ok(t, err)
	if !done || f.rotates(t, v) != 1 || f.member(b, v) {
		t.Fatalf("done %v, %d rotates, bob a member %v", done, f.rotates(t, v), f.member(b, v))
	}
	c.mustRead(t, v, 1)
	c.writeIn(v, logs.NewID(), login("after the removal"))
	tk, err := c.e.Keys().TK(items.ID(v), c.e.VaultLog(v).Epoch())
	ok(t, err)
	if bytes.Equal(tk, bobTK) {
		t.Fatal("the new item is sealed under the removed member's key")
	}

	// Alice finds nothing to do, reads the new epoch, and her outbox empties.
	done, err = f.a.e.CompleteVaultRotation(f.w.ctx, f.a.d, v)
	ok(t, err)
	if done || f.rotates(t, v) != 1 {
		t.Fatalf("rotated again: %v, %d", done, f.rotates(t, v))
	}
	_, err = f.a.e.Resume(f.w.ctx)
	ok(t, err)
	if n := len(f.a.e.Outbox()); n != 0 {
		t.Fatalf("%d follow-ups left", n)
	}
	f.a.mustRead(t, v, 2)
}

// TestRotationPendingWriter (VL-8, IT-6, HD-9): an account that writes without being admin cannot rotate; it sees the
// pending rotation and keeps writing, so neither a single admin nor the server can stop it for good.
func TestRotationPendingWriter(t *testing.T) {
	f := newFam(t)
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleWrite, b, c)
	f.a.withFaults(failNth("AppendLog", 2))
	f.a.mustRead(t, v, 1)
	_, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b)})
	want(t, err, errBoom)
	c.mustRead(t, v, 1)
	if pending, own := c.e.OwesRotation(v); !pending || own {
		t.Fatalf("pending %v, own %v", pending, own)
	}
	done, err := c.e.CompleteVaultRotation(f.w.ctx, c.d, v)
	ok(t, err)
	if done || f.rotates(t, v) != 0 {
		t.Fatal("a writer rotated")
	}
	c.writeIn(v, logs.NewID(), login("by carol"))
}

// TestRepeatedRevoke (05 §9): a removal repeated after an interruption completes the rotation instead of failing at
// VL-4, also together with a further principal; the accounts another run removed lose their membership as well.
func TestRepeatedRevoke(t *testing.T) {
	f, b, c, v, _ := interrupted(t)
	changed, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b), acct(c)})
	ok(t, err)
	if len(changed) != 1 {
		t.Fatalf("%d items to change", len(changed))
	}
	l := f.a.e.VaultLog(v)
	if l.RotationPending() || l.Epoch() != 1 || len(l.Principals()) != 1 {
		t.Fatalf("pending %v, epoch %d, %d principals", l.RotationPending(), l.Epoch(), len(l.Principals()))
	}
	if f.member(b, v) || f.member(c, v) {
		t.Fatal("a removed account is still a member at the server")
	}
	// Without an interrupted rotation, a second removal is what it was: refused.
	_, err = f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b)})
	want(t, err, logs.ErrMalformed)
}

// TestRegrantBeforeRotation: an account that was granted again before the missing rotate is a principal: the completion
// seals the new key to it and keeps its membership.
func TestRegrantBeforeRotation(t *testing.T) {
	f, b, c, v, _ := interrupted(t)
	c.mustRead(t, v, 1)
	c.grant(t, v, logs.RoleRead, b)
	done, err := c.e.CompleteVaultRotation(f.w.ctx, c.d, v)
	ok(t, err)
	if !done || !f.member(b, v) {
		t.Fatalf("done %v, member %v", done, f.member(b, v))
	}
	c.mustRead(t, v, 1)
	c.writeIn(v, logs.NewID(), login("for bob too"))
	b.mustRead(t, v, 2)
}

// TestRotationSweep: the completion fails at each of its sending steps in turn (before the server took the call, and
// for the log entry also after it); the next run completes, with one rotate, the envelopes delivered and nothing
// written under the old key.
func TestRotationSweep(t *testing.T) {
	for _, op := range []string{"GetLog", "GetHeads", "PutEnvelope", "AppendLog", "PutVaultEnvelope", "SetVaultMember", "lost reply"} {
		t.Run(op, func(t *testing.T) {
			f, b, c, v, _ := interrupted(t)
			f.a.mustRead(t, v, 1)
			if op == "lost reply" {
				inner := f.a.tr
				f.a.tr = &lostReply{Transport: inner, n: 1}
				f.a.reopen()
				f.a.mustRead(t, v, 1)
				_, err := f.a.e.CompleteVaultRotation(f.w.ctx, f.a.d, v)
				want(t, err, errBoom)
				f.a.tr = inner
			} else {
				fl := f.a.withFaults(nil)
				f.a.mustRead(t, v, 1)
				fl.hook = failOn(op)
				_, err := f.a.e.CompleteVaultRotation(f.w.ctx, f.a.d, v)
				want(t, err, errBoom)
				fl.hook = nil
			}
			items := 1
			_, err := f.a.tryWrite(v, logs.NewID(), login("early"))
			if op == "PutVaultEnvelope" || op == "SetVaultMember" { // the rotate landed, only what follows it is left
				ok(t, err)
				items++
			} else {
				want(t, err, sync.ErrRotationPending)
			}

			f.a.reopen()
			f.a.mustRead(t, v, items)
			_, err = f.a.e.CompleteVaultRotation(f.w.ctx, f.a.d, v)
			ok(t, err)
			_, err = f.a.e.Resume(f.w.ctx)
			ok(t, err)
			if n := f.rotates(t, v); n != 1 || f.member(b, v) || len(f.a.e.Outbox()) != 0 {
				t.Fatalf("%d rotates, bob a member %v, %d follow-ups", n, f.member(b, v), len(f.a.e.Outbox()))
			}
			f.a.mustRead(t, v, items)
			f.a.writeIn(v, logs.NewID(), login("after"))
			c.mustRead(t, v, items+1)
		})
	}
}

// during runs fn once before the first call of op.
func during(op string, fn func()) func(string, logs.ID) error {
	done := false
	return func(o string, _ logs.ID) error {
		if o == op && !done {
			done = true
			fn()
		}
		return nil
	}
}

// TestConcurrentCompletion: two admins complete the same rotation at once; one rotate wins, both end without an error
// at the same epoch.
func TestConcurrentCompletion(t *testing.T) {
	f, _, c, v, _ := interrupted(t)
	c.mustRead(t, v, 1)
	fl := f.a.withFaults(nil)
	f.a.mustRead(t, v, 1)
	fl.hook = during("AppendLog", func() {
		done, err := c.e.CompleteVaultRotation(f.w.ctx, c.d, v)
		ok(t, err)
		if !done {
			t.Error("carol did not rotate")
		}
	})
	done, err := f.a.e.CompleteVaultRotation(f.w.ctx, f.a.d, v)
	ok(t, err)
	if done || f.rotates(t, v) != 1 {
		t.Fatalf("done %v, %d rotates", done, f.rotates(t, v))
	}
	_, err = f.a.e.Resume(f.w.ctx) // drops the envelopes of the rotate that lost
	ok(t, err)
	if n := len(f.a.e.Outbox()); n != 0 {
		t.Fatalf("%d follow-ups left", n)
	}
	f.a.mustRead(t, v, 1)
	f.a.writeIn(v, logs.NewID(), login("by alice"))
	c.mustRead(t, v, 2)
}

// TestRevokeRace: another admin appends between the check and the upload of a removal. The removal goes on with what is
// missing: nothing when the other admin removed the account and rotated, the rotate when it only removed it, the whole
// removal after an unrelated entry.
func TestRevokeRace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		other   func(f *fam, c *dev, v logs.ID, b logs.ID) error
		op      string
		rotates int
	}{
		{"completed by the other admin", func(f *fam, c *dev, v, _ logs.ID) error {
			_, err := c.e.CompleteVaultRotation(f.w.ctx, c.d, v)
			return err
		}, "second AppendLog", 1},
		{"removed and rotated", func(f *fam, c *dev, v, b logs.ID) error {
			_, err := c.e.Revoke(f.w.ctx, c.d, v, []logs.ID{b})
			return err
		}, "AppendLog", 1},
		{"removed only", func(f *fam, c *dev, v, b logs.ID) error {
			c.withFaults(failNth("AppendLog", 2))
			if _, err := c.read(v); err != nil {
				return err
			}
			if _, err := c.e.Revoke(f.w.ctx, c.d, v, []logs.ID{b}); !errors.Is(err, errBoom) {
				return errors.New("carol's removal did not break off")
			}
			return nil
		}, "AppendLog", 1},
		{"unrelated rotation", func(f *fam, c *dev, v, _ logs.ID) error {
			return c.e.RotateVault(f.w.ctx, c.d, v)
		}, "AppendLog", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFam(t)
			b, c := f.join(t, "bob"), f.join(t, "carol")
			v := f.a.sharedVault(t)
			f.a.grant(t, v, logs.RoleAdmin, b, c)
			c.mustRead(t, v, 1)
			fl := f.a.withFaults(nil)
			f.a.mustRead(t, v, 1)
			act := during("AppendLog", func() { ok(t, tc.other(f, c, v, acct(b))) })
			if tc.op == "second AppendLog" {
				first := true
				inner := act
				act = func(op string, id logs.ID) error {
					if op == "AppendLog" && first {
						first = false
						return nil
					}
					return inner(op, id)
				}
			}
			fl.hook = act
			changed, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b)})
			ok(t, err)
			l := f.a.e.VaultLog(v)
			role, _ := l.RoleAt(acct(b), l.Head())
			if role != logs.RoleNone || l.RotationPending() || len(changed) != 1 || f.rotates(t, v) != tc.rotates {
				t.Fatalf("role %q, pending %v, %d items, %d rotates", role, l.RotationPending(), len(changed), f.rotates(t, v))
			}
		})
	}
}

// TestRevokeRaceFailure: a removal that lost a race and cannot sync the new log reports that failure.
func TestRevokeRaceFailure(t *testing.T) {
	f := newFam(t)
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleAdmin, b, c)
	c.mustRead(t, v, 1)
	fl := f.a.withFaults(nil)
	f.a.mustRead(t, v, 1)
	fl.hook = during("AppendLog", func() {
		ok(t, c.e.RotateVault(f.w.ctx, c.d, v))
		fl.hook = failOn("GetLog", v)
	})
	_, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b)})
	want(t, err, errBoom)
	_, err = f.a.e.Revoke(f.w.ctx, f.a.d, v, nil)
	want(t, err, sync.ErrInvalid)
}

// TestSecondAttemptFails: the second attempt of a removal or completion that lost a race reports its failure, at the
// first fetch of the log and at the rotation, whether the removed principal is still active then or not.
func TestSecondAttemptFails(t *testing.T) {
	removeOnly := func(t *testing.T, f *fam, c *dev, v, b logs.ID) {
		c.withFaults(failNth("AppendLog", 2))
		c.mustRead(t, v, 1)
		_, err := c.e.Revoke(f.w.ctx, c.d, v, []logs.ID{b})
		want(t, err, errBoom)
	}
	rotate := func(t *testing.T, f *fam, c *dev, v, _ logs.ID) { ok(t, c.e.RotateVault(f.w.ctx, c.d, v)) }
	for _, tc := range []struct {
		name  string
		other func(t *testing.T, f *fam, c *dev, v, b logs.ID)
		fault func(v logs.ID) func(string, logs.ID) error
	}{
		{"sync", rotate, func(v logs.ID) func(string, logs.ID) error { return failNthOf("GetLog", v, 1) }},
		{"still active", rotate, func(logs.ID) func(string, logs.ID) error { return failOn("PutEnvelope") }},
		{"removed meanwhile", removeOnly, func(logs.ID) func(string, logs.ID) error { return failOn("PutEnvelope") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFam(t)
			b, c := f.join(t, "bob"), f.join(t, "carol")
			v := f.a.sharedVault(t)
			f.a.grant(t, v, logs.RoleAdmin, b, c)
			c.mustRead(t, v, 1)
			fl := f.a.withFaults(nil)
			f.a.mustRead(t, v, 1)
			fl.hook = during("AppendLog", func() {
				tc.other(t, f, c, v, acct(b))
				fl.hook = tc.fault(v)
			})
			_, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(b)})
			want(t, err, errBoom)
		})
	}
	f, _, _, v, _ := interrupted(t)
	f.a.withFaults(failNthOf("GetLog", v, 1))
	done, err := f.a.e.CompleteVaultRotation(f.w.ctx, f.a.d, v)
	want(t, err, errBoom)
	if done {
		t.Fatal("a failed completion counts as done")
	}
}

// TestCompletePersonalRotation (05 RB-6): the device that rotated the account stopped before it uploaded the personal
// vault's rotate. Another device of the account appends it; a repeated call does nothing, and entries of the replaced
// identity after the position it validated before are refused (AN-2).
func TestCompletePersonalRotation(t *testing.T) {
	w := newWorld(t)
	a := w.create("alice")
	a.write(logs.NewID(), login("personal"))
	b := a.pair("laptop")
	_, err := b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	_, err = b.e.SyncVault(w.ctx, b.vault)
	ok(t, err)
	done, err := b.e.CompleteVaultRotation(w.ctx, b.d, b.vault)
	ok(t, err)
	if done {
		t.Fatal("rotated a personal vault at the account's epoch")
	}
	ok(t, a.e.SyncVaultLog(w.ctx, a.vault))
	out, err := a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
	ok(t, err)
	ok(t, a.e.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}))

	_, err = b.e.SyncAccount(w.ctx)
	ok(t, err)
	noID, err := account.Restore(b.d.Log(), b.d.Saved(), opts("laptop"))
	ok(t, err)
	_, err = b.e.CompleteVaultRotation(w.ctx, noID, b.vault) // the identity is not loaded
	want(t, err, account.ErrState)
	_, err = b.e.LoadKeyring(w.ctx, b.d) // the copy is older than the rotation: nothing in it waits
	ok(t, err)
	if pending, own := b.e.OwesRotation(b.vault); !pending || !own {
		t.Fatalf("pending %v, own %v", pending, own)
	}
	_, err = b.tryWrite(b.vault, logs.NewID(), login("under the replaced key"))
	want(t, err, sync.ErrRotationPending)
	b.reopen() // a new process validates the log anew: it waits for the rotate
	_, err = b.e.LoadKeyring(w.ctx, b.d)
	want(t, err, logs.ErrAnchorPending)
	if pending, _ := b.e.OwesRotation(b.vault); pending {
		t.Fatal("a copy that is not synced counts as pending")
	}
	for _, op := range []string{"GetLog", "PutEnvelope", "AppendLog"} {
		b.withFaults(failOn(op))
		done, err := b.e.CompleteVaultRotation(w.ctx, b.d, b.vault)
		want(t, err, errBoom)
		if done {
			t.Fatalf("%s: a failed completion counts as done", op)
		}
	}
	b.withFaults(nil)
	done, err = b.e.CompleteVaultRotation(w.ctx, b.d, b.vault)
	ok(t, err)
	if !done {
		t.Fatal("not completed")
	}
	_, err = b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	if pending, _ := b.e.OwesRotation(b.vault); pending {
		t.Fatal("still pending")
	}
	b.write(logs.NewID(), login("new epoch"))
}
