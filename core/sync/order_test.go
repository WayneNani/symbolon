package sync_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// steps is the record of the order in which an operation sends its parts, reads the log back and
// writes the state; it can fail one of these steps. It is the Store and the hook of the transport (faulty) of one engine.
type steps struct {
	sync.Store
	log    logs.ID // the log that is read back
	got    []string
	fail   int // the step that fails, counted from 1
	record bool
}

func (s *steps) step(name string) error {
	if !s.record {
		return nil
	}
	s.got = append(s.got, name)
	if len(s.got) == s.fail {
		return errBoom
	}
	return nil
}

func (s *steps) hook(op string, id logs.ID) error {
	switch op {
	case "GetLog": // the reads before the upload prepare it
		if id != s.log || !slices.Contains(s.got, "AppendLog") {
			return nil
		}
	case "PutEnvelope", "CreateVault", "AppendLog", "PutVaultEnvelope", "SetVaultMember", "SetOrgMember":
	default:
		return nil
	}
	return s.step(op)
}

func (s *steps) Save(name string, b []byte) error {
	if err := s.step("save"); err != nil {
		return err
	}
	return s.Store.Save(name, b)
}

// withSteps reopens the device's engine over a step recorder and a server that can drop entries.
func (x *dev) withSteps() (*steps, *dropping) {
	x.w.t.Helper()
	s, dr := &steps{Store: x.store}, &dropping{Transport: x.tr}
	e, err := x.open(func(c *sync.Config) { c.Store, c.Transport = s, &faulty{Transport: dr, hook: s.hook} })
	ok(x.w.t, err)
	x.e = e
	return s, dr
}

// steps records the steps of one operation on a log, and how many follow-ups of that log it left in the state.
func (x *dev) steps(s *steps, log logs.ID, fail int, op func() error) (got []string, left int, err error) {
	followups := func() int {
		return len(slices.DeleteFunc(x.e.Outbox(), func(f sync.Followup) bool { return f.Log.ID != log }))
	}
	before := followups()
	s.log, s.got, s.fail, s.record = log, nil, fail, true
	defer func() { s.record = false }()
	err = op()
	return s.got, followups() - before, err
}

// checkSteps runs an operation once as it is, once per step with that step failing, and once with a server that
// acknowledges the entries and drops them (04 SY-9). setup prepares a new log for each run. The order is the one of 05
// SH-9: the follow-ups are saved before the first entry is uploaded, performed only after the log was read back, and the
// state is written last. A step that fails ends the operation there: with its error, and with the follow-ups saved
// exactly when their save came before it. follow is their number after each save before the upload.
func checkSteps(t *testing.T, x *dev, s *steps, dr *dropping, want []string, follow []int, setup func() (logs.ID, func() error)) {
	t.Helper()
	pending := func(done int) int { // the follow-ups that a run leaves which got through the first done steps
		upload, left := slices.Index(want, "AppendLog"), 0
		saves := follow
		for _, step := range want[:min(done, upload)] {
			if step == "save" && len(saves) > 0 {
				left, saves = saves[0], saves[1:]
			}
		}
		return left
	}
	log, op := setup()
	got, left, err := x.steps(s, log, 0, op)
	ok(t, err)
	if !slices.Equal(got, want) || left != 0 {
		t.Fatalf("steps %q, want %q; %d follow-ups left", got, want, left)
	}
	for i := range want {
		log, op := setup()
		got, left, err := x.steps(s, log, i+1, op)
		if !errors.Is(err, errBoom) || !slices.Equal(got, want[:i+1]) || left != pending(i) {
			t.Fatalf("step %d fails: %v, steps %q, %d follow-ups, want %d", i, err, got, left, pending(i))
		}
	}
	log, op = setup()
	dr.drop = dropsOp("AppendLog")
	got, left, err = x.steps(s, log, 0, op)
	dr.drop = nil
	back := slices.Index(want, "GetLog")
	end := back + 1
	if want[0] == "save" && follow == nil { // a prepared entry: the sync that reads it back is an operation of its own
		end = len(want)
	}
	if !errors.Is(err, sync.ErrNotStored) || !slices.Equal(got, want[:end]) || left != pending(back) {
		t.Fatalf("dropped: %v, steps %q, %d follow-ups", err, got, left)
	}
}

// TestUploadOrder (05 SH-9, 04 SY-9): the steps of every operation that appends its own entries to a vault log, and of an
// org change with a follow-up.
func TestUploadOrder(t *testing.T) {
	o := newOffice(t)
	w, a, org := o.w, o.a, o.org.Org
	bob, carol := acct(o.bob), acct(o.carol)
	shared := func(op func(v logs.ID) error, members ...*dev) func() (logs.ID, func() error) {
		return func() (logs.ID, func() error) {
			v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
			ok(t, err)
			if len(members) > 0 {
				a.grant(t, v, logs.RoleRead, members...)
			}
			return v, func() error { return op(v) }
		}
	}
	writers := func(op func(v logs.ID) error) func() (logs.ID, func() error) {
		return func() (logs.ID, func() error) {
			v, run := shared(op, o.carol)()
			a.grant(t, v, logs.RoleWrite, o.bob)
			return v, run
		}
	}
	owned := func(op func(v logs.ID) error, before ...func(v logs.ID) error) func() (logs.ID, func() error) {
		return func() (logs.ID, func() error) {
			v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
			ok(t, err)
			for _, f := range before {
				ok(t, f(v))
			}
			return v, func() error { return op(v) }
		}
	}
	setupBreakGlass := func(v logs.ID) error {
		return a.e.SetupBreakGlass(w.ctx, a.d, v, carol, logs.RoleRead, 3600, 3600)
	}
	s, dr := a.withSteps()
	for _, tc := range []struct {
		name   string
		want   []string
		follow []int
		setup  func() (logs.ID, func() error)
	}{
		{"grant", []string{"save", "SetVaultMember", "SetVaultMember", "AppendLog", "AppendLog", "GetLog", "PutVaultEnvelope",
			"PutVaultEnvelope", "SetVaultMember", "SetVaultMember", "save"}, []int{4}, shared(func(v logs.ID) error {
			return a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: bob, Role: logs.RoleRead}, {Account: carol, Role: logs.RoleRead}})
		})},
		{"rotate", []string{"save", "PutEnvelope", "AppendLog", "GetLog", "PutVaultEnvelope", "SetVaultMember", "SetVaultMember", "save"}, []int{2},
			shared(func(v logs.ID) error { return a.e.RotateVault(w.ctx, a.d, v) }, o.bob)},
		{"revoke", []string{"save", "PutEnvelope", "AppendLog", "AppendLog", "GetLog", "PutVaultEnvelope", "SetVaultMember",
			"SetVaultMember", "SetVaultMember", "save"}, []int{2}, shared(func(v logs.ID) error {
			_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{bob})
			return err
		}, o.bob, o.carol)},
		// Somebody who may write loses that right at the server first (RV-9).
		{"revoke a writer", []string{"save", "SetVaultMember", "save", "PutEnvelope", "AppendLog", "AppendLog", "GetLog",
			"PutVaultEnvelope", "SetVaultMember", "SetVaultMember", "SetVaultMember", "save"}, []int{1, 2}, writers(func(v logs.ID) error {
			_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{bob})
			return err
		})},
		// No follow-ups: the entry is uploaded without a state write before it.
		{"break-glass", []string{"AppendLog", "GetLog", "save"}, nil, owned(setupBreakGlass)},
		{"end of break-glass", []string{"AppendLog", "GetLog", "save"}, nil,
			owned(func(v logs.ID) error { return a.e.EndBreakGlass(w.ctx, a.d, v, carol) }, setupBreakGlass)},
		// Entries that were signed before: the check of the served log is an operation of its own, which changes nothing.
		{"prepared entry", []string{"AppendLog", "GetLog", "save"}, nil, shared(func(v logs.ID) error {
			l := a.e.VaultLog(v).Entries()
			return a.e.AppendVault(w.ctx, v, []*logs.Entry{vaultEntry(t, v, l[len(l)-1], a, logs.TypeAnchor, logs.AnchorBody{})})
		})},
		{"org role", []string{"save", "AppendLog", "GetLog", "SetOrgMember", "save"}, []int{1}, func() (logs.ID, func() error) {
			_, err := a.e.Resume(w.ctx) // what the run before left
			ok(t, err)
			l, _ := a.e.Org(org)
			role := logs.OrgAdmin
			if r, _ := l.RoleAt(bob, l.Head()); r == logs.OrgAdmin {
				role = logs.OrgMember
			}
			return org, func() error { return qerr(a.e.SetOrgRole(w.ctx, a.d, org, bob, role)) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSteps(t, a, s, dr, tc.want, tc.follow, tc.setup) })
	}
	t.Run("new vault", func(t *testing.T) {
		var v logs.ID // the id is known only afterwards: the read-back is compared by TestDroppedVaultEntries
		got, _, err := a.steps(s, logs.ID{}, 0, func() (err error) {
			v, err = a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
			return err
		})
		ok(t, err)
		if want := []string{"PutEnvelope", "CreateVault", "AppendLog", "save"}; !slices.Equal(got, want) || a.e.VaultLog(v).Len() != 1 {
			t.Fatalf("steps %q, want %q", got, want)
		}
	})
}

// TestUploadOrderRepairs: the steps of the operations that repair a vault log, and of one on a log that waits for the
// anchor of another account (03 AN-1): there the server is asked again for the entries, the follow-ups are performed
// all the same, and the operation ends with logs.ErrAnchorPending and without its own state write.
func TestUploadOrderRepairs(t *testing.T) {
	check := func(name string, x *dev, s *steps, v logs.ID, end error, op func() error, want ...string) {
		t.Helper()
		got, left, err := x.steps(s, v, 0, op)
		if !errors.Is(err, end) || !slices.Equal(got, want) {
			t.Errorf("%s: %v, steps %q, want %q", name, err, got, want)
		}
		if end == nil && left != 0 {
			t.Errorf("%s: %d follow-ups left", name, left)
		}
	}

	w, a, _, sv := demotedThenRotated(t, logs.RoleRead)
	r, err := a.e.ReleasableVault(w.ctx, sv.id)
	ok(t, err)
	s, _ := a.withSteps()
	ok(t, a.e.Keys().Add(r.Log, 0, sv.tk))
	check("release", a, s, sv.id, nil, func() error {
		_, err := a.e.ReleaseVault(w.ctx, a.d, sv.id, r)
		return err
	}, "AppendLog", "GetLog", "save")

	b := a.pair("phone")
	ok(t, a.e.SyncVaultLog(w.ctx, a.vault))
	out, err := a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
	ok(t, err)
	ok(t, a.e.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}))
	_, err = b.e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	s, _ = b.withSteps()
	check("personal vault", b, s, b.vault, nil, func() error {
		_, err := b.e.CompleteVaultRotation(w.ctx, b.d, b.vault)
		return err
	}, "PutEnvelope", "AppendLog", "GetLog", "save")

	f, _, _, _, v := vaultForkFam(t)
	s, _ = f.a.withSteps()
	check("fork", f.a, s, v, nil, func() error {
		_, err := f.a.e.ResolveLogFork(f.w.ctx, f.a.d, vaultID(v), yesFork)
		return err
	}, "save", "SetVaultMember", "save", "PutEnvelope", "AppendLog", "AppendLog", "AppendLog", "GetLog", "PutVaultEnvelope",
		"PutVaultEnvelope", "SetVaultMember", "SetVaultMember", "SetVaultMember", "SetVaultMember", "save")

	f = newFam(t)
	bob := f.join(t, "bob")
	v = f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleAdmin, bob)
	bob.mustRead(t, v, 1)
	ok(t, bob.e.RotateVault(f.w.ctx, bob.d, v))
	rotate(t, bob) // his entry waits for his anchor
	s, _ = f.a.withSteps()
	check("waiting log", f.a, s, v, logs.ErrAnchorPending, func() error { return f.a.e.RotateVault(f.w.ctx, f.a.d, v) },
		"save", "PutEnvelope", "AppendLog", "GetLog", "GetLog",
		"PutVaultEnvelope", "SetVaultMember", "SetVaultMember")
}

// TestLostRaceAttempts (05 RV-9): the operations whose entries name the end of the head chain start over at most five
// times after a lost race, every other operation returns ErrConflict to its caller at once.
func TestLostRaceAttempts(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	appends := 0
	conflict := func(op string, _ logs.ID) error {
		if op != "AppendLog" {
			return nil
		}
		appends++
		return sync.ErrConflict
	}
	check := func(name string, n int, op func() error) {
		t.Helper()
		appends = 0
		if err := op(); !errors.Is(err, sync.ErrConflict) || appends != n {
			t.Errorf("%s: %v after %d attempts, want %d", name, err, appends, n)
		}
	}
	a.withFaults(conflict)
	check("revoke", 6, func() error {
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
		return err
	})
	check("rotate", 6, func() error { return a.e.RotateVault(w.ctx, a.d, v) })
	check("grant", 1, func() error {
		return a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}})
	})
	a.withFaults(nil)
	appendVault(t, a, v, logs.TypeRevoke, logs.RevokeBody{Principal: acct(b), Head: served(t, w, v)}) // a removal without its rotate
	a.withFaults(conflict)
	check("complete", 6, func() error {
		_, err := a.e.CompleteVaultRotation(w.ctx, a.d, v)
		return err
	})
}
