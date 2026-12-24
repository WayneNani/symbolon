package sync_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Own entries that name the end of the head chain (04 HD-12, SY-10) and the order of a removal (05 RV-9).

// oldServer is a server from before SY-10: it states nothing about heads and entries.
type oldServer struct{ sync.Transport }

func (o oldServer) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	page, err := o.Transport.GetHeads(ctx, v, from)
	return sync.HeadPage{Records: page.Records}, err
}

// served is the end of the head chain at the server.
func served(t testing.TB, w *world, v logs.ID) logs.HeadBinding {
	t.Helper()
	return harness.EndOf(w.srv.Heads(v), logs.NoHead())
}

// bindings returns what the entries of x's copy of a vault log name, in order.
func (x *dev) bindings(v logs.ID) []logs.HeadBinding {
	var out []logs.HeadBinding
	for _, b := range x.e.VaultLog(v).Barriers() {
		out = append(out, b.Head)
	}
	return out
}

// agrees fails the test unless the server gives every one of xs the role that the log of v gives.
func (x *dev) agrees(t testing.TB, v logs.ID, xs ...*dev) {
	t.Helper()
	l := x.e.VaultLog(v)
	for _, y := range xs {
		role, _ := l.RoleAt(acct(y), l.Head())
		if got := x.w.srv.Role(v, acct(y)); got != string(role) {
			t.Fatalf("the server gives role %q, the log %q", got, role)
		}
	}
}

// TestRule_HD12_Names: every own entry that takes a right to write names the last head at the server, also one that the
// device had not seen, and the empty chain of a vault without heads. An entry that takes none has no head.
func TestRule_HD12_Names(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
	ok(t, err)
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	a.grant(t, v, logs.RoleWrite, b, c)
	b.mustRead(t, v, 0)
	want := []logs.HeadBinding{logs.NoHead()}
	b.writeIn(v, logs.NewID(), login("one"))
	want = append(want, served(t, w, v))
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	b.mustRead(t, v, 1)
	b.writeIn(v, logs.NewID(), login("two"))
	want = append(want, served(t, w, v), served(t, w, v))
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	if got := a.bindings(v); !slices.Equal(got, want) {
		t.Fatalf("names %+v, want %+v", got, want)
	}
	a.mustRead(t, v, 2)
	c.mustRead(t, v, 2)
	a.agrees(t, v, a, b, c)

	// The personal vault has none (VL-11), whatever the server says about SY-10.
	a.tr = oldServer{a.tr}
	a.reopen()
	ok(t, a.e.RotateVault(w.ctx, a.d, a.vault))
	if got := a.bindings(a.vault); len(got) != 0 {
		t.Fatalf("personal vault: %+v", got)
	}
}

// TestRule_HD12_OldServer (04 SY-10): at a server that does not say that it compares head and chain, nothing that needs a
// head is signed, and nothing is changed, not even a role in the mirror. Writing and granting go on.
func TestRule_HD12_OldServer(t *testing.T) {
	refused := func(t *testing.T, w *world, op func() error) {
		t.Helper()
		writes := w.srv.Writes()
		want(t, op(), sync.ErrOldServer)
		if got := w.srv.Writes(); got != writes {
			t.Fatalf("%d writes", got-writes)
		}
	}
	t.Run("removal and rotation", func(t *testing.T) {
		f, b, c, v, _ := interrupted(t)
		w := f.w
		c.tr = oldServer{c.tr}
		c.reopen()
		c.mustRead(t, v, 1)
		refused(t, w, func() error { return c.e.CheckServer(w.ctx) }) // asked before a rotation of the account
		c.grant(t, v, logs.RoleWrite, b)
		e := vaultEntry(t, v, lastEntry(c, v), c, logs.TypeSetRole,
			logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead, Head: served(t, w, v)})
		for _, op := range []func() error{
			func() error { _, err := c.e.Revoke(w.ctx, c.d, v, []logs.ID{acct(b)}); return err },
			func() error { return c.e.RotateVault(w.ctx, c.d, v) },
			func() error { _, err := c.e.CompleteVaultRotation(w.ctx, c.d, v); return err },
			func() error { return c.e.AppendVault(w.ctx, v, []*logs.Entry{e}) },
		} {
			refused(t, w, op)
		}
		ok(t, c.e.AppendVault(w.ctx, v, []*logs.Entry{vaultEntry(t, v, lastEntry(c, v), c, logs.TypeSetRole,
			logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleAdmin})}))
		if len(c.e.Outbox()) != 0 {
			t.Fatalf("follow-ups %+v", c.e.Outbox())
		}
	})
	t.Run("release", func(t *testing.T) {
		w, a, _, v := staleAfterSelfDemotion(t)
		r, err := a.e.ReleasableVault(w.ctx, v.id)
		ok(t, err)
		a.tr = oldServer{a.tr}
		a.reopen()
		refused(t, w, func() error { _, err := a.e.ReleaseVault(w.ctx, a.d, v.id, r); return err })
	})
	t.Run("fork", func(t *testing.T) {
		f, _, _, _, v := vaultForkFam(t)
		f.a.tr = oldServer{f.a.tr}
		f.a.reopen()
		refused(t, f.w, func() error {
			_, err := f.a.e.ResolveLogFork(f.w.ctx, f.a.d, vaultID(v), func(sync.LogFork) bool {
				t.Error("asked")
				return true
			})
			return err
		})
	})
}

// TestRule_HD12_Copy: a transport that reads a copy says why no entry may name its end; that is not an old server.
func TestRule_HD12_Copy(t *testing.T) {
	f := newFam(t)
	v := f.a.sharedVault(t)
	f.a.tr = copied{f.a.tr}
	f.a.reopen()
	err := f.a.e.RotateVault(f.w.ctx, f.a.d, v)
	want(t, err, errBoom)
	if errors.Is(err, sync.ErrOldServer) {
		t.Fatalf("got %v", err)
	}
}

// TestCheckServer (05 §6 step 1): what the server says about SY-10, or why it cannot be asked.
func TestCheckServer(t *testing.T) {
	f := newFam(t)
	ok(t, f.a.e.CheckServer(f.w.ctx))
	f.a.tr = unreadable{f.a.tr}
	f.a.reopen()
	want(t, f.a.e.CheckServer(f.w.ctx), errBoom)
}

// TestReleasableVerifier: an engine that has no device, and so no keys, cannot check what a release would accept.
func TestReleasableVerifier(t *testing.T) {
	f := newFam(t)
	v := f.a.sharedVault(t)
	own := acct(f.a)
	e, err := sync.Open(sync.Config{Transport: f.w.srv.Session(own), Store: sync.NewMemStore(), StateKey: kek,
		Account: sync.NewLogReplica(own), Holder: logs.NewID(), Server: origin, Now: func() uint64 { return f.w.clock }})
	ok(t, err)
	_, err = e.SyncAccount(f.w.ctx)
	ok(t, err)
	_, err = e.ReleasableVault(f.w.ctx, v)
	want(t, err, sync.ErrNoKey)
}

// TestRemoveOneself (RV-9): the own account is not lowered first. The only admin cannot leave at all.
func TestRemoveOneself(t *testing.T) {
	f := newFam(t)
	v := f.a.sharedVault(t)
	_, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(f.a)})
	want(t, err, logs.ErrMalformed)
	if got := f.w.srv.Role(v, acct(f.a)); got != "admin" {
		t.Fatalf("own role at the server %q", got)
	}
}

type unreadable struct{ sync.Transport }

func (unreadable) GetHeads(context.Context, logs.ID, uint64) (sync.HeadPage, error) {
	return sync.HeadPage{Binds: true}, errBoom
}

type copied struct{ sync.Transport }

func (copied) GetHeads(context.Context, logs.ID, uint64) (sync.HeadPage, error) {
	return sync.HeadPage{Copy: errBoom}, nil
}

// writesBefore lets y write a head before each of the next n calls of op for the vault by the device that the hook
// belongs to (n < 0: every one), as far as the server lets y. It counts the heads that the server took.
func writesBefore(t *testing.T, y *dev, v logs.ID, op string, n int, took *int) func(string, logs.ID) error {
	return func(o string, id logs.ID) error {
		if o != op || id != v || n == 0 {
			return nil
		}
		n--
		if _, err := y.read(v); err != nil {
			t.Fatalf("the writer reads: %v", err)
		}
		if _, err := y.tryWrite(v, logs.NewID(), login("in between")); err == nil {
			*took++
		} else {
			want(t, err, sync.ErrForbidden)
		}
		return nil
	}
}

// TestRule_RV9_LostRaces (HD-12, SY-10): a removal that loses the race against another writer names the new end, up to
// five times; then it stops, names the account of that writer, and leaves nothing that the next run does not settle.
func TestRule_RV9_LostRaces(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b, c)
	c.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)

	took := 0
	fl.hook = writesBefore(t, c, v, "AppendLog", 6, &took)
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	want(t, err, sync.ErrConflict)
	var race *sync.RaceError
	if !errors.As(err, &race) || !slices.Equal(race.Writers, []logs.ID{acct(c)}) || took != 6 ||
		!strings.HasSuffix(err.Error(), "keep changing the vault: "+acct(c).String()[:8]) {
		t.Fatalf("%v after %d heads, %+v", err, took, race)
	}
	if got := w.srv.Role(v, acct(b)); got != "read" {
		t.Fatalf("bob's role at the server %q", got)
	}
	fl.hook = nil
	_, err = a.e.Resume(w.ctx) // the removal is not repeated by itself: the log still lets bob write
	ok(t, err)
	a.mustRead(t, v, 7)
	a.agrees(t, v, b, c)

	took = 0
	fl.hook = writesBefore(t, c, v, "AppendLog", 5, &took)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	if took != 5 || f.rotates(t, v) != 1 || len(a.e.Outbox()) != 0 {
		t.Fatalf("%d heads, %d rotates, follow-ups %+v", took, f.rotates(t, v), a.e.Outbox())
	}
	a.mustRead(t, v, 12)
	c.mustRead(t, v, 12)
	a.agrees(t, v, a, b, c)
}

// TestRule_RV9_Starve: the account that is removed cannot hold its removal up by writing: it loses the right to write at
// the server before the end is fetched that the entries name. An admin that is removed loses it as well.
func TestRule_RV9_Starve(t *testing.T) {
	for _, role := range []logs.Role{logs.RoleWrite, logs.RoleAdmin} {
		f := newFam(t)
		w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
		v := a.sharedVault(t)
		a.grant(t, v, role, b)
		a.grant(t, v, logs.RoleRead, c)
		b.mustRead(t, v, 1)
		fl := a.withFaults(nil)
		a.mustRead(t, v, 1)
		for _, op := range []string{"GetHeads", "SetVaultMember", "PutEnvelope", "AppendLog"} {
			took, appends := 0, 0
			hook := writesBefore(t, b, v, op, -1, &took)
			fl.hook = func(o string, id logs.ID) error {
				if o == "AppendLog" {
					appends++
				}
				if appends > 1 {
					return nil // the revoke is stored: bob is out
				}
				return hook(o, id)
			}
			_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
			ok(t, err)
			if appends != 2 || took > 2 { // the heads are fetched twice before his role is lowered
				t.Fatalf("%s before %s: %d heads, %d entries sent", role, op, took, appends)
			}
			fl.hook = nil
			a.grant(t, v, role, b)
			_, err = a.read(v)
			ok(t, err)
			b.mustRead(t, v, len(a.e.VaultState(v).Triples()))
		}
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
		ok(t, err)
		a.agrees(t, v, a, b, c)
	}
}

// TestRule_RV9_AdminLeaves: a removal that takes the role admin from an account settles the mirror of every account, the
// own one last: what the former admin left there is corrected although nobody knows of it. The admin that an earlier run
// removed counts as well.
func TestRule_RV9_AdminLeaves(t *testing.T) {
	f := newFam(t)
	w, a, b, c, d := f.w, f.a, f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleWrite, c)
	a.grant(t, v, logs.RoleRead, d)
	b.mustRead(t, v, 1)
	n := a.withNotes()
	a.mustRead(t, v, 1)
	order := func() []logs.ID {
		var out []logs.ID
		for _, r := range n.roles {
			out = append(out, r.account)
		}
		return out
	}
	// Bob began to remove carol and broke off: the log still lets her write.
	b.withFaults(failOn("AppendLog"))
	b.mustRead(t, v, 1)
	_, err := b.e.Revoke(w.ctx, b.d, v, []logs.ID{acct(c)})
	want(t, err, errBoom)
	if got := w.srv.Role(v, acct(c)); got != "read" {
		t.Fatalf("carol's role at the server %q", got)
	}
	n.roles = nil
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	a.agrees(t, v, a, b, c, d)
	if got := order(); len(got) != 5 || got[0] != acct(b) || got[4] != acct(a) || a.w.srv.Role(v, acct(b)) != "" {
		t.Fatalf("roles set in the order %v", got)
	}
	// Bob's client drops what it cannot do any more.
	b.reopen()
	_, _ = b.e.Resume(w.ctx) // the server refuses him the log

	// The removal of a reader settles that account alone.
	n.roles = nil
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(d)})
	ok(t, err)
	if got := order(); !slices.Equal(got, []logs.ID{acct(d)}) {
		t.Fatalf("roles set for %v", got)
	}
}

// TestRule_RV9_Strays (OI-342): dave has a role at the server that no entry gives him, because a grant of bob broke off or
// because bob set it on purpose. It goes when bob is removed, also if that breaks off on the way.
func TestRule_RV9_Strays(t *testing.T) {
	f := newFam(t)
	w, a, b, c, d := f.w, f.a, f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
	stray := func(hook func(string, logs.ID) error) logs.ID {
		v := a.sharedVault(t)
		a.grant(t, v, logs.RoleAdmin, b, c)
		b.withFaults(failOn("AppendLog"))
		b.mustRead(t, v, 1)
		want(t, b.e.Grant(w.ctx, b.d, v, []sync.Share{{Account: acct(d), Role: logs.RoleAdmin}}), errBoom)
		a.withFaults(hook)
		a.mustRead(t, v, 1)
		return v
	}
	remove := func(v logs.ID) error {
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
		return err
	}
	settled := func(v logs.ID) {
		t.Helper()
		a.reopen()
		_, err := a.e.Resume(w.ctx)
		ok(t, err)
		ok(t, a.e.SyncVaultLog(w.ctx, v))
		a.agrees(t, v, a, b, c, d)
		if left := a.e.Outbox(); len(left) != 0 {
			t.Fatalf("follow-ups %+v", left)
		}
	}
	// The first call takes bob's right to write; then the accounts bob and carol, dave and the own one.
	for n := 2; n <= 5; n++ {
		v := stray(failNth("SetVaultMember", n))
		want(t, remove(v), errBoom)
		settled(v)
	}
	v := stray(nil)
	appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleWrite}) // no admin any more
	ok(t, remove(v))
	settled(v)

	// Bob removes himself, which no client offers: the client that completes the rotation settles the mirror.
	v = stray(nil)
	b.reopen()
	appendVault(t, b, v, logs.TypeRevoke, logs.RevokeBody{Principal: acct(b), Head: served(t, w, v)})
	done, err := a.e.CompleteVaultRotation(w.ctx, a.d, v)
	ok(t, err)
	if !done {
		t.Fatal("no rotation to complete")
	}
	settled(v)

	v = stray(func(op string, _ logs.ID) error {
		if op == "ListVaultMembers" {
			return sync.ErrOldServer
		}
		return nil
	})
	ok(t, remove(v))
	if w.srv.Role(v, acct(b)) != "" || w.srv.Role(v, acct(d)) != "admin" || len(a.e.Outbox()) != 0 {
		t.Fatalf("a server without the list: bob %q, dave %q, %+v", w.srv.Role(v, acct(b)), w.srv.Role(v, acct(d)), a.e.Outbox())
	}

	// Carol grants dave the vault while the removal goes on: it takes away the role that she raised before her entry.
	v = stray(failOn("ListVaultMembers"))
	want(t, remove(v), errBoom)
	fc := c.withFaults(nil)
	c.mustRead(t, v, 1)
	fc.hook = during("AppendLog", func() {
		settled(v)
		if got := w.srv.Role(v, acct(d)); got != "" {
			t.Fatalf("dave's role %q", got)
		}
	})
	ok(t, c.e.Grant(w.ctx, c.d, v, []sync.Share{{Account: acct(d), Role: logs.RoleWrite}}))
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	a.agrees(t, v, d)
	d.mustRead(t, v, 1)
}

// TestMirrorListLies (RV-9): what a server lists can only take roles away, in a bounded number of calls per run.
func TestMirrorListLies(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	n := a.withNotes()
	a.mustRead(t, v, 1)
	n.list = slices.Repeat([]sync.Membership{{ID: logs.NewID(), Role: "?"}}, 300)
	n.list[0] = sync.Membership{ID: acct(a)} // named by the log
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	want(t, err, sync.ErrMirror)
	if len(n.roles) > 260 {
		t.Fatalf("%d calls", len(n.roles))
	}
	for _, r := range n.roles {
		if r.account == n.list[1].ID && r.role != "" {
			t.Fatalf("a listed account gets the role %q", r.role)
		}
	}
	n.list = n.list[:257]
	_, err = a.e.Resume(w.ctx)
	ok(t, err)
	a.agrees(t, v, a, b)
	if left := a.e.Outbox(); len(left) != 0 {
		t.Fatalf("follow-ups %+v", left)
	}
}

// TestMirrorOfRemovedAdmins (RV-9): the mirror of every account is settled if one of several accounts that are removed was
// an admin, wherever it is named, or if an interrupted run removed one.
func TestMirrorOfRemovedAdmins(t *testing.T) {
	f := newFam(t)
	w, a, b, c, d := f.w, f.a, f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, d)
	n := a.withNotes()
	settled := func(name string, op func() error) {
		t.Helper()
		n.roles = nil
		ok(t, op())
		if !slices.ContainsFunc(n.roles, func(r statedRole) bool { return r.account == acct(d) }) {
			t.Fatalf("%s: dave's role is not settled: %+v", name, n.roles)
		}
	}
	remove := func(ids ...logs.ID) func() error {
		return func() error { _, err := a.e.Revoke(w.ctx, a.d, v, ids); return err }
	}
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleWrite, c)
	a.mustRead(t, v, 1)
	settled("an admin and a writer", remove(acct(b), acct(c)))
	a.grant(t, v, logs.RoleAdmin, b, c)
	settled("two admins", remove(acct(b), acct(c)))
	a.grant(t, v, logs.RoleAdmin, b)
	a.withFaults(failNth("AppendLog", 2))
	a.mustRead(t, v, 1)
	want(t, remove(acct(b))(), errBoom)
	a.reopen()
	a.mustRead(t, v, 1)
	settled("an interrupted removal", func() error { _, err := a.e.CompleteVaultRotation(w.ctx, a.d, v); return err })
}

// TestResumeMirrorFormerAdmin (RV-9): an account that is no admin any more drops its follow-ups for the mirror; while it
// is one, a refused follow-up stays.
func TestResumeMirrorFormerAdmin(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleWrite, c)
	b.mustRead(t, v, 1)
	fl := b.withFaults(failOn("AppendLog"))
	b.mustRead(t, v, 1)
	_, err := b.e.Revoke(w.ctx, b.d, v, []logs.ID{acct(c)})
	want(t, err, errBoom)
	fl.hook = failOn("SetVaultMember")
	n, err := b.e.Resume(w.ctx)
	want(t, err, errBoom)
	mirror := func() bool {
		return slices.ContainsFunc(b.e.Outbox(), func(f sync.Followup) bool { return f.Kind == sync.FollowVaultMirror })
	}
	if n != 0 || !mirror() {
		t.Fatalf("resumed %d, left %+v", n, b.e.Outbox())
	}
	fl.hook = nil
	a.demotes(t, b, v, a.lastHead(v))
	n, err = b.e.Resume(w.ctx)
	ok(t, err)
	if n != 0 || mirror() || w.srv.Role(v, acct(c)) != "read" {
		t.Fatalf("resumed %d, left %+v, carol %q", n, b.e.Outbox(), w.srv.Role(v, acct(c)))
	}
}

// TestMirrorOfAbsentAccount: the server takes no member that left the org or was deleted. That holds nothing up: the
// account has no access there. The same refusal for the own account does.
func TestMirrorOfAbsentAccount(t *testing.T) {
	for _, tc := range []struct {
		refused func(f *fam, b *dev) logs.ID // the account the server refuses besides bob
		stops   bool
	}{
		{func(*fam, *dev) logs.ID { return logs.ID{} }, false},
		{func(f *fam, _ *dev) logs.ID { return acct(f.a) }, true},
	} {
		f := newFam(t)
		w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
		v := a.sharedVault(t)
		a.grant(t, v, logs.RoleAdmin, b)
		a.grant(t, v, logs.RoleRead, c)
		a.tr = &absent{Transport: a.tr, accounts: []logs.ID{acct(c), tc.refused(f, b)}}
		a.reopen()
		a.mustRead(t, v, 1)
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
		if !tc.stops {
			ok(t, err)
			if len(a.e.Outbox()) != 0 {
				t.Fatalf("follow-ups %+v", a.e.Outbox())
			}
			// Nor may the server refuse to take a role away.
			_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
			want(t, err, sync.ErrForbidden)
			continue
		}
		want(t, err, sync.ErrForbidden)
		if len(a.e.Outbox()) == 0 {
			t.Fatal("the refused follow-ups are gone")
		}
	}
}

// absent refuses to set a role of the accounts.
type absent struct {
	sync.Transport
	accounts []logs.ID
}

func (a *absent) SetVaultMember(ctx context.Context, v, account logs.ID, role string, at uint64) error {
	if slices.Contains(a.accounts, account) {
		return sync.ErrForbidden
	}
	return a.Transport.SetVaultMember(ctx, v, account, role, at)
}

// ---- a process that ends anywhere ----

// cutoff is the transport and the store of a device whose process ends at the at-th step that changes something, before
// or after its effect.
type cutoff struct {
	sync.Transport
	store sync.Store
	steps []string
	at    int // counted from 1
	after bool
	dead  bool
}

func (c *cutoff) do(name string, fn func() error) error {
	if c.dead {
		return errBoom
	}
	c.steps = append(c.steps, name)
	c.dead = len(c.steps) == c.at
	if c.dead && !c.after {
		return errBoom
	}
	err := fn()
	if c.dead {
		return errBoom
	}
	return err
}

func (c *cutoff) Load(name string) ([]byte, error) { return c.store.Load(name) }

func (c *cutoff) Save(name string, b []byte) error {
	return c.do("save", func() error { return c.store.Save(name, b) })
}

func (c *cutoff) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	return c.do("AppendLog", func() error { return c.Transport.AppendLog(ctx, id, e) })
}

func (c *cutoff) SetVaultMember(ctx context.Context, v, account logs.ID, role string, at uint64) error {
	return c.do("SetVaultMember", func() error { return c.Transport.SetVaultMember(ctx, v, account, role, at) })
}

func (c *cutoff) PutEnvelope(ctx context.Context, e sync.Envelope) (n uint64, err error) {
	err = c.do("PutEnvelope", func() (err error) { n, err = c.Transport.PutEnvelope(ctx, e); return err })
	return n, err
}

func (c *cutoff) PutVaultEnvelope(ctx context.Context, v, account logs.ID, seq uint64, p []byte) (n uint64, err error) {
	err = c.do("PutVaultEnvelope", func() (err error) {
		n, err = c.Transport.PutVaultEnvelope(ctx, v, account, seq, p)
		return err
	})
	return n, err
}

// sweep runs op on x once for every step that it takes and for both sides of the step, each time on the same world. Then
// check gets x as it starts again from its files. It returns the steps of the run that nothing ended.
func (x *dev) sweep(t *testing.T, op func() error, check func(t *testing.T, done bool), others ...*dev) []string {
	t.Helper()
	all := append([]*dev{x}, others...)
	begin := x.w.srv.Clone()
	files := map[*dev][]byte{}
	for _, y := range all {
		raw, err := y.store.Load(sync.StateFile)
		ok(t, err)
		files[y] = raw
	}
	var steps []string
	run := func(at int, after bool) {
		x.w.restore(begin.Clone(), all...)
		for _, y := range all {
			ok(t, y.store.Save(sync.StateFile, files[y]))
			y.reopen()
		}
		c := &cutoff{Transport: x.tr, store: x.store, at: at, after: after}
		e, err := x.open(func(cfg *sync.Config) { cfg.Transport, cfg.Store = c, c })
		ok(t, err)
		x.e = e
		err = op()
		if at == 0 {
			ok(t, err)
			steps = c.steps
		} else {
			want(t, err, errBoom)
		}
		x.reopen()
		check(t, at == 0)
	}
	run(0, false)
	for at := range steps {
		for _, after := range []bool{false, true} {
			name := map[bool]string{false: "before ", true: "after "}[after]
			t.Run(name+steps[at], func(t *testing.T) { run(at+1, after) })
		}
	}
	return steps
}

// nextRun is what every client does when it starts: it syncs, performs the follow-ups and completes a rotation.
func (x *dev) nextRun(t *testing.T, v logs.ID) {
	t.Helper()
	_, err := x.e.Resume(x.w.ctx)
	ok(t, err)
	if pending, own := x.e.OwesRotation(v); pending && own {
		_, err := x.e.CompleteVaultRotation(x.w.ctx, x.d, v)
		ok(t, err)
	}
	_, err = x.read(v)
	ok(t, err)
	if fs := x.e.Outbox(); slices.ContainsFunc(fs, func(f sync.Followup) bool { return f.Kind == sync.FollowVaultMirror }) {
		t.Fatalf("follow-ups %+v", fs)
	}
}

// TestRule_RV9_Crash: the process ends at any step of a removal. After the next run the mirror says what the log says,
// whether or not the removal took place, no rotation is owed, the members read, and the removal can be repeated.
func TestRule_RV9_Crash(t *testing.T) {
	for _, role := range []logs.Role{logs.RoleWrite, logs.RoleAdmin} {
		t.Run(string(role), func(t *testing.T) {
			f := newFam(t)
			w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
			v := a.sharedVault(t)
			a.grant(t, v, role, b)
			a.grant(t, v, logs.RoleWrite, c)
			for _, x := range []*dev{a, b, c} {
				x.route()
				x.mustRead(t, v, 1)
			}
			revoke := func() error { _, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)}); return err }
			steps := a.sweep(t, revoke, func(t *testing.T, done bool) {
				a.nextRun(t, v)
				a.agrees(t, v, a, b, c)
				l := a.e.VaultLog(v)
				if r, _ := l.RoleAt(acct(b), l.Head()); r != logs.RoleNone {
					if done {
						t.Fatal("bob is still a member")
					}
					b.mustRead(t, v, 1)
					b.writeIn(v, logs.NewID(), login("the removal did not take place"))
					ok(t, revoke())
				}
				a.agrees(t, v, a, b, c)
				if n := f.rotates(t, v); n != 1 || len(a.e.Outbox()) != 0 {
					t.Fatalf("%d rotates, follow-ups %+v", n, a.e.Outbox())
				}
				_, err := a.read(v)
				ok(t, err)
				n := len(a.e.VaultState(v).Triples())
				c.mustRead(t, v, n)
				c.writeIn(v, logs.NewID(), login("after the removal"))
				a.mustRead(t, v, n+1)
			}, b, c)
			want := []string{"save", "SetVaultMember", "PutEnvelope", "save", "AppendLog", "AppendLog", "PutVaultEnvelope",
				"SetVaultMember", "save"}
			if role == logs.RoleAdmin {
				want = slices.Insert(want, 8, "SetVaultMember", "SetVaultMember")
			}
			if !slices.Equal(steps, want) {
				t.Fatalf("steps %q, want %q", steps, want)
			}
		})
	}
}

// TestRule_RV9_CrashGrant: the process ends at any step of a grant, which raises the role at the server first. After the
// next run the server lets nobody in whom the log does not name.
func TestRule_RV9_CrashGrant(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.route()
	b.route()
	steps := a.sweep(t, func() error {
		if _, err := a.read(v); err != nil {
			return err
		}
		return a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleWrite}})
	}, func(t *testing.T, _ bool) {
		a.nextRun(t, v)
		a.agrees(t, v, a, b)
	}, b)
	if len(steps) < 6 {
		t.Fatalf("steps %q", steps)
	}
}

// TestRule_RV9_CrashFork: the process ends at any step of a fork resolution that takes the right to write from carol. The
// next run repeats the resolution unless it took place; then the mirror says what the log says.
func TestRule_RV9_CrashFork(t *testing.T) {
	f, b, c, d, v := vaultForkFam(t)
	w, a := f.w, f.a
	resolve := func() error { _, err := a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), yesFork); return err }
	a.sweep(t, resolve, func(t *testing.T, done bool) {
		_, _ = a.e.Resume(w.ctx) // the log waits for its resolution
		if err := a.e.SyncVaultLog(w.ctx, v); err != nil {
			if done {
				t.Fatalf("resolved: %v", err)
			}
			if err := a.e.AcceptLogResolution(w.ctx, vaultID(v), yesFork); err != nil {
				ok(t, resolve())
			}
		}
		a.nextRun(t, v)
		a.agrees(t, v, a, b, c, d)
		if l := a.e.VaultLog(v); l.RotationPending() || len(l.Active()) != 3 {
			t.Fatalf("pending %v, %d members", l.RotationPending(), len(l.Active()))
		}
		b.mustRead(t, v, 1)
		b.writeIn(v, logs.NewID(), login("after the resolution"))
		a.mustRead(t, v, 2)
	}, b, c, d)
}

// TestRule_RV9_CrashRelease: the process ends at any step of a release: it took place or can be repeated.
func TestRule_RV9_CrashRelease(t *testing.T) {
	w, a, b, v := staleAfterSelfDemotion(t)
	a.route()
	b.route()
	release := func() error {
		if err := a.e.SyncVaultLog(w.ctx, v.id); err != nil {
			return err
		}
		ok(t, a.e.AddTK(v.id, 0, v.tk))
		r, err := a.e.ReleasableVault(w.ctx, v.id)
		if err != nil {
			return err
		}
		_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
		return err
	}
	a.sweep(t, release, func(t *testing.T, _ bool) {
		ok(t, a.e.SyncVaultLog(w.ctx, v.id))
		if len(a.bindings(v.id)) == 1 { // that of bob's own demotion
			ok(t, release())
		}
		ok(t, a.e.AddTK(v.id, 0, v.tk))
		_, err := a.e.SyncVault(w.ctx, v.id)
		ok(t, err)
		if got := a.bindings(v.id); !slices.Equal(got, slices.Repeat([]logs.HeadBinding{served(t, w, v.id)}, 2)) {
			t.Fatalf("names %+v", got)
		}
	}, b)
}

// ---- a head chain that does not validate ----

// spoils stores a head record after the last one, as a member with a client of its own does: the server cannot read it
// and keeps the number and hash that the member states.
func (x *dev) spoils(t *testing.T, v logs.ID, record []byte, hash logs.Hash) {
	t.Helper()
	end, some := served(t, x.w, v).Head()
	if !some {
		t.Fatal("setup: no head")
	}
	l := x.e.VaultLog(v)
	ok(t, x.w.srv.Session(acct(x)).PutHead(x.w.ctx, v, sync.HeadAppend{Seq: end.Seq + 1, LogSeq: l.Head().Seq,
		Prev: &end.Hash, Hash: hash, Record: record}))
}

// TestRule_HD12_BrokenChain: bob stores something that is no valid head. No entry names it by itself. The user is asked
// within the removal, when bob has lost his right to write: he cannot change the end any more, and nothing that another
// operation does (Resume) gives him the right back before the entries stand. A release never asks.
func TestRule_HD12_BrokenChain(t *testing.T) {
	garbage := func(t *testing.T, b *dev, v logs.ID) { b.spoils(t, v, []byte{1}, logs.Hash{7}) }
	otherHash := func(t *testing.T, b *dev, v logs.ID) {
		step, err := b.e.NextHead(v, b.d.Identity(), nil)
		ok(t, err)
		b.spoils(t, v, (&sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}).Encode(), logs.Hash{7})
	}
	for name, spoil := range map[string]func(*testing.T, *dev, logs.ID){"garbage": garbage, "other hash": otherHash} {
		t.Run(name, func(t *testing.T) {
			f := newFam(t)
			w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
			v := a.sharedVault(t)
			a.grant(t, v, logs.RoleWrite, b)
			a.grant(t, v, logs.RoleRead, c)
			b.mustRead(t, v, 1)
			a.mustRead(t, v, 1)
			spoil(t, b, v)
			n := len(w.srv.Log(vaultID(v)))
			end := logs.BindHead(logs.HeadRef{Seq: 1, Hash: logs.Hash{7}})
			broken := func(err error) {
				t.Helper()
				want(t, err, sync.ErrBrokenHeads)
				var be *sync.BrokenHeadsError
				if !errors.As(err, &be) || be.Vault != v || be.End != end {
					t.Fatalf("got %+v", be)
				}
				if got := len(w.srv.Log(vaultID(v))); got != n {
					t.Fatalf("%d entries were stored", got-n)
				}
			}
			remove := func() error { _, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)}); return err }
			broken(a.e.RotateVault(w.ctx, a.d, v)) // nobody to ask
			broken(remove())

			asked, answer := 0, false
			a.confirm = func(be *sync.BrokenHeadsError) bool {
				asked++
				broken(be)
				if err := w.srv.Session(acct(b)).PutHead(w.ctx, v, sync.HeadAppend{Seq: 2, LogSeq: a.e.VaultLog(v).Head().Seq,
					Prev: &logs.Hash{7}, Hash: logs.Hash{8}, Record: []byte{1}}); !errors.Is(err, sync.ErrForbidden) {
					t.Errorf("bob moves the end during the question: %v", err)
				}
				return answer
			}
			a.reopen()
			_, err := a.e.Resume(w.ctx)
			ok(t, err)
			err = remove()
			want(t, err, sync.ErrDeclined)
			broken(err)
			// The operation broke off: a later start gives bob the role that the log still grants (SH-9).
			a.reopen()
			_, err = a.e.Resume(w.ctx)
			ok(t, err)
			if got := w.srv.Role(v, acct(b)); got != "write" || asked != 1 {
				t.Fatalf("bob's role at the server %q, asked %d times", got, asked)
			}
			answer = true
			if _, err := a.e.ReleasableVault(w.ctx, v); err == nil {
				t.Fatal("a release is offered")
			}
			last := a.e.VaultLog(v).Head()
			en, err := logs.NewEntry(logs.Draft{Log: vaultID(v), Seq: last.Seq + 1, Prev: &last.Hash, Type: logs.TypeRevoke,
				Body: logs.RevokeBody{Principal: acct(c), Head: end}, Signers: []logs.Signer{{Account: acct(a), Ref: a.d.Log().Head()}}})
			ok(t, err)
			broken(a.e.AppendVault(w.ctx, v, []*logs.Entry{en.Sign(a.d.Identity())}))
			if asked != 1 {
				t.Fatalf("asked %d times", asked)
			}
			// The entries are stored; the vault stops at bob's head for everybody.
			if err := remove(); errors.Is(err, sync.ErrBrokenHeads) {
				t.Fatalf("not confirmed: %v", err)
			}
			ok(t, a.e.SyncVaultLog(w.ctx, v))
			if got := a.bindings(v); !slices.Equal(got, []logs.HeadBinding{end, end}) || asked != 2 {
				t.Fatalf("names %+v, asked %d times", got, asked)
			}
			a.agrees(t, v, a, b, c)
		})
	}
}

// TestBrokenChainAsked: the user confirms an end, not a vault. A removal that starts over asks again if another writer
// moved the end, and only then.
func TestBrokenChainAsked(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b, c)
	c.mustRead(t, v, 1)
	b.mustRead(t, v, 1)
	a.mustRead(t, v, 1)
	b.spoils(t, v, []byte{1}, logs.Hash{7})
	var asked []logs.HeadBinding
	a.confirm = func(be *sync.BrokenHeadsError) bool {
		if asked = append(asked, be.End); len(asked) == 1 {
			ok(t, w.srv.Session(acct(c)).PutHead(w.ctx, v, sync.HeadAppend{Seq: 2, LogSeq: c.e.VaultLog(v).Head().Seq,
				Prev: &logs.Hash{7}, Hash: logs.Hash{8}, Record: []byte{1}}))
		}
		return true
	}
	lost := 0
	a.withFaults(func(op string, _ logs.ID) error {
		if op == "AppendLog" && len(asked) == 2 && lost == 0 {
			lost++
			return sync.ErrConflict // the same end once more
		}
		return nil
	})
	if _, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)}); errors.Is(err, sync.ErrBrokenHeads) {
		t.Fatal(err)
	}
	ends := []logs.HeadBinding{logs.BindHead(logs.HeadRef{Seq: 1, Hash: logs.Hash{7}}),
		logs.BindHead(logs.HeadRef{Seq: 2, Hash: logs.Hash{8}})}
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	if got := a.bindings(v); lost != 1 || !slices.Equal(asked, ends) || !slices.Equal(got, []logs.HeadBinding{ends[1], ends[1]}) {
		t.Fatalf("asked for %+v, names %+v", asked, got)
	}
}

// TestRule_HD12_NoSuchEnd: the server shows alice's device, and maybe only this one, a chain that does not validate. What
// would cut off a head that the device accepted, or cannot be the end of the served records, is never offered: an entry
// that names it would stop the vault for the members with the whole chain, or keep every later entry from naming a head.
func TestRule_HD12_NoSuchEnd(t *testing.T) {
	garbage := func(p *sync.HeadPage, seq uint64) {
		p.Records = append(p.Records, []byte{1})
		p.End = logs.BindHead(logs.HeadRef{Seq: seq, Hash: logs.Hash{9}})
	}
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	first := w.srv.Clone()
	ok(t, first.Session(acct(b)).PutHead(w.ctx, v, bobsHead(t, b, v)))
	other, err := first.Session(acct(b)).GetHeads(w.ctx, v, 1)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("second")) // accepted: seq 1
	for name, tc := range map[string]struct {
		edit func(p *sync.HeadPage)
		want error
	}{
		"withheld":               {func(p *sync.HeadPage) { p.Records = nil }, sync.ErrRollback},
		"own head, another hash": {func(p *sync.HeadPage) { p.End = logs.BindHead(logs.HeadRef{Seq: 1, Hash: logs.Hash{9}}) }, sync.ErrFork},
		"another chain":          {func(p *sync.HeadPage) { p.Records = slices.Clone(other.Records); garbage(p, 2) }, sync.ErrMalformed},
		"no head at all":         {func(p *sync.HeadPage) { p.Records = [][]byte{{1}}; garbage(p, 2) }, sync.ErrMalformed},
		"a number far ahead":     {func(p *sync.HeadPage) { garbage(p, math.MaxInt64) }, sync.ErrMalformed},
		"a number too low":       {func(p *sync.HeadPage) { garbage(p, 2); garbage(p, 2) }, sync.ErrMalformed},
		"own number, no head":    {func(p *sync.HeadPage) { p.Records = nil; garbage(p, 1) }, sync.ErrMalformed},
		"no end":                 {func(p *sync.HeadPage) { garbage(p, 2); p.End = logs.HeadBinding{} }, sync.ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			tr := a.tr
			defer func() { a.tr = tr }()
			a.tr = &pages{Transport: tr, edit: tc.edit}
			a.confirm = func(be *sync.BrokenHeadsError) bool { t.Errorf("offered %+v", be.End); return false }
			a.reopen()
			_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
			if want(t, err, tc.want); errors.Is(err, sync.ErrBrokenHeads) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// bobsHead is the next head that b signs, as its device sends it.
func bobsHead(t *testing.T, b *dev, v logs.ID) sync.HeadAppend {
	t.Helper()
	step, err := b.e.NextHead(v, b.d.Identity(), nil)
	ok(t, err)
	sh, err := items.DecodeSignedHead(step.Head)
	ok(t, err)
	prev := logs.Hash(*sh.Head.Prev)
	return sync.HeadAppend{Seq: sh.Head.Seq, LogSeq: sh.Head.VaultLog.Seq, Prev: &prev, Hash: logs.Hash(sh.HeadHash),
		Record: (&sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}).Encode()}
}

// pages edits the pages of heads.
type pages struct {
	sync.Transport
	edit func(*sync.HeadPage)
}

func (p *pages) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	page, err := p.Transport.GetHeads(ctx, v, from)
	p.edit(&page)
	return page, err
}

// shortHeads serves only the first n heads.
type shortHeads struct {
	sync.Transport
	n     int
	noEnd bool // states no end
}

func (s *shortHeads) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	page, err := s.Transport.GetHeads(ctx, v, 0)
	if err != nil {
		return page, err
	}
	page.Records = page.Records[min(int(from), s.n):s.n]
	if page.End = harness.EndOf(page.Records, logs.HeadBinding{}); s.noEnd {
		page.End = logs.HeadBinding{}
	}
	return page, nil
}

// TestBoundEndMovedLog (04 SY-8): a head names an entry that the log fetched before does not hold yet. That is a lost
// race; if the server has no such entry, the chain does not validate.
func TestBoundEndMovedLog(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	b.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	fl.hook = during("GetHeads", func() {
		appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
		b.mustRead(t, v, 1)
		b.writeIn(v, logs.NewID(), login("at the new position"))
	})
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	a.mustRead(t, v, 2)

	a.grant(t, v, logs.RoleAdmin, b)
	b.mustRead(t, v, 2)
	appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
	b.mustRead(t, v, 2)
	b.writeIn(v, logs.NewID(), login("at a withheld position"))
	n := a.e.VaultLog(v).Len()
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id != vaultID(v) {
			return out
		}
		return upTo(t, out, n)
	}})
	want(t, a.e.RotateVault(w.ctx, a.d, v), sync.ErrBrokenHeads, sync.ErrRollback)
}

// TestBoundEndFetches: a failed fetch while the end of the chain is looked for is the error of the operation.
func TestBoundEndFetches(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	b.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	heads, failed := 0, false
	fl.hook = func(op string, id logs.ID) error {
		if op == "GetHeads" {
			if heads++; heads == 2 { // the first fetch is for AN-2
				appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
				b.mustRead(t, v, 1)
				b.writeIn(v, logs.NewID(), login("at the new position"))
			}
			return nil
		}
		if op == "GetLog" && heads == 2 && id == v && !failed { // whether the log moved on
			failed = true
			return errBoom
		}
		return nil
	}
	err := a.e.RotateVault(w.ctx, a.d, v)
	want(t, err, errBoom)
	if errors.Is(err, sync.ErrBrokenHeads) {
		t.Fatalf("a failed fetch counts as a broken chain: %v", err)
	}
	fl.hook = failNth("GetHeads", 3)
	ok(t, a.e.RotateVault(w.ctx, a.d, v)) // nobody is lowered: the end is fetched once
	for _, n := range []int{1, 2, 3} {    // for AN-2, before and after the role was lowered
		fl.hook = failNth("GetHeads", n)
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
		want(t, err, errBoom)
	}
	fl.hook = failOn("SetVaultMember")
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	want(t, err, errBoom)
}

// TestReleaseNotRepeated (HD-12): a release that lost its race is not repeated with an end that the admin was not shown.
func TestReleaseNotRepeated(t *testing.T) {
	w, a, b, v := demotedThenRotated(t, logs.RoleRead)
	fl := a.withFaults(nil)
	w.srv.SetRole(v.id, acct(b), "write") // the server goes along with bob
	_, err := a.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	want(t, err, sync.ErrNoKey) // the heads cannot be shown without their keys
	if len(r.Objects) != 1 || len(r.Heads) != 0 {
		t.Fatalf("shown %+v %+v", r.Objects, r.Heads)
	}
	ok(t, a.e.Keys().Add(r.Log, 0, v.tk))
	r, err = a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	appends := 0
	fl.hook = func(op string, _ logs.ID) error {
		if op == "AppendLog" {
			appends++
			return sync.ErrConflict
		}
		return nil
	}
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	want(t, err, sync.ErrConflict)
	if appends != 1 {
		t.Fatalf("%d attempts", appends)
	}
	// The heads go on between the check of the end and the fetch of the contents.
	fetches := 0
	fl.hook = func(op string, id logs.ID) error {
		if op != "GetHeads" || id != v.id {
			return nil
		}
		if fetches++; fetches == 2 {
			end, _ := served(t, w, v.id).Head()
			step, err := b.e.VaultState(v.id).NextHead(b.d.Identity(), items.LogRef{Seq: 1, Hash: items.Hash(v.entries[1].Hash())},
				b.e.Author(), nil)
			ok(t, err)
			rec := (&sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}).Encode()
			ok(t, w.srv.Session(acct(b)).PutHead(w.ctx, v.id, sync.HeadAppend{Seq: end.Seq + 1, LogSeq: v.last().Seq,
				Prev: &end.Hash, Hash: logs.Hash(crypto.Hash(rec)), Record: rec}))
		}
		return nil
	}
	_, err = a.e.ReleasableVault(w.ctx, v.id)
	if err == nil {
		t.Fatal("a chain that moved on is shown")
	}
}

// TestResumeMirrorWaitingLog (RV-9, 03 AN-1): alice began to remove bob and broke off; an entry of his waits for the
// anchor of his new identity, which the server does not take from a reader. Alice's next run gives him the role of the
// log back, and carol the one that the waiting entry says. The same if the whole log waits, from its first entry on.
func TestResumeMirrorWaitingLog(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleWrite, c)
	fl := a.withFaults(nil)
	breaksOff := func(x *dev) {
		t.Helper()
		a.mustRead(t, v, 1)
		fl.hook = failOn("AppendLog")
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(x)})
		want(t, err, errBoom)
		fl.hook = nil
	}
	breaksOff(c)
	breaksOff(b)
	w.srv.SetRole(v, acct(b), "admin") // his entry came just before
	appendVault(t, b, v, logs.TypeSetRole,
		logs.VaultSetRoleBody{Principal: acct(c), Role: logs.RoleRead, Head: served(t, w, v)})
	rotate(t, b)
	w.srv.SetRole(v, acct(b), "read")
	w.srv.SetRole(v, acct(c), "write")
	want(t, a.e.SyncVaultLog(w.ctx, v), logs.ErrAnchorPending)
	anchor := func() error { return b.e.RotateVault(w.ctx, b.d, v) } // the re-anchoring of 05 §6
	want(t, anchor(), sync.ErrForbidden)
	_, err := a.e.Resume(w.ctx)
	ok(t, err)
	if w.srv.Role(v, acct(b)) != "admin" || w.srv.Role(v, acct(c)) != "read" {
		t.Fatalf("bob %q, carol %q", w.srv.Role(v, acct(b)), w.srv.Role(v, acct(c)))
	}
	want(t, a.e.SyncVaultLog(w.ctx, v), logs.ErrAnchorPending)
	ok(t, anchor())
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	a.agrees(t, v, a, b, c)

	v = b.sharedVault(t)
	b.grant(t, v, logs.RoleAdmin, a)
	a.accepts(b)
	breaksOff(b)
	w.srv.SetRole(v, acct(b), "admin")
	b.grant(t, v, logs.RoleRead, c)
	rotate(t, b)
	w.srv.SetRole(v, acct(b), "read")
	want(t, a.e.SyncVaultLog(w.ctx, v), logs.ErrAnchorPending)
	want(t, anchor(), sync.ErrForbidden)
	_, err = a.e.Resume(w.ctx)
	ok(t, err)
	ok(t, anchor())
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	a.agrees(t, v, a, b)
}

// ---- the resolution of a fork ----

// ruledOut: alice removed carol from her vault while carol wrote one more head; the server was restored and shows the
// branch without the removal, on which bob signed something else. On alice's branch no head may follow the one she named.
func ruledOut(t *testing.T) (f *fam, b, c *dev, v logs.ID) {
	t.Helper()
	f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleWrite)
	b, c = ms[0], ms[1]
	_, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	f.w.restore(snap, f.a, b, c)
	c.writeIn(v, logs.NewID(), login("ruled out"))
	appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
	return f, b, c, v
}

// recording returns a confirm that records what was shown.
func recording(shown *[]sync.LogFork) func(sync.LogFork) bool {
	return func(fk sync.LogFork) bool {
		*shown = append(*shown, fk)
		return true
	}
}

// TestRule_FR10_Readmitted: a resolution makes heads valid again that the abandoned branch had ruled out. The user is
// shown them before anything is changed, also when the chain does not validate; then the entries name its end only after
// a second confirmation of exactly that end.
func TestRule_FR10_Readmitted(t *testing.T) {
	f, b, c, v := ruledOut(t)
	w, a := f.w, f.a
	b.mustRead(t, v, 2)
	b.writeIn(v, logs.NewID(), login("ruled out by alice's rotate"))
	for n := 1; n <= 2; n++ { // for the question, and after it
		a.withFaults(failNth("GetHeads", n))
		_, err := a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), yesFork)
		want(t, err, errBoom)
	}
	a.withFaults(nil)
	b.spoils(t, v, []byte{1}, logs.Hash{7})
	var shown []sync.LogFork
	_, err := a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), recording(&shown))
	want(t, err, sync.ErrBrokenHeads)
	var be *sync.BrokenHeadsError
	if !errors.As(err, &be) || len(shown) != 1 ||
		!slices.Equal(authors(shown[0].Readmitted), []sync.WaitingHead{{Account: acct(c), Seq: 1}, {Account: acct(b), Seq: 2}}) {
		t.Fatalf("shown %+v, %+v", shown, be)
	}
	a.confirm = func(got *sync.BrokenHeadsError) bool { return got.End == be.End && w.srv.Role(v, acct(c)) == "read" }
	a.reopen()
	_, err = a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), recording(&shown))
	ok(t, err)
	if got := a.bindings(v); !slices.Equal(got[len(got)-3:], []logs.HeadBinding{be.End, be.End, be.End}) || len(shown) != 2 {
		t.Fatalf("names %+v, asked %d times", got, len(shown))
	}
	a.agrees(t, v, a, b, c)
}

// TestForkAsked: a resolution that loses a race asks again only if somebody else changed what the user saw.
func TestForkAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		second bool                                           // the race is lost at the second entry, after the own resolve-fork
		then   func(t *testing.T, bob func(), restore func()) // before the next attempt
		asked  int
	}{
		"a head":                            {asked: 1},
		"a head after the own resolve-fork": {second: true, asked: 1},
		"an entry":                          {then: func(_ *testing.T, bob, _ func()) { bob() }, asked: 2},
		"a shorter branch":                  {then: func(_ *testing.T, _, restore func()) { restore() }, asked: 2},
		"another branch":                    {then: func(_ *testing.T, bob, restore func()) { restore(); bob() }, asked: 2},
	} {
		t.Run(name, func(t *testing.T) {
			f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleWrite, logs.RoleWrite)
			w, a, b, c, d := f.w, f.a, ms[0], ms[1], ms[2]
			_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
			ok(t, err)
			w.restore(snap, a, b, c, d)
			ok(t, b.e.RotateVault(w.ctx, b.d, v))
			short := w.srv.Clone()
			state, err := b.store.Load(sync.StateFile)
			ok(t, err)
			rotates := func() { ok(t, b.e.RotateVault(w.ctx, b.d, v)) }
			rotates()

			fl := a.withFaults(nil)
			took := 0
			race := writesBefore(t, d, v, "AppendLog", 1, &took)
			if tc.second {
				race = secondAppend(race)
			}
			fl.hook = func(op string, id logs.ID) error {
				if op == "GetLog" && took == 1 && tc.then != nil {
					took++
					tc.then(t, rotates, func() {
						w.restore(short, a, b, c, d)
						ok(t, b.store.Save(sync.StateFile, state))
						b.reopen()
					})
				}
				return race(op, id)
			}
			var shown []sync.LogFork
			_, err = a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), recording(&shown))
			ok(t, err)
			if took == 0 || len(shown) != tc.asked {
				t.Fatalf("asked %d times, want %d", len(shown), tc.asked)
			}
			fl.hook = nil
			_, err = a.read(v)
			ok(t, err)
			a.agrees(t, v, a, b, c, d)
		})
	}
}

// authors returns the authors and numbers of heads.
func authors(heads []sync.ForkHead) []sync.WaitingHead {
	var out []sync.WaitingHead
	for _, h := range heads {
		out = append(out, sync.WaitingHead{Account: h.Account, Seq: h.Seq})
	}
	return out
}

// TestForkHeadsWithheld (FR-7, HD-12): the server shows a head that alice's branch had ruled out only once she has
// answered. She is asked again before an entry names an end that covers it.
func TestForkHeadsWithheld(t *testing.T) {
	f, _, c, v := ruledOut(t)
	a := f.a
	var shown []sync.LogFork
	a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte {
		if len(shown) == 0 {
			return out[:min(1, len(out))]
		}
		return out
	}})
	n, again := len(f.w.srv.Log(vaultID(v))), false
	confirm := func(fk sync.LogFork) bool {
		shown = append(shown, fk)
		return len(shown) == 1 || again
	}
	resolve := func() error { _, err := a.e.ResolveLogFork(f.w.ctx, a.d, vaultID(v), confirm); return err }
	want(t, resolve(), sync.ErrDeclined)
	want1 := []sync.WaitingHead{{Account: acct(c), Seq: 1}}
	if len(shown) != 2 || len(shown[0].Readmitted) != 0 || !slices.Equal(authors(shown[1].Readmitted), want1) {
		t.Fatalf("shown %+v", shown)
	}
	if got := len(f.w.srv.Log(vaultID(v))); got != n {
		t.Fatalf("%d entries were stored", got-n)
	}
	shown, again = nil, true
	ok(t, resolve())
	if got := a.bindings(v); len(shown) != 2 || got[len(got)-1] != served(t, f.w, v) {
		t.Fatalf("names %+v, asked %d times", got, len(shown))
	}
}

// TestForkStale (03 AN-2): a removed authority of alice signs with her former identity on the branch that she is about to
// keep. The resolution shows it before: it anchors the entries of her account. It does not refuse, because no other way
// leads out of the fork. What her device accepted before the rotation is not listed.
func TestForkStale(t *testing.T) {
	f, ms, v, _ := forkBase(t, logs.RoleAdmin, logs.RoleWrite, logs.RoleRead)
	w, a, b, c, d := f.w, f.a, ms[0], ms[1], ms[2]
	b.writeIn(v, logs.NewID(), login("accepted after a head of alice"))
	a.mustRead(t, v, 2)
	snap := w.srv.Clone()
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	d.mustRead(t, v, 2)
	w.restore(snap, a, b, c, d)
	b.mustRead(t, v, 2)
	old, author := a.d.Identity(), a.e.Author()
	last := b.e.VaultLog(v).Head()
	en, err := logs.NewEntry(logs.Draft{Log: vaultID(v), Seq: last.Seq + 1, Prev: &last.Hash, Type: logs.TypeAnchor,
		Body: logs.VaultAnchorBody{}, Signers: []logs.Signer{{Account: acct(a), Ref: a.d.Log().Head()}}})
	ok(t, err)
	ok(t, b.e.AppendVault(w.ctx, v, []*logs.Entry{en.Sign(old)}))
	b.mustRead(t, v, 2)
	rotate(t, a)
	pos, _ := b.e.Position(v)
	step, err := b.e.VaultState(v).NextHead(old, pos, author, nil)
	ok(t, err)
	sh, err := items.DecodeSignedHead(step.Head)
	ok(t, err)
	b.spoils(t, v, (&sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}).Encode(), logs.Hash(sh.HeadHash))

	forged := []sync.ForkHead{{Account: acct(a), Seq: 2, Hash: logs.Hash(sh.HeadHash)}}
	var shown []sync.LogFork
	hide := func(out [][]byte) [][]byte {
		if len(shown) == 0 {
			return out[:min(2, len(out))]
		}
		return out
	}
	a.withRewriter(&rewriter{heads: hide}) // only after the answer: asked again
	_, err = a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), recording(&shown))
	ok(t, err)
	if len(shown) != 2 || !slices.Equal(shown[0].Stale, []logs.LogRef{en.Ref()}) || len(shown[0].StaleHeads) != 0 ||
		!slices.Equal(shown[1].StaleHeads, forged) {
		t.Fatalf("shown %+v", shown)
	}
	// The entry is anchored, the head still waits for alice (AN-1) as after every rotation, until another admin removes her.
	_, err = a.read(v)
	want(t, err, logs.ErrAnchorPending)
	ok(t, b.e.SyncVaultLog(w.ctx, v))
	_, err = b.e.Revoke(w.ctx, b.d, v, []logs.ID{acct(a)})
	ok(t, err)
	b.mustRead(t, v, 2)

	// Dave's device is on the abandoned branch as well; the forgeries are no matter of his account.
	fk, err := d.e.LogForkOf(w.ctx, vaultID(v))
	ok(t, err)
	if len(fk.Stale) != 0 || len(fk.StaleHeads) != 0 || fk.HeadsErr != nil {
		t.Fatalf("dave is shown %+v", fk)
	}
}

// TestForkStaleLostHead: the served chain does not hold the head that the device accepted, so no head of the own account
// under a former identity is known to be validated.
func TestForkStaleLostHead(t *testing.T) {
	f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleWrite)
	w, a, b, c := f.w, f.a, ms[0], ms[1]
	a.writeIn(v, logs.NewID(), login("lost"))
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	w.restore(snap, a, b, c)
	appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
	rotate(t, a)
	fk, err := a.e.LogForkOf(w.ctx, vaultID(v))
	ok(t, err)
	if !slices.Equal(authors(fk.StaleHeads), []sync.WaitingHead{{Account: acct(a), Seq: 0}}) {
		t.Fatalf("shown %+v", fk.StaleHeads)
	}
}

// TestAcceptShowsHeads (FR-8, FR-10): a member that follows a resolution is shown the heads that count again. A chain that
// does not validate does not keep it from following (an admin named its end), but it is told that the list may be
// incomplete.
func TestAcceptShowsHeads(t *testing.T) {
	f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleWrite, logs.RoleRead)
	w, a, b, c, d := f.w, f.a, ms[0], ms[1], ms[2]
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	d.mustRead(t, v, 1)
	w.restore(snap, a, b, c, d)
	c.writeIn(v, logs.NewID(), login("ruled out"))
	d.withFaults(during("GetHeads", func() {
		appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
		b.mustRead(t, v, 2)
		b.writeIn(v, logs.NewID(), login("at the new position"))
	}))
	never := func(sync.LogFork) bool { t.Error("asked about a log that moved on"); return false }
	want(t, d.e.AcceptLogResolution(w.ctx, vaultID(v), never), sync.ErrConflict)
	appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{})
	c.mustRead(t, v, 3)
	c.spoils(t, v, []byte{1}, logs.Hash{7})
	a.confirm = func(*sync.BrokenHeadsError) bool { return true }
	a.reopen()
	_, err = a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), yesFork)
	ok(t, err)
	d.withFaults(failNth("GetHeads", 1))
	want(t, d.e.AcceptLogResolution(w.ctx, vaultID(v), yesFork), errBoom)
	d.reopen()
	var shown []sync.LogFork
	ok(t, d.e.AcceptLogResolution(w.ctx, vaultID(v), recording(&shown)))
	if len(shown) != 1 || !slices.Equal(authors(shown[0].Readmitted)[:1], []sync.WaitingHead{{Account: acct(c), Seq: 1}}) ||
		shown[0].HeadsErr == nil {
		t.Fatalf("shown %+v", shown)
	}
	ok(t, d.e.SyncVaultLog(w.ctx, v))
}

// TestForkStarved (RV-9): a resolution that loses every race names the account that keeps writing.
func TestForkStarved(t *testing.T) {
	f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleWrite, logs.RoleWrite)
	w, a, b, c, d := f.w, f.a, ms[0], ms[1], ms[2]
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	w.restore(snap, a, b, c, d)
	ok(t, b.e.RotateVault(w.ctx, b.d, v))
	fl := a.withFaults(nil)
	took := 0
	fl.hook = writesBefore(t, d, v, "AppendLog", -1, &took)
	_, err = a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), yesFork)
	want(t, err, sync.ErrConflict)
	var race *sync.RaceError
	if !errors.As(err, &race) || !slices.Equal(race.Writers, []logs.ID{acct(d)}) || took != 6 {
		t.Fatalf("%v after %d heads", err, took)
	}
}

// TestPersonalBrokenChain (AN-2): the personal vault has no end to name, so a chain that does not decode stops its
// rotation at once.
func TestPersonalBrokenChain(t *testing.T) {
	f := newFam(t)
	a := f.a
	a.writeIn(a.vault, logs.NewID(), login("x"))
	n := len(f.w.srv.Log(vaultID(a.vault)))
	a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte { return append(out, []byte{1}) }})
	if err := a.e.RotateVault(f.w.ctx, a.d, a.vault); err == nil || len(f.w.srv.Log(vaultID(a.vault))) != n {
		t.Fatalf("rotated: %v", err)
	}
}

// TestForkCarriesReader (FR-7, VL-11): a role that the abandoned branch lowered to read takes the right to write, so its
// set-role names the end as well.
func TestForkCarriesReader(t *testing.T) {
	f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleWrite)
	w, a, b, c := f.w, f.a, ms[0], ms[1]
	appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(c), Role: logs.RoleRead, Head: served(t, w, v)})
	w.restore(snap, a, b, c)
	ok(t, b.e.RotateVault(w.ctx, b.d, v))
	_, err := a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), yesFork)
	ok(t, err)
	if got := a.bindings(v); len(got) != 4 { // bob's rotate, resolve-fork, set-role, rotate
		t.Fatalf("names %+v", got)
	}
	a.agrees(t, v, a, b, c)
}

// ---- refusals ----

// TestBoundRefusals: what is refused before anything is changed.
func TestBoundRefusals(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	a.mustRead(t, v, 1)
	writes := w.srv.Writes()
	_, err := a.e.Revoke(w.ctx, b.d, v, []logs.ID{acct(b)})
	want(t, err, logs.ErrUnauthorised)
	if !strings.Contains(err.Error(), "a device of another account") {
		t.Fatalf("got %v", err)
	}
	b.mustRead(t, v, 1)
	err = b.e.RotateVault(w.ctx, b.d, v)
	want(t, err, logs.ErrUnauthorised)
	if !strings.Contains(err.Error(), "only an admin of the vault may do this") {
		t.Fatalf("got %v", err)
	}
	// The own check refuses the entries, before any server sees them.
	fl := a.withFaults(failOn("AppendLog"))
	a.mustRead(t, v, 1)
	for _, h := range []logs.HeadBinding{logs.NoHead(), logs.BindHead(logs.HeadRef{Seq: 1, Hash: logs.Hash{1}})} {
		e := vaultEntry(t, v, lastEntry(a, v), a, logs.TypeRevoke, logs.RevokeBody{Principal: acct(b), Head: h})
		want(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{e}), sync.ErrConflict)
	}
	if got := w.srv.Writes(); got != writes {
		t.Fatalf("%d writes", got-writes)
	}
	fl.hook = nil
	// Only the entries that take a right to write name the end.
	lower := vaultEntry(t, v, lastEntry(a, v), a, logs.TypeSetRole,
		logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead, Head: served(t, w, v)})
	raise := vaultEntry(t, v, lower, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleWrite})
	ok(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{lower, raise}))

	// An engine whose copy of the own account is older than the device: the own check refuses the entry.
	old, err := account.Restore(a.d.Log().Clone(), a.d.Saved(), opts("alice"))
	ok(t, err)
	e, err := a.open(func(c *sync.Config) { c.Account = old })
	ok(t, err)
	rotate(t, a)
	want(t, e.RotateVault(w.ctx, a.d, v), logs.ErrUnauthorised)
}

// TestBoundWithheldHeads (HD-11, VL-11): the server shows a chain that ends before a head that the log names. No entry
// may name that end, so there is nothing to confirm.
func TestBoundWithheldHeads(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.writeIn(v, logs.NewID(), login("second"))
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	b.tr = &shortHeads{Transport: b.tr, n: 1}
	b.reopen()
	err := b.e.RotateVault(w.ctx, b.d, v)
	want(t, err, sync.ErrMissing)
	if errors.Is(err, sync.ErrBrokenHeads) {
		t.Fatalf("offered to confirm: %v", err)
	}
	b.tr.(*shortHeads).noEnd = true
	want(t, b.e.RotateVault(w.ctx, b.d, v), sync.ErrMissing)
}

// TestBoundEndMissingAccount (SY-8): a head names a position of its author's account log that the server withholds, also
// when asked again: the chain does not validate.
func TestBoundEndMissingAccount(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	a.mustRead(t, v, 1)
	n := b.d.Log().Len()
	out, err := b.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	ok(t, b.e.Publish(w.ctx, out))
	b.mustRead(t, v, 1)
	b.writeIn(v, logs.NewID(), login("at the new position"))
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID != acct(b) {
			return out
		}
		return upTo(t, out, n)
	}})
	want(t, a.e.RotateVault(w.ctx, a.d, v), sync.ErrBrokenHeads, sync.ErrRollback)
}

// TestBoundEndAccountMoved (SY-8): the author's account log grew after it was fetched. It is fetched again, and the end is
// named.
func TestBoundEndAccountMoved(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	fetches := 0
	fl.hook = func(op string, _ logs.ID) error {
		if op != "GetHeads" {
			return nil
		}
		if fetches++; fetches != 2 { // the first one is for AN-2, before bob's account log is fetched
			return nil
		}
		out, err := b.d.AddCredential([]byte("c"), "c")
		ok(t, err)
		ok(t, b.e.Publish(w.ctx, out))
		b.mustRead(t, v, 1)
		b.writeIn(v, logs.NewID(), login("at the new position"))
		return nil
	}
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	if got := a.bindings(v); got[len(got)-1] != served(t, w, v) {
		t.Fatalf("names %+v", got)
	}
}

// TestReleasableWaitingEpoch (AN-4, HD-12): the log waits for bob, and carol, who does not know of his rotation yet,
// rotated the vault and wrote. The release shows the vault with the heads of that epoch.
func TestReleasableWaitingEpoch(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b, c)
	a.mustRead(t, v, 1)
	b.mustRead(t, v, 1)
	appendVault(t, b, v, logs.TypeAnchor, logs.VaultAnchorBody{}) // alice has not seen it
	n := b.d.Log().Len()
	rotate(t, b)
	c.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID != acct(b) {
			return out
		}
		return upTo(t, out, n)
	}})
	c.mustRead(t, v, 1)
	ok(t, c.e.RotateVault(w.ctx, c.d, v))
	c.writeIn(v, logs.NewID(), login("in the new epoch"))
	want(t, a.e.SyncVaultLog(w.ctx, v), logs.ErrAnchorPending)
	r, err := a.e.ReleasableVault(w.ctx, v)
	ok(t, err)
	if r.Mark.Head != served(t, w, v) || r.Log.Pending() == nil {
		t.Fatalf("shown %+v", r.Mark)
	}
}

// TestBoundEndWaitingLog (07 CS-10): the chain contradicts a barrier of a log that waits for an anchor. Such a log gets
// no mark.
func TestBoundEndWaitingLog(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleWrite, c)
	b.mustRead(t, v, 1)
	a.mustRead(t, v, 1)
	mark := a.e.State().Logs.Vaults
	b.demotes(t, c, v, logs.NoHead()) // the vault has a head
	rotate(t, b)
	want(t, a.e.RotateVault(w.ctx, a.d, v), sync.ErrFork)
	if !slices.Equal(a.e.State().Logs.Vaults, mark) {
		t.Fatal("the mark moved")
	}
}

// TestReleasableWithoutHeads: the personal vault and a vault without heads have nothing to show and state no end.
func TestReleasableWithoutHeads(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	r, err := a.e.ReleasableVault(w.ctx, a.vault)
	ok(t, err)
	if !r.Mark.Head.IsZero() || len(r.Heads) != 0 || len(r.Objects) != 0 {
		t.Fatalf("personal vault: %+v", r.Mark)
	}
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
	ok(t, err)
	r, err = a.e.ReleasableVault(w.ctx, v)
	ok(t, err)
	if r.Mark.Head != logs.NoHead() || len(r.Heads) != 0 {
		t.Fatalf("empty vault: %+v", r.Mark)
	}
}

// TestRule_RU3_Head: a server that was restored takes an entry back only if the head chain ends there where the entry
// says. One that ends earlier or later has nothing uploaded, and an old server is not given the entry at all.
func TestRule_RU3_Head(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	a.route()
	b.route()
	a.mustRead(t, v, 1)
	b.mustRead(t, v, 1)
	early := w.srv.Clone()
	a.writeIn(v, logs.NewID(), login("second"))
	at := w.srv.Clone()
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	late := at.Clone()
	w.restore(late, a, b)
	b.mustRead(t, v, 2)
	b.writeIn(v, logs.NewID(), login("bob goes on at the restored server"))
	result := func(srv *memserver.Server, wrap func(sync.Transport) sync.Transport) sync.Reuploaded {
		t.Helper()
		w.restore(srv.Clone(), a, b)
		e, err := a.open(func(c *sync.Config) { c.Transport = wrap(a.tr) })
		ok(t, err)
		res, err := e.Reupload(w.ctx)
		ok(t, err)
		i := slices.IndexFunc(res, func(r sync.Reuploaded) bool { return r.Log == vaultID(v) })
		return res[i]
	}
	plain := func(tr sync.Transport) sync.Transport { return tr }
	for name, tc := range map[string]struct {
		srv  *memserver.Server
		wrap func(sync.Transport) sync.Transport
		err  error
		n    int
	}{
		"same end":   {at, plain, nil, 2},
		"fewer":      {early, plain, sync.ErrHeadsLost, 0},
		"more":       {late, plain, sync.ErrHeadsLost, 0},
		"old server": {at, func(tr sync.Transport) sync.Transport { return oldServer{tr} }, sync.ErrOldServer, 0},
		"no answer": {at, func(tr sync.Transport) sync.Transport {
			return &faulty{Transport: tr, hook: failOn("GetHeads", v)}
		}, errBoom, 0},
	} {
		if r := result(tc.srv, tc.wrap); !errors.Is(r.Err, tc.err) || r.Uploaded != tc.n {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// secondAppend is hook, except at the first AppendLog.
func secondAppend(hook func(string, logs.ID) error) func(string, logs.ID) error {
	appends := 0
	return func(op string, id logs.ID) error {
		if op == "AppendLog" {
			if appends++; appends == 1 {
				return nil
			}
		}
		return hook(op, id)
	}
}

// TestRule_RV9_ExpiryRace: the removal of an expired grant loses the race for its rotate after its revoke was stored: the
// next attempt finds no expired grant, but the rotation that is owed.
func TestRule_RV9_ExpiryRace(t *testing.T) {
	o := newOffice(t)
	w, a, b, c, v := o.w, o.a, o.bob, o.carol, o.vault
	until := w.clock + 100
	ok(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleWrite, Until: until},
		{Account: acct(c), Role: logs.RoleWrite}}))
	c.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	w.clock = until
	took := 0
	fl.hook = secondAppend(writesBefore(t, c, v, "AppendLog", 2, &took)) // the second attempt loses as well
	ids, err := a.e.ExpireGrants(w.ctx, a.d, v)
	ok(t, err)
	if !slices.Equal(ids, []logs.ID{acct(b)}) || took != 2 || a.e.VaultLog(v).RotationPending() {
		t.Fatalf("expired %v after %d heads, pending %v", ids, took, a.e.VaultLog(v).RotationPending())
	}
	a.agrees(t, v, a, b, c)
}

// TestExpiryByAnotherAdmin (RV-9, 15 TG-6): the removal of an expired grant loses the race to another admin that does the
// same and completes it: nothing is left to do, and no second rotation follows.
func TestExpiryByAnotherAdmin(t *testing.T) {
	o := newOffice(t)
	w, a, b, c, v := o.w, o.a, o.bob, o.carol, o.vault
	until := w.clock + 100
	ok(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleWrite, Until: until},
		{Account: acct(c), Role: logs.RoleAdmin}}))
	c.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	w.clock = until
	first := true
	fl.hook = func(op string, _ logs.ID) error {
		if op == "AppendLog" && first {
			first = false
			ids, err := c.e.ExpireGrants(w.ctx, c.d, v)
			ok(t, err)
			if !slices.Equal(ids, []logs.ID{acct(b)}) {
				t.Errorf("carol removed %v", ids)
			}
		}
		return nil
	}
	_, err := a.e.ExpireGrants(w.ctx, a.d, v)
	ok(t, err)
	if e := a.e.VaultLog(v).Epoch(); first || e != 1 {
		t.Fatalf("epoch %d", e)
	}
	a.agrees(t, v, a, b, c)
}

// TestExpiryLeavesRotation (15 TG-6): without an expired grant, a rotation that somebody else owes is not made here
// (CompleteVaultRotation does it).
func TestExpiryLeavesRotation(t *testing.T) {
	f, _, c, v, _ := interrupted(t)
	c.mustRead(t, v, 1)
	ids, err := c.e.ExpireGrants(f.w.ctx, c.d, v)
	ok(t, err)
	if len(ids) != 0 || !c.e.VaultLog(v).RotationPending() {
		t.Fatalf("expired %v", ids)
	}
}

// writesIfItCan writes a head to v and returns 1, or 0 if the operation of another member, which is not complete, keeps
// it from writing: the server took the right to write away, a rotation is owed, or the new key did not arrive yet.
func (x *dev) writesIfItCan(t *testing.T, v logs.ID) int {
	t.Helper()
	_, err := x.read(v)
	ok(t, err)
	_, epoch := x.e.Position(v)
	if _, err := x.e.Keys().TK(items.ID(v), epoch); err != nil {
		want(t, err, sync.ErrNoKey)
		return 0
	}
	if _, err = x.tryWrite(v, logs.NewID(), login("in between")); err == nil {
		return 1
	}
	if !errors.Is(err, sync.ErrRotationPending) {
		want(t, err, sync.ErrForbidden)
	}
	return 0
}

// races runs op on x once for every call that it makes to the server, each time on the same world, and lets y write a
// head to v before that call, as far as the server takes it. check gets x as it starts again from its files, what op
// returned and how many heads y wrote. prepare changes the engines of a run after they are open. It returns the calls.
func (x *dev) races(t *testing.T, v logs.ID, y *dev, prepare func(), op func() error,
	check func(t *testing.T, err error, took int), others ...*dev) []string {
	t.Helper()
	all := append([]*dev{x, y}, others...)
	begin := x.w.srv.Clone()
	files := map[*dev][]byte{}
	for _, z := range all {
		raw, err := z.store.Load(sync.StateFile)
		ok(t, err)
		files[z] = raw
	}
	restart := func(t *testing.T) {
		x.w.restore(begin.Clone(), all...)
		for _, z := range all {
			ok(t, z.store.Save(sync.StateFile, files[z]))
			z.reopen()
		}
	}
	run := func(t *testing.T, at int) (calls []string) {
		restart(t)
		prepare()
		took := 0
		fl := x.withFaults(nil)
		fl.hook = func(name string, _ logs.ID) error {
			if calls = append(calls, name); len(calls) == at {
				took = y.writesIfItCan(t, v)
			}
			return nil
		}
		err := op()
		x.reopen()
		check(t, err, took)
		return calls
	}
	calls := run(t, 0)
	for at, name := range calls {
		t.Run(fmt.Sprintf("%d %s", at+1, name), func(t *testing.T) { run(t, at+1) })
	}
	restart(t)
	return calls
}

// TestRule_RV9_RaceAnywhere (HD-12, SY-10): another member writes before any one call of an operation that names the end.
// A removal, a rotation and a fork resolution take place all the same and name an end that every member accepts; a
// release takes place only if it names the end that the admin was shown.
func TestRule_RV9_RaceAnywhere(t *testing.T) {
	nothing := func() {}
	t.Run("removal and rotation", func(t *testing.T) {
		f := newFam(t)
		w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
		v := a.sharedVault(t)
		a.grant(t, v, logs.RoleWrite, b, c)
		for _, x := range []*dev{a, b, c} {
			x.route()
			x.mustRead(t, v, 1)
		}
		for name, op := range map[string]func() error{
			"removal":  func() error { _, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)}); return err },
			"rotation": func() error { return a.e.RotateVault(w.ctx, a.d, v) },
		} {
			t.Run(name, func(t *testing.T) {
				raced := 0
				calls := a.races(t, v, c, nothing, op, func(t *testing.T, err error, took int) {
					ok(t, err)
					raced += took
					a.nextRun(t, v)
					a.agrees(t, v, a, b, c)
					if got := a.bindings(v); len(got) == 0 || f.rotates(t, v) != 1 {
						t.Fatalf("names %+v, %d rotates", got, f.rotates(t, v))
					}
					a.mustRead(t, v, 1+took)
					c.mustRead(t, v, 1+took)
					c.writeIn(v, logs.NewID(), login("afterwards"))
					a.mustRead(t, v, 2+took)
				}, b)
				if raced < len(calls)/2 || !slices.Contains(calls, "AppendLog") || !slices.Contains(calls, "GetHeads") {
					t.Fatalf("%d heads before the calls %q", raced, calls)
				}
			})
		}
	})
	t.Run("fork", func(t *testing.T) {
		f, b, c, d, v := vaultForkFam(t)
		w, a := f.w, f.a
		a.races(t, v, b, nothing, func() error {
			_, err := a.e.ResolveLogFork(w.ctx, a.d, vaultID(v), yesFork)
			return err
		}, func(t *testing.T, err error, took int) {
			ok(t, err)
			a.nextRun(t, v)
			a.agrees(t, v, a, b, c, d)
			a.mustRead(t, v, 1+took)
			b.mustRead(t, v, 1+took)
			b.writeIn(v, logs.NewID(), login("afterwards"))
			a.mustRead(t, v, 2+took)
		}, c, d)
	})
	t.Run("release", func(t *testing.T) {
		f := newFam(t)
		w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
		v := a.sharedVault(t)
		a.grant(t, v, logs.RoleAdmin, b)
		a.grant(t, v, logs.RoleWrite, c)
		for _, x := range []*dev{a, b, c} {
			x.route()
			x.mustRead(t, v, 1)
		}
		appendVault(t, b, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead,
			Head: served(t, w, v)})
		n := b.d.Log().Len()
		rotate(t, b)
		entries := len(w.srv.Log(vaultID(v)))
		var shown sync.VaultRelease
		released, refused := 0, 0
		// Carol does not know of bob's rotation: the vault does not wait for her, and she writes.
		a.races(t, v, c, func() {
			c.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
				if id.ID != acct(b) {
					return out
				}
				return upTo(t, out, n)
			}})
		}, func() (err error) {
			if shown, err = a.e.ReleasableVault(w.ctx, v); err != nil {
				return err
			}
			_, err = a.e.ReleaseVault(w.ctx, a.d, v, shown)
			return err
		}, func(t *testing.T, err error, _ int) {
			if err != nil {
				want(t, err, sync.ErrConflict)
				if got := len(w.srv.Log(vaultID(v))); got != entries {
					t.Fatalf("refused, but the log has %d entries", got)
				}
				refused++
				return
			}
			released++
			_, err = a.read(v)
			ok(t, err)
			if got := a.bindings(v); got[len(got)-1] != shown.Mark.Head {
				t.Fatalf("releases %+v, shown %+v", got[len(got)-1], shown.Mark.Head)
			}
		}, b)
		if released < 2 || refused < 2 {
			t.Fatalf("%d released, %d refused", released, refused)
		}
	})
}

// TestRule_HD12_WaitingHeads: a head of a third account that waits for its anchor does not hold up a removal. The
// entries name it, and that does not anchor it: the vault waits until its author writes again.
func TestRule_HD12_WaitingHeads(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b, c)
	a.mustRead(t, v, 1)
	c.mustRead(t, v, 1)
	c.writeIn(v, logs.NewID(), login("before carol's rotation"))
	rotate(t, c)
	_, err := a.read(v)
	want(t, err, logs.ErrAnchorPending)
	end := served(t, w, v)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	if got := a.bindings(v); !slices.Equal(got, []logs.HeadBinding{end, end}) {
		t.Fatalf("names %+v, the end is %+v", got, end)
	}
	a.agrees(t, v, a, b, c)
	_, err = a.read(v)
	want(t, err, logs.ErrAnchorPending)
	c.mustRead(t, v, 2)
	c.writeIn(v, logs.NewID(), login("the anchor"))
	a.mustRead(t, v, 3)
}

// TestSelfDemotedAuthorAfterRevoke (OI-340, 04 HD-3): bob gave up his role himself, rotated and was removed. That revoke
// took no right to write from him, so it does not anchor his heads, and carol's new device waits. Alice accepted the first
// of them before his rotation: she is shown it with the one that is new to her, and her release alone settles it. A chain
// with another head by bob's old identity in the place of the accepted one is never shown for a release.
func TestSelfDemotedAuthorAfterRevoke(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleRead, c)
	b.mustRead(t, v, 1)
	step, err := b.e.NextHead(v, b.d.Identity(), nil)
	ok(t, err)
	forged := (&sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}).Encode()
	b.writeIn(v, logs.NewID(), login("by bob"))
	a.mustRead(t, v, 2)
	b.writeIn(v, logs.NewID(), login("new to alice"))
	appendVault(t, b, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead, Head: served(t, w, v)})
	rotate(t, b)
	hs, err := a.e.HeadsOf(w.ctx, v, []logs.ID{acct(b)})
	ok(t, err)
	if len(hs) != 0 {
		t.Fatalf("the removal is said to accept %v", hs)
	}
	if _, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)}); !errors.Is(err, logs.ErrAnchorPending) {
		ok(t, err)
	}
	_, err = c.read(v)
	want(t, err, logs.ErrAnchorPending)
	shown, err := a.e.ReleasableVault(w.ctx, v)
	ok(t, err)
	if !slices.Equal(shown.Heads, []sync.WaitingHead{{Account: acct(b), Seq: 1}, {Account: acct(b), Seq: 2}}) || shown.New != 1 {
		t.Fatalf("shown %+v, %d new", shown.Heads, shown.New)
	}
	for name, lie := range map[string]struct {
		from0 bool // only in the chain from the first head on
		err   error
	}{"always": {false, sync.ErrFork}, "in the whole chain": {true, sync.ErrMissing}} {
		a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte {
			if len(out) == 3 {
				return [][]byte{out[0], forged}
			}
			if lie.from0 {
				return out
			}
			return [][]byte{forged}
		}})
		entries := len(w.srv.Log(vaultID(v)))
		_, err = a.e.ReleasableVault(w.ctx, v)
		want(t, err, lie.err)
		_, err = a.e.ReleaseVault(w.ctx, a.d, v, shown)
		want(t, err, lie.err)
		if len(w.srv.Log(vaultID(v))) != entries {
			t.Fatalf("%s: released", name)
		}
	}
	a.withRewriter(&rewriter{})
	_, err = a.e.ReleaseVault(w.ctx, a.d, v, shown)
	ok(t, err)
	c.mustRead(t, v, 3)
	a.mustRead(t, v, 3)
}
