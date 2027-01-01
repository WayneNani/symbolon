package sync_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// seer notes the reads of a plan (Ahead) without sending them, and the reads that are sent afterwards.
type seer struct {
	sync.Transport
	planned, sent []string
	ended         bool
}

type seerKey struct{}

func (s *seer) Ahead(ctx context.Context, plan func(context.Context)) (func(), error) {
	plan(context.WithValue(ctx, seerKey{}, true))
	return func() { s.ended = true }, nil
}

// read notes a read and reports whether it only belongs to a plan.
func (s *seer) read(ctx context.Context, format string, args ...any) bool {
	r := fmt.Sprintf(format, args...)
	if ctx.Value(seerKey{}) != nil {
		s.planned = append(s.planned, r)
		return true
	}
	s.sent = append(s.sent, r)
	return false
}

func (s *seer) GetLog(ctx context.Context, l logs.LogID, from uint64) ([][]byte, error) {
	if s.read(ctx, "log %s %s %d", l.Kind, l.ID, from) {
		return nil, nil
	}
	return s.Transport.GetLog(ctx, l, from)
}

func (s *seer) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if s.read(ctx, "heads %s %d", v, from) {
		return sync.HeadPage{}, nil
	}
	return s.Transport.GetHeads(ctx, v, from)
}

func (s *seer) GetEnvelopes(ctx context.Context, to []byte, after uint64) ([]sync.Envelope, error) {
	if s.read(ctx, "envelopes %s %d", to, after) {
		return nil, nil
	}
	return s.Transport.GetEnvelopes(ctx, to, after)
}

func (s *seer) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	if s.read(ctx, "vault envelopes %s %d", v, after) {
		return nil, nil
	}
	return s.Transport.GetVaultEnvelopes(ctx, v, after)
}

func (s *seer) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	if s.read(ctx, "vaults") {
		return nil, nil
	}
	return s.Transport.ListVaults(ctx)
}

func (s *seer) GetGossip(ctx context.Context) ([][]byte, error) {
	if s.read(ctx, "gossip") {
		return nil, nil
	}
	return s.Transport.GetGossip(ctx)
}

// seerAll is a seer with the lists that not every transport has.
type seerAll struct {
	*seer
	sync.EmergencyTransport
}

func (s seerAll) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	s.read(ctx, "emergency")
	return sync.EmergencyRequestList{}, nil
}

func (s seerAll) ListAuthorities(ctx context.Context) (sync.Registrations, error) {
	s.read(ctx, "authorities")
	return sync.Registrations{}, nil
}

// round does what a sync of an app does.
func (x *dev) round(t *testing.T, vaults ...logs.ID) {
	t.Helper()
	ctx := x.w.ctx
	_, err := x.e.SyncAccount(ctx)
	ok(t, err)
	ok(t, x.e.LoadIdentity(ctx, x.d))
	_, err = x.e.LoadKeyring(ctx, x.d)
	ok(t, err)
	_, err = x.e.SyncVault(ctx, x.vault)
	ok(t, err)
	for _, v := range vaults {
		_, err = x.e.LoadVaultKeys(ctx, x.d, v)
		ok(t, err)
		_, err = x.e.SyncVault(ctx, v)
		ok(t, err)
	}
	ok(t, x.e.CheckGossip(ctx, x.d.AK(), x.d.AKEpoch()))
}

// TestAheadPlan (04 SY-11): a plan names every read that the sync then sends, right after a start as well as later, except
// the logs of other accounts: the plan does not name those.
func TestAheadPlan(t *testing.T) {
	f, ms, v, _ := forkBase(t, logs.RoleWrite)
	b := ms[0]
	rotate(t, b) // so that there is an older account key
	s := &seer{Transport: b.tr}
	b.tr, b.ahead = s, seerAll{seer: s}
	b.reopen()
	peers := 0
	for _, when := range []string{"after a start", "later"} {
		s.planned, s.sent, s.ended = nil, nil, false
		end, err := b.e.Ahead(b.w.ctx)
		ok(t, err)
		if len(s.sent) != 0 || len(s.planned) == 0 {
			t.Fatalf("%s: planned %v, sent %v", when, s.planned, s.sent)
		}
		if !slices.Contains(s.planned, "vaults") {
			t.Errorf("%s: the list of vaults is not planned", when)
		}
		b.round(t, v)
		_, err = b.e.SyncOrg(b.w.ctx, f.org.Org)
		ok(t, err)
		_, _ = seerAll{seer: s}.ListAuthorities(b.w.ctx)
		_, _ = seerAll{seer: s}.ListEmergencyRequests(b.w.ctx)
		for _, r := range s.sent {
			if account := fmt.Sprintf("log %s ", logs.KindAccount); strings.HasPrefix(r, account) && !strings.HasPrefix(r, account+acct(b).String()) {
				peers++
				if slices.Contains(s.planned, r) {
					t.Errorf("%s: the plan names another account: %s", when, r)
				}
				continue
			}
			if !slices.Contains(s.planned, r) {
				t.Errorf("%s: not planned: %s", when, r)
			}
		}
		for _, r := range s.planned {
			if r != "vaults" && !slices.Contains(s.sent, r) { // the apps read the list of vaults besides the engine
				t.Errorf("%s: planned for nothing: %s", when, r)
			}
		}
		end()
		if !s.ended {
			t.Errorf("%s: not ended", when)
		}
	}
	if peers == 0 {
		t.Error("no log of another account was read: the test checks nothing")
	}
	b.ahead, b.alone = nil, true
	b.reopen()
	end, err := b.e.Ahead(b.w.ctx) // without Ahead nothing happens
	ok(t, err)
	end()
}

// older serves only the first head until a read has to reach the server (sync.Again).
type older struct{ sync.Transport }

func (o older) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	p, err := o.Transport.GetHeads(ctx, v, from)
	if err != nil || sync.ReadsAgain(ctx) || len(p.Records) < 2 {
		return p, err
	}
	p.Records = p.Records[:1]
	return p, nil
}

// TestAheadOlderHeads: heads that are older than the vault log, as held answers can be, are fetched once more before a
// head that the log names counts as withheld (HD-11).
func TestAheadOlderHeads(t *testing.T) {
	f, ms, v, _ := forkBase(t, logs.RoleWrite, logs.RoleRead)
	a, b, c := f.a, ms[0], ms[1]
	a.writeIn(v, logs.NewID(), login("second"))
	a.demotes(t, b, v, a.lastHead(v))
	c.tr = older{c.tr}
	c.reopen()
	c.mustRead(t, v, 2)
}

// TestAheadPlanFirst: a new account has no older account keys to ask for, and a position that was only reported, here of
// a vault and an org this device never read, is not named to the server (XC-2).
func TestAheadPlanFirst(t *testing.T) {
	w := newWorld(t)
	a := w.create("alice")
	s := &seer{Transport: a.tr}
	a.ahead = s
	a.reopen()
	heard := sync.Hear(a.e)
	_, err := a.e.Ahead(w.ctx)
	ok(t, err)
	all := strings.Join(s.planned, "\n")
	if strings.Contains(all, heard.String()) || strings.Contains(all, "ak-prev") || !strings.Contains(all, a.vault.String()) {
		t.Fatalf("planned:\n%s", all)
	}

	// A verifier without keys of the account (a machine, 05 MA-6) asks for no older account keys either.
	e, err := sync.Open(sync.Config{Transport: a.tr, Ahead: s, Store: sync.NewMemStore(), StateKey: kek,
		Account: sync.NewLogReplica(acct(a)), Holder: logs.NewID(), Server: origin, Now: func() uint64 { return w.clock }})
	ok(t, err)
	s.planned = nil
	_, err = e.Ahead(w.ctx)
	ok(t, err)
	if strings.Contains(strings.Join(s.planned, "\n"), "ak-prev") {
		t.Fatalf("planned %v", s.planned)
	}
}

// bundled opens x again and returns its transport.
func (x *dev) bundled(t *testing.T) *memserver.Ahead {
	t.Helper()
	a := x.tr.(*memserver.Session).Ahead()
	cfg := x.config()
	cfg.Transport, cfg.Ahead = a, a
	e, err := sync.Open(cfg)
	ok(t, err)
	x.e = e
	_, err = x.e.SyncAccount(x.w.ctx)
	ok(t, err)
	return a
}

func second[T any](_ T, err error) error { return err }

// TestTogether (04 SY-12): each of these changes needs one request with all of its writes, and no write alone. If the
// server only says that it did them, the answers of the same request show it (SY-9).
func TestTogether(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	s := a.bundled(t)
	a.round(t)
	for _, m := range []*dev{b, c} {
		a.accepts(m)
	}
	var v logs.ID
	for _, tc := range []struct {
		name  string
		reads int // the logs of the accounts concerned, and the vault before and after its keys change
		op    func() error
	}{
		{"create a vault", 0, func() (err error) {
			v, err = a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
			return err
		}},
		{"write", 0, func() error { return second(a.tryWrite(v, logs.NewID(), login("one"))) }},
		{"grant", 3, func() error {
			return a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}, {Account: acct(c), Role: logs.RoleRead}})
		}},
		{"rotate", 5, func() error { return a.e.RotateVault(w.ctx, a.d, v) }},
		{"revoke", 5, func() error { return second(a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})) }},
	} {
		s.Forgets = true
		notStored(t, tc.name, tc.op())
		s.Plans, s.Alone, s.Reads, s.Forgets = 0, nil, nil, false
		ok(t, tc.op())
		if s.Plans != 1 || len(s.Alone) != 0 || s.Open() {
			t.Errorf("%s: %d requests with writes, alone %q, open %v", tc.name, s.Plans, s.Alone, s.Open())
		}
		if len(s.Reads) != tc.reads {
			t.Errorf("%s: read %q besides, want %d", tc.name, s.Reads, tc.reads)
		}
	}
	a.agrees(t, v, a, c)
	c.mustRead(t, v, 1)

	out, err := a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
	ok(t, err)
	out = &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}
	s.Forgets = true
	notStored(t, "publish", a.e.Publish(w.ctx, out))
	s.Plans, s.Alone, s.Reads, s.Forgets = 0, nil, nil, false
	ok(t, a.e.Publish(w.ctx, out))
	if s.Plans != 1 || len(s.Alone) != 0 || len(s.Reads) != 0 || s.Open() {
		t.Errorf("publish: %d requests with writes, alone %q and %q, open %v", s.Plans, s.Alone, s.Reads, s.Open())
	}
}

// TestTogetherAllOrNone (04 SY-12): after a lost race the server holds nothing of the change, not even the blob. After
// any other refusal the steps are taken alone, and after an error that leaves open whether the change was made the
// follow-ups wait for Resume.
func TestTogetherAllOrNone(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	_, err := b.read(v)
	ok(t, err)
	s := a.bundled(t)
	a.round(t)
	_, err = a.read(v)
	ok(t, err)

	item := logs.NewID()
	sealed := a.seal(v, item, login("loser"))
	step, err := a.e.NextHead(v, a.d.Identity(), []*items.Sealed{sealed})
	ok(t, err)
	b.writeIn(v, logs.NewID(), login("winner"))
	_, err = a.e.WriteHead(w.ctx, v, step, []*items.Sealed{sealed})
	want(t, err, sync.ErrConflict)
	if _, stored := w.srv.Blob(v, sync.BlobRef{Item: item, Hash: logs.Hash(sealed.Triple().Blob)}); stored || len(s.Alone) != 0 {
		t.Fatalf("blob stored: %v, sent alone: %q", stored, s.Alone)
	}
	_, err = a.read(v)
	ok(t, err)

	s.Refuse = func() error { return sync.ErrForbidden }
	ok(t, second(a.tryWrite(v, item, login("alone"))))
	if want := []string{"put blobs", "put head"}; !slices.Equal(s.Alone, want) {
		t.Fatalf("sent alone: %q, want %q", s.Alone, want)
	}

	s.Alone, s.Refuse = nil, func() error { return errBoom }
	want(t, second(a.tryWrite(v, item, login("lost"))), errBoom)
	_, err = a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
	want(t, err, errBoom)
	out, err := a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
	ok(t, err)
	want(t, a.e.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}), errBoom)
	before := len(a.e.Outbox())
	want(t, second(a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})), errBoom)
	if got := len(a.e.Outbox()); got <= before || slices.ContainsFunc(s.Alone, func(w string) bool { return w != "vault member" }) {
		t.Fatalf("%d follow-ups, sent alone: %q", got-before, s.Alone)
	}
	s.Refuse = nil
}

// guard counts the logs that are read through it, as a transport with checks of its own (devicelayer.RelayGuard).
type guard struct {
	sync.Transport
	logs int
}

func (g *guard) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	g.logs++
	return g.Transport.GetLog(ctx, id, from)
}

// TestTogetherTransport: only a plan goes past Config.Transport; the steps themselves and what follows go through it.
func TestTogetherTransport(t *testing.T) {
	w := newWorld(t)
	a := w.create("alice")
	s := a.tr.(*memserver.Session).Ahead()
	g := &guard{Transport: s}
	a.tr, a.ahead = g, s
	a.reopen()
	g.logs = 0
	end, err := a.e.Ahead(w.ctx)
	ok(t, err)
	if g.logs != 0 {
		t.Fatalf("the plan read %d logs through the transport", g.logs)
	}
	ok(t, second(a.e.SyncAccount(w.ctx)))
	end()
	if g.logs != 1 {
		t.Fatalf("%d logs read through the transport, want 1", g.logs)
	}
}

// TestRule_MV9_AheadVaults: the syncs of a transfer's two vaults, one of them of an org, send nothing alone when nothing is
// new. What changes between two of them is seen by the second, whose answers are its own, and without Ahead nothing happens.
func TestRule_MV9_AheadVaults(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	s := a.bundled(t)
	a.round(t)
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &f.org.Org)
	ok(t, err)
	a.mustRead(t, v, 0)
	a.grant(t, v, logs.RoleAdmin, b)
	b.accepts(a)
	b.accepts(c)
	b.mustRead(t, v, 0)
	synced := func() {
		t.Helper()
		end, err := a.e.AheadVaults(w.ctx, v, a.vault)
		ok(t, err)
		a.mustRead(t, v, 0)
		a.mustRead(t, a.vault, 0)
		end()
	}
	synced()
	s.Reads, s.Alone = nil, nil
	synced()
	if len(s.Reads)+len(s.Alone) != 0 || s.Open() {
		t.Fatalf("sent alone: %v %v, answers held: %t", s.Reads, s.Alone, s.Open())
	}
	b.grant(t, v, logs.RoleRead, c)
	synced()
	if r, _ := a.e.VaultLog(v).RoleAt(acct(c), a.e.VaultLog(v).Head()); r != logs.RoleRead {
		t.Fatalf("the grant in between: %q", r)
	}

	a.alone = true
	a.reopen()
	end, err := a.e.AheadVaults(w.ctx, v)
	ok(t, err)
	end()
}
