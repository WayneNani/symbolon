package sync_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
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
	b.tr = s
	b.reopen()
	peers := 0
	for _, when := range []string{"after a start", "later"} {
		s.planned, s.sent, s.ended = nil, nil, false
		end, err := b.e.Ahead(b.w.ctx, seerAll{seer: s})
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
	end, err := b.e.Ahead(b.w.ctx, b.w.srv.Session(acct(b))) // a transport without Ahead: nothing happens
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
	heard := sync.Hear(a.e)
	s := &seer{Transport: a.tr}
	_, err := a.e.Ahead(w.ctx, s)
	ok(t, err)
	all := strings.Join(s.planned, "\n")
	if strings.Contains(all, heard.String()) || strings.Contains(all, "ak-prev") || !strings.Contains(all, a.vault.String()) {
		t.Fatalf("planned:\n%s", all)
	}

	// A verifier without keys of the account (a machine, 05 MA-6) asks for no older account keys either.
	e, err := sync.Open(sync.Config{Transport: a.tr, Store: sync.NewMemStore(), StateKey: kek,
		Account: sync.NewLogReplica(acct(a)), Holder: logs.NewID(), Server: origin, Now: func() uint64 { return w.clock }})
	ok(t, err)
	s.planned = nil
	_, err = e.Ahead(w.ctx, s)
	ok(t, err)
	if strings.Contains(strings.Join(s.planned, "\n"), "ak-prev") {
		t.Fatalf("planned %v", s.planned)
	}
}
