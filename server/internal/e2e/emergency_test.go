package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// clocked opens an engine for a device on the shared injectable client clock.
func (w *world) clocked(d *account.Device, s *client.Session, joined, status string, now *uint64) *dev {
	w.t.Helper()
	pv, _ := d.Log().PersonalVault()
	e, err := sync.Open(sync.Config{Transport: s, Ahead: s, Store: sync.NewMemStore(), StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: d, Holder: d.Authority(), Server: w.url, Joined: joined, Status: status,
		Now: func() uint64 { return *now }})
	ok(w.t, err)
	return &dev{w: w, d: d, s: s, e: e, vault: pv}
}

func (w *world) clockedAccount(handle string, now *uint64) *dev {
	w.t.Helper()
	d, out, err := account.Create(opts(handle))
	ok(w.t, err)
	s, err := w.cl.CreateAccount(w.ctx, w.invite(), handle, out.Account[0], keys(w.t, d))
	ok(w.t, err)
	x := w.clocked(d, s, sync.JoinedGenesis, sync.StatusConfirmed, now)
	ok(w.t, x.e.Publish(w.ctx, out))
	_, err = x.e.LoadKeyring(w.ctx, d)
	ok(w.t, err)
	return x
}

func verified(t *testing.T, x, y *dev) {
	t.Helper()
	_, err := x.e.Contact(x.w.ctx, y.d.Log().Account())
	ok(t, err)
	sn, err := x.e.SafetyNumber(y.d.Log().Account())
	ok(t, err)
	ok(t, x.e.VerifyContact(x.w.ctx, y.d.Log().Account(), sn))
}

// TestEmergencyAccess (spec/12) over TLS against the API server and Postgres, with an injectable client clock:
// alice sets up 2-of-2 emergency access with bob and carol; bob requests; carol's client refuses before the
// waiting period on its own clock and the server refuses before it on the server's; after both, carol releases;
// bob combines, the emergency authority signs in and adds a new, unconfirmed device that reads alice's items;
// alice's device sees the activation. A veto (removal and rotation) then stops the emergency authority's sign-in.
func TestEmergencyAccess(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	now := uint64(1_800_000_000)
	a, b, c := w.clockedAccount("alice", &now), w.clockedAccount("bob", &now), w.clockedAccount("carol", &now)
	item := logs.NewID()
	a.write(item, "bank")

	// one org, so that the accounts read each other's logs and verify their safety numbers
	org, err := a.e.CreateOrg(ctx, a.d)
	ok(t, err)
	for _, x := range []*dev{b, c} {
		inv, err := a.e.Invite(ctx, org.Org)
		ok(t, err)
		ok(t, x.e.JoinOrg(ctx, inv))
		_, err = a.e.SyncOrg(ctx, org.Org)
		ok(t, err)
		ok(t, a.e.AddMember(ctx, a.d, org.Org, x.d.Log().Account()))
	}
	for _, x := range []*dev{b, c} {
		verified(t, a, x)
		verified(t, x, a)
	}
	auth, err := a.e.SetupEmergency(ctx, a.d, a.s, sync.EmergencyParams{Threshold: 2, Wait: logs.MinEmergencyWait,
		Trustees: []logs.ID{b.d.Log().Account(), c.d.Log().Account()}})
	ok(t, err)

	rid, err := b.e.RequestEmergency(ctx, b.d, b.s, a.d.Log().Account())
	ok(t, err)
	views, err := a.e.EmergencyRequests(ctx, a.s) // the owner's warning (EA-22)
	ok(t, err)
	if len(views.Requests) != 1 || !views.Requests[0].Own || views.Requests[0].Err != nil {
		t.Fatalf("owner's view %+v", views)
	}
	views, err = c.e.EmergencyRequests(ctx, c.s) // carol's first sight
	ok(t, err)
	if len(views.Requests) != 1 || views.Requests[0].Seen != now {
		t.Fatalf("carol's view %+v", views)
	}
	if err := approve(ctx, c.e, c.d, c.s, rid); !errors.Is(err, emergency.ErrWaiting) {
		t.Fatalf("approve at first sight: %v", err)
	}
	now += logs.MinEmergencyWait // carol's clock passed the period, the server's has not
	if err := approve(ctx, c.e, c.d, c.s, rid); !errors.Is(err, sync.ErrInvalid) {
		t.Fatalf("approve before the server's waiting period: %v", err)
	}
	_, err = w.db.Admin.Exec(ctx, "update app.emergency_requests set created_at = created_at - interval '3 days 1 minute'")
	ok(t, err)
	ok(t, approve(ctx, c.e, c.d, c.s, rid))

	act, err := b.e.CombineEmergency(ctx, b.d, b.s, rid)
	ok(t, err)
	defer act.Secret.Wipe()
	if act.Authority != auth {
		t.Fatal("other authority")
	}
	mat, err := w.cl.Anonymous().FetchRecovery(ctx, "alice")
	ok(t, err)
	var entries []*logs.Entry
	for _, raw := range mat.Entries {
		e, err := logs.Decode(raw)
		ok(t, err)
		entries = append(entries, e)
	}
	l, err := logs.ReplayAccount(mat.Account, entries)
	ok(t, err)
	envs := account.Envelopes{}
	for _, env := range mat.Envelopes {
		if env.LogSeq == nil || len(env.Recipient) != crypto.KidSize {
			continue
		}
		en, _ := l.Entry(*env.LogSeq)
		envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: crypto.Kid(env.Recipient)}] = env.Payload
	}
	heir, out, err := account.JoinEmergency(mat.Account, account.EmergencyJoin{Served: entries, Envelopes: envs,
		Authority: act.Authority, Secret: act.Secret}, opts("heir"))
	ok(t, err)
	rid2, _ := heir.RecoveryAuthority()
	hs, err := w.cl.SignIn(ctx, mat.Account, rid2, heir.RecoverySigner()) // the server's gate is open (EA-27)
	ok(t, err)
	h := w.clocked(heir, hs, sync.JoinedRecovery, sync.StatusUnconfirmed, &now)
	ok(t, h.e.Publish(ctx, out))
	_, err = h.e.LoadKeyring(ctx, heir)
	ok(t, err)
	ok(t, h.e.LoadIdentity(ctx, heir))
	if got := h.read(item); got != "bank" {
		t.Fatalf("heir reads %q", got)
	}
	_, err = a.e.SyncAccount(ctx)
	ok(t, err)
	if d, ok := a.d.Log().Authority(heir.Authority()); !ok || d.AddedBy != auth {
		t.Fatal("alice does not see the activation entry")
	}

	// veto (here after the fact: revocation): the emergency authority is removed and may not sign in again
	ok(t, a.e.SyncVaultLog(ctx, a.vault))
	rot, err := a.d.RemoveAndRotate(logs.ReasonRemoval, a.e.VaultLog(a.vault), auth)
	ok(t, err)
	ok(t, a.e.Publish(ctx, rot))
	ok(t, a.s.VetoEmergencyRequest(ctx, rid))
	ok(t, a.s.RevokeAuthority(ctx, auth))
	if _, err := w.cl.SignIn(ctx, mat.Account, auth, heir.RecoverySigner()); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("emergency sign-in after the veto: %v", err)
	}
}

// approve releases the share of e for the request that the server lists under id, as a client that showed it.
func approve(ctx context.Context, e *sync.Engine, d *account.Device, et sync.EmergencyTransport, id logs.ID) error {
	var shown logs.Hash
	list, _ := et.ListEmergencyRequests(ctx)
	for _, l := range list.Requests {
		if r, err := emergency.ParseRequest(l.Request); err == nil && l.ID == id {
			shown = r.Hash()
		}
	}
	return e.ApproveEmergency(ctx, d, et, id, shown)
}
