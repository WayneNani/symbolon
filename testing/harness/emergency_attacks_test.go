package harness_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Emergency access (spec/12 §9, attack matrix rows EA): the server and up to k − 1 trustees against an owner and
// honest trustees. The emergency transport is the honest memserver unless a test wraps it.

const emWait = logs.MinEmergencyWait

var stateKey = bytes.Repeat([]byte{0x17}, 32)

// evilEmergency is a malicious EmergencyService: it rewrites what it lists.
type evilEmergency struct {
	sync.EmergencyTransport
	requests func([]sync.EmergencyRequest) []sync.EmergencyRequest
	shares   func([]sync.EmergencyShare) []sync.EmergencyShare
	releases func([]sync.EmergencyRelease) []sync.EmergencyRelease
}

func (e *evilEmergency) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	l, err := e.EmergencyTransport.ListEmergencyRequests(ctx)
	if e.requests != nil {
		l.Requests = e.requests(l.Requests)
	}
	return l, err
}

func (e *evilEmergency) ListEmergencyShares(ctx context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	l, err := e.EmergencyTransport.ListEmergencyShares(ctx, owner)
	if e.shares != nil {
		l.Shares = e.shares(l.Shares)
	}
	return l, err
}

func (e *evilEmergency) ListEmergencyReleases(ctx context.Context, id logs.ID) ([]sync.EmergencyRelease, error) {
	l, err := e.EmergencyTransport.ListEmergencyReleases(ctx, id)
	if e.releases != nil {
		l = e.releases(l)
	}
	return l, err
}

// staleLog serves another account's log only up to n entries (the server withholds the newer ones).
type staleLog struct {
	sync.Transport
	account logs.ID
	n       uint64
}

func (s *staleLog) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	out, err := s.Transport.GetLog(ctx, id, from)
	if id.Kind != logs.KindAccount || id.ID != s.account {
		return out, err
	}
	var kept [][]byte
	for i, b := range out {
		if from+uint64(i) < s.n {
			kept = append(kept, b)
		}
	}
	return kept, err
}

// em returns the honest emergency transport of a device's account.
func (x *device) em() *memserver.Session { return x.n.back.Session(x.n.acct(x.d)) }

// emScene: an owner and trustees that share a vault (so they read each other's logs), verified contacts of each
// other, and the owner's emergency setup with threshold k.
type emScene struct {
	n        *net
	owner    *device
	trustees []*device
	auth     logs.ID
}

func newEmScene(t *testing.T, k uint64, names ...string) *emScene {
	t.Helper()
	n := newNet(t)
	s := &emScene{n: n, owner: n.create("owner")}
	for _, name := range names {
		s.trustees = append(s.trustees, n.create(name))
	}
	everyone := append([]*device{s.owner}, s.trustees...)
	link(t, n, everyone...)
	var ids []logs.ID
	for _, tr := range s.trustees {
		verify(t, s.owner, tr)
		verify(t, tr, s.owner)
		ids = append(ids, n.acct(tr.d))
	}
	auth, err := s.owner.e.SetupEmergency(n.ctx, s.owner.d, s.owner.em(), sync.EmergencyParams{Threshold: k, Wait: emWait,
		Trustees: ids})
	noErr(t, err)
	s.auth = auth
	return s
}

// link puts the accounts into one vault of the first (05 §8: co-members read each other's account logs).
func link(t *testing.T, n *net, xs ...*device) {
	t.Helper()
	v := logs.NewID()
	noErr(t, xs[0].transport().CreateVault(n.ctx, v))
	for _, x := range xs[1:] {
		n.back.SetRole(v, n.acct(x.d), memserver.RoleRead)
	}
}

// verify makes y a verified contact of x (PN-1: safety number compared).
func verify(t *testing.T, x, y *device) {
	t.Helper()
	_, err := x.e.Contact(x.n.ctx, x.n.acct(y.d))
	noErr(t, err)
	sn, err := x.e.SafetyNumber(x.n.acct(y.d))
	noErr(t, err)
	noErr(t, x.e.VerifyContact(x.n.ctx, x.n.acct(y.d), sn))
}

// request lets trustee i request activation and returns the request id.
func (s *emScene) request(t *testing.T, i int) logs.ID {
	t.Helper()
	tr := s.trustees[i]
	id, err := tr.e.RequestEmergency(s.n.ctx, tr.d, tr.em(), s.n.acct(s.owner.d))
	noErr(t, err)
	return id
}

// see lets trustee i list the requests (first sight, EA-14).
func (s *emScene) see(t *testing.T, i int) []sync.EmergencyRequestView {
	t.Helper()
	tr := s.trustees[i]
	v, err := tr.e.EmergencyRequests(s.n.ctx, tr.em())
	noErr(t, err)
	return v.Requests
}

// veto removes the emergency authority on the owner's device and rotates (EA-21).
func (s *emScene) veto(t *testing.T) {
	t.Helper()
	o := s.owner
	noErr(t, o.e.SyncVaultLog(s.n.ctx, o.vault))
	out, err := o.d.RemoveAndRotate(logs.ReasonRemoval, o.e.VaultLog(o.vault), s.auth)
	noErr(t, err)
	noErr(t, o.e.Publish(s.n.ctx, out))
}

// TestAttack_EA_KMinusOne: k − 1 trustees and the server pool their shares; the server also serves the malicious
// trustee's release again under the indices of the honest trustees. Combination fails, nothing is appended.
func TestAttack_EA_KMinusOne(t *testing.T) {
	s := newEmScene(t, 3, "t1", "t2", "t3", "t4")
	n := s.n
	t1, t2 := s.trustees[0], s.trustees[1] // malicious
	id := s.request(t, 0)
	s.see(t, 1)
	n.clock += emWait
	noErr(t, approve(n.ctx, t2.e, t2.d, t2.em(), id))
	before := s.owner.d.Log().Len()
	_, err := t1.e.CombineEmergency(n.ctx, t1.d, t1.em(), id)
	wantAny(t, "k-1 shares", err, emergency.ErrShares)
	evil := &evilEmergency{EmergencyTransport: t1.em(), releases: func(l []sync.EmergencyRelease) []sync.EmergencyRelease {
		out := append([]sync.EmergencyRelease{}, l...)
		for _, idx := range []uint64{3, 4} {
			out = append(out, sync.EmergencyRelease{Trustee: l[0].Trustee, Index: idx, Envelope: l[0].Envelope})
		}
		return out
	}}
	_, err = t1.e.CombineEmergency(n.ctx, t1.d, evil, id)
	wantAny(t, "copies under other indices", err, emergency.ErrShares)
	_, err = s.owner.e.SyncAccount(n.ctx)
	noErr(t, err)
	if s.owner.d.Log().Len() != before {
		t.Fatal("the owner's log changed")
	}
}

// TestAttack_EA_EarlyActivation: the server lists the request with a creation time far in the past and would accept
// releases at once. The honest trustee's client counts from its own first sight: ErrWaiting until then, also after
// a restart and a re-served request; afterwards it releases.
func TestAttack_EA_EarlyActivation(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2", "t3")
	n := s.n
	t2 := s.trustees[1]
	id := s.request(t, 0)
	old := &evilEmergency{EmergencyTransport: t2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		for i := range l {
			l[i].Created = 1 // "requested long ago, the waiting period is over"
		}
		return l
	}}
	n.back.SetEmergencyCreated(id, 1) // the honest backend would accept the release now
	v, err := t2.e.EmergencyRequests(n.ctx, old)
	noErr(t, err)
	if len(v.Requests) != 1 || v.Requests[0].Err != nil || v.Requests[0].Seen != n.clock || v.Requests[0].ReleaseAt != n.clock+emWait {
		t.Fatalf("view %+v", v)
	}
	first := n.clock
	wantAny(t, "at first sight", approve(n.ctx, t2.e, t2.d, old, id), emergency.ErrWaiting)
	n.clock = first + emWait - 1
	t2.reopen()
	_, _ = t2.e.EmergencyRequests(n.ctx, old) // served again: the first sight stays
	wantAny(t, "one second early, after a restart", approve(n.ctx, t2.e, t2.d, old, id), emergency.ErrWaiting)
	if r, _ := n.back.Session(n.acct(s.trustees[0].d)).ListEmergencyReleases(n.ctx, id); len(r) != 0 {
		t.Fatal("released early")
	}
	n.clock = first + emWait
	noErr(t, approve(n.ctx, t2.e, t2.d, old, id))
	act, err := s.trustees[0].e.CombineEmergency(n.ctx, s.trustees[0].d, s.trustees[0].em(), id)
	noErr(t, err)
	act.Secret.Wipe()
}

// TestAttack_EA_SuppressedVeto: the owner vetoed (removal and rotation); the server serves trustees the owner's log
// from before the veto. A trustee that saw the removal reports a rollback and releases nothing. A trustee that never
// saw it releases (the documented limit, M9 L1), but the combined secret derives a removed authority and no AK of
// the new epoch was sealed to it (M9 F1).
func TestAttack_EA_SuppressedVeto(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2", "t3")
	n := s.n
	t1, t2, t3 := s.trustees[0], s.trustees[1], s.trustees[2]
	ownerID := n.acct(s.owner.d)
	id := s.request(t, 0)
	s.see(t, 1)
	s.see(t, 2)
	preVeto := s.owner.d.Log().Len()
	s.veto(t)
	// t2 syncs the owner's log and sees the removal
	_, err := t2.e.PeerLog(n.ctx, ownerID)
	noErr(t, err)
	n.clock += emWait
	t2.e = openWith(t, t2, &staleLog{Transport: t2.transport(), account: ownerID, n: preVeto})
	err = approve(n.ctx, t2.e, t2.d, t2.em(), id)
	wantAny(t, "trustee that saw the veto", err, logs.ErrRollback, sync.ErrRollback)
	// t3 never synced after the veto: the suppression works against it
	t3.e = openWith(t, t3, &staleLog{Transport: t3.transport(), account: ownerID, n: preVeto})
	noErr(t, approve(n.ctx, t3.e, t3.d, t3.em(), id))
	t1.e = openWith(t, t1, &staleLog{Transport: t1.transport(), account: ownerID, n: preVeto})
	act, err := t1.e.CombineEmergency(n.ctx, t1.d, t1.em(), id)
	noErr(t, err)
	defer act.Secret.Wipe()
	// ... but the real log says the authority is removed, and the rotation sealed nothing to it
	served, err := n.back.Session(ownerID).GetLog(n.ctx, logs.LogID{Kind: logs.KindAccount, ID: ownerID}, 0)
	noErr(t, err)
	entries := decodeAll(t, served)
	_, _, err = account.JoinEmergency(ownerID, account.EmergencyJoin{Served: entries, Envelopes: account.Envelopes{},
		Authority: s.auth, Secret: act.Secret}, logsOpts("heir"))
	wantAny(t, "join with a vetoed secret", err, account.ErrCode)
	keys, err := crypto.DeriveAuthorityKeysOf(testGen(), act.Secret, s.auth[:])
	noErr(t, err)
	kid := keys.Kid()
	l, err := logs.ReplayAccount(ownerID, entries)
	noErr(t, err)
	rot := l.Epoch()
	for _, env := range n.back.Envelopes(ownerID) {
		if string(env.Recipient) == string(kid[:]) && env.LogSeq != nil && *env.LogSeq >= rot.Since {
			t.Fatal("an AK of the new epoch was sealed to the vetoed authority")
		}
	}
}

// openWith reopens a device's engine over another transport (same store and state key as reopen).
func openWith(t *testing.T, x *device, tr sync.Transport) *sync.Engine {
	t.Helper()
	e, err := sync.Open(sync.Config{Transport: tr, Store: x.store, StateKey: stateKey, Account: x.d,
		Holder: x.d.Authority(), Server: origin, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed,
		Now: func() uint64 { return x.n.clock }})
	noErr(t, err)
	return e
}

func decodeAll(t *testing.T, raw [][]byte) []*logs.Entry {
	t.Helper()
	out := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		e, err := logs.Decode(b)
		noErr(t, err)
		out = append(out, e)
	}
	return out
}

// TestAttack_EA_ForgedTrustee: the server injects a request signed by an account that is not a listed trustee, a
// listed request re-labelled for another authority, a share envelope not sealed by the owner and releases from a
// non-trustee. Nothing is released or combined.
func TestAttack_EA_ForgedTrustee(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2", "t3")
	n := s.n
	t1, t2 := s.trustees[0], s.trustees[1]
	ownerID := n.acct(s.owner.d)
	x := n.create("mallory")
	link(t, n, x, s.owner, t2)
	verify(t, x, s.owner)
	// a request in mallory's own name for the owner's authority (mallory is no trustee)
	own := x.d.Log()
	ol, err := x.e.PeerLog(n.ctx, ownerID)
	noErr(t, err)
	a, _ := ol.ActiveEmergency()
	// mallory claims to be listed: build the request as if (NewRequest refuses), signed with her identity
	_, _, err = emergency.NewRequest(x.d.Identity(), own.Ref(), own.Head(), ol, a.ID, n.clock)
	wantAny(t, "mallory's client", err, emergency.ErrNotTrustee)
	forged := forgeRequest(t, x, ol, a.ID)
	fid := logs.NewID()
	evil := &evilEmergency{EmergencyTransport: t2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		return append(l, sync.EmergencyRequest{ID: fid, Owner: ownerID, Authority: a.ID, Requester: n.acct(x.d),
			Request: forged, Created: 1, Wait: emWait})
	}}
	v, err := t2.e.EmergencyRequests(n.ctx, evil)
	noErr(t, err)
	if len(v.Requests) != 1 || !errors.Is(v.Requests[0].Err, emergency.ErrNotTrustee) {
		t.Fatalf("forged request shown as %+v", v)
	}
	n.clock += emWait
	wantAny(t, "approve the forged request", approve(n.ctx, t2.e, t2.d, evil, fid), emergency.ErrNotTrustee)

	// a genuine request of t1 re-labelled for another authority
	id := s.request(t, 0)
	relabel := &evilEmergency{EmergencyTransport: t2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		for i := range l {
			l[i].Authority = logs.NewID()
		}
		return l
	}}
	wantAny(t, "re-labelled request", approve(n.ctx, t2.e, t2.d, relabel, id), emergency.ErrRequest)

	// a share envelope sealed by mallory instead of the owner's identity
	forgedShare := &evilEmergency{EmergencyTransport: t2.em(), shares: func(l []sync.EmergencyShare) []sync.EmergencyShare {
		for i := range l {
			l[i].Envelope, _ = crypto.SCSeal(x.d.Identity(), t2.d.Identity().Bundle(), []byte{0xa0}, []byte{0xa0})
		}
		return l
	}}
	s.see(t, 1)
	n.clock += emWait
	wantAny(t, "forged share", approve(n.ctx, t2.e, t2.d, forgedShare, id), emergency.ErrEnvelope)
	if sh, err := t2.e.EmergencyShares(n.ctx, t2.d, forgedShare); err != nil || len(sh.Shares) != 0 {
		t.Fatalf("forged share listed: %v %v", sh, err)
	}
	if sh, err := t2.e.EmergencyShares(n.ctx, t2.d, t2.em()); err != nil || len(sh.Shares) != 1 {
		t.Fatalf("genuine share not listed: %v %v", sh, err)
	}

	// releases from mallory (sealed to t1 under t2's and t3's index) are not combined
	req, err := emergency.ParseRequest(requestBytes(t, t1, id))
	noErr(t, err)
	fake := emergency.SealRelease(x.d.Identity(), req, emergency.Share{Index: 2, Y: make(crypto.Secret, 32)},
		t1.d.Identity().Bundle())
	fakes := &evilEmergency{EmergencyTransport: t1.em(), releases: func([]sync.EmergencyRelease) []sync.EmergencyRelease {
		return []sync.EmergencyRelease{{Trustee: n.acct(x.d), Index: 2, Envelope: fake},
			{Trustee: n.acct(x.d), Index: 3, Envelope: fake}, {Trustee: n.acct(x.d), Index: 9, Envelope: fake},
			{Trustee: n.acct(x.d), Index: 0, Envelope: fake}, {Trustee: n.acct(x.d), Index: 1, Envelope: fake}}
	}}
	_, err = t1.e.CombineEmergency(n.ctx, t1.d, fakes, id)
	wantAny(t, "releases from a non-trustee", err, emergency.ErrShares)
}

// TestAttack_EA_SupersededRequester: trustee t1 rotated its identity and the old identity key leaked. The server
// stores a request in t1's name signed by the old identity at t1's old log position (valid in itself: the signature
// verifies against the identity in force there). The honest trustees' clients, whose freshly synced copy of t1's log
// shows the rotation, refuse it (emergency.ErrSuperseded, EA-30) and release nothing to the old identity.
func TestAttack_EA_SupersededRequester(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2", "t3")
	n := s.n
	t1, t2 := s.trustees[0], s.trustees[1]
	ownerID := n.acct(s.owner.d)
	leaked, oldRef := t1.d.Identity(), t1.d.Log().Head()
	rotateAccount(t, t1)
	ol, err := t2.e.PeerLog(n.ctx, ownerID)
	noErr(t, err)
	a, _ := ol.ActiveEmergency()
	_, wire, err := emergency.NewRequest(leaked, t1.d.Log().Ref(), oldRef, ol, a.ID, n.clock)
	noErr(t, err)
	id := logs.NewID()
	_, err = n.back.Session(n.acct(t1.d)).CreateEmergencyRequest(n.ctx, id, ownerID, a.ID, wire)
	noErr(t, err)
	v := s.see(t, 1)
	if len(v) != 1 {
		t.Fatalf("%d requests listed", len(v))
	}
	wantAny(t, "view of the superseded request", v[0].Err, emergency.ErrSuperseded)
	n.clock += emWait
	wantAny(t, "approve the superseded request", approve(n.ctx, t2.e, t2.d, t2.em(), id), emergency.ErrSuperseded)
	if r, _ := n.back.Session(n.acct(t1.d)).ListEmergencyReleases(n.ctx, id); len(r) != 0 {
		t.Fatal("released to the superseded identity")
	}
}

// TestAttack_EA_WrongRelease: a malicious trustee releases a wrong share (correctly sealed under its own index) and
// the server serves it before the honest release, which it also serves twice. The requester's client combines
// anyway: at most one share per index, and the k-subsets are tried until one derives the recorded authority (EA-24).
// Without a second honest release the combination fails with emergency.ErrShares (availability only).
func TestAttack_EA_WrongRelease(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2", "t3", "t4")
	n := s.n
	t1, t2, t3 := s.trustees[0], s.trustees[1], s.trustees[2]
	id := s.request(t, 0)
	s.see(t, 2)
	n.clock += emWait
	sh, err := t2.em().ListEmergencyShares(n.ctx, logs.ID{})
	noErr(t, err)
	req, err := emergency.ParseRequest(requestBytes(t, t1, id))
	noErr(t, err)
	bad := emergency.SealRelease(t2.d.Identity(), req, emergency.Share{Index: sh.Shares[0].Index,
		Y: bytes.Repeat([]byte{0x5a}, emergency.SecretSize)}, t1.d.Identity().Bundle())
	noErr(t, t2.em().PutEmergencyRelease(n.ctx, id, bad))
	_, err = t1.e.CombineEmergency(n.ctx, t1.d, t1.em(), id)
	wantAny(t, "own share and a wrong release", err, emergency.ErrShares)
	noErr(t, approve(n.ctx, t3.e, t3.d, t3.em(), id))
	wrongFirst := &evilEmergency{EmergencyTransport: t1.em(), releases: func(l []sync.EmergencyRelease) []sync.EmergencyRelease {
		var out, good []sync.EmergencyRelease
		for _, r := range l {
			if r.Index == sh.Shares[0].Index {
				out = append(out, r)
			} else {
				good = append(good, r, r)
			}
		}
		return append(out, good...)
	}}
	act, err := t1.e.CombineEmergency(n.ctx, t1.d, wrongFirst, id)
	noErr(t, err)
	act.Secret.Wipe()
}

// TestAttack_EA_SecondRelease: after trustee t2 released for t1's request, the server stores the same request bytes
// again under a new server id (where its primary key would accept a second release) and asks t2 to approve it. The
// client refuses from its own record (emergency.ErrReleased, EA-18) and stores nothing.
func TestAttack_EA_SecondRelease(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2", "t3")
	n := s.n
	t1, t2 := s.trustees[0], s.trustees[1]
	id := s.request(t, 0)
	s.see(t, 1)
	n.clock += emWait
	noErr(t, approve(n.ctx, t2.e, t2.d, t2.em(), id))
	again := logs.NewID()
	r, _ := emergency.ParseRequest(requestBytes(t, t1, id))
	_, err := n.back.Session(n.acct(t1.d)).CreateEmergencyRequest(n.ctx, again, n.acct(s.owner.d), r.Authority,
		requestBytes(t, t1, id))
	noErr(t, err)
	n.back.SetEmergencyCreated(again, 1) // the server's waiting period is over at once
	wantAny(t, "release for the same request again", approve(n.ctx, t2.e, t2.d, t2.em(), again),
		emergency.ErrReleased)
	if rel, _ := n.back.Session(n.acct(t1.d)).ListEmergencyReleases(n.ctx, again); len(rel) != 0 {
		t.Fatal("released twice")
	}
}

// TestAttack_EA_RequestFlood: a malicious trustee files requests to lock the setup. The server takes at most 2 open
// requests per requester (EA-31), so another trustee can still request; requests expire after the waiting period
// plus the release window. A server that keeps an expired request alive (resets its time) gets no release: the
// honest trustee's client refuses after its own first sight plus wait plus window (emergency.ErrExpired).
func TestAttack_EA_RequestFlood(t *testing.T) {
	if memserver.EmergencyReleaseWindow != emergency.ReleaseWindow {
		t.Fatal("server and client release windows differ")
	}
	s := newEmScene(t, 2, "t1", "t2", "t3")
	n := s.n
	t1, t3 := s.trustees[0], s.trustees[2]
	ownerID := n.acct(s.owner.d)
	s.request(t, 0)
	s.request(t, 0)
	_, err := t1.e.RequestEmergency(n.ctx, t1.d, t1.em(), ownerID)
	wantAny(t, "third open request of one trustee", err, sync.ErrRateLimited)
	id := s.request(t, 1) // another trustee is not locked out
	if v := s.see(t, 2); len(v) != 3 {
		t.Fatalf("%d requests listed", len(v))
	}
	n.clock += emWait + emergency.ReleaseWindow
	if v := s.see(t, 2); len(v) != 0 {
		t.Fatalf("%d expired requests listed", len(v))
	}
	s.request(t, 0)                                // the expired requests no longer count
	n.back.SetEmergencyCreated(id, n.clock-emWait) // the server revives t2's request, the waiting period "over"
	wantAny(t, "release after the window", approve(n.ctx, t3.e, t3.d, t3.em(), id), emergency.ErrExpired)
	if r, _ := n.back.Session(n.acct(s.trustees[1].d)).ListEmergencyReleases(n.ctx, id); len(r) != 0 {
		t.Fatal("released for an expired request")
	}
}

// TestAttack_EA_BuriedRequest: the server lists a request against the owner in an unreadable form and does not list the
// rest. The owner's client gets both as a finding to show (EA-22, EA-32), never as an empty list.
func TestAttack_EA_BuriedRequest(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2")
	s.request(t, 0)
	v, err := s.owner.e.EmergencyRequests(s.n.ctx, buried{s.owner.em()})
	noErr(t, err)
	if len(v.Requests) != 1 || !v.Requests[0].Own || v.Requests[0].Err == nil || !v.OwnTruncated {
		t.Fatalf("views %+v", v)
	}
}

// buried garbles the listed requests and announces more than it lists.
type buried struct{ sync.EmergencyTransport }

func (b buried) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	l, err := b.EmergencyTransport.ListEmergencyRequests(ctx)
	for i := range l.Requests {
		l.Requests[i].Request = []byte{0xff}
	}
	l.OwnTruncated = true
	return l, err
}

// TestAttack_EA_UnconnectedTrustee: an account names strangers as trustees to read their logs (EA-28). The honest
// server refuses the setup (EA-33) and their logs stay closed.
func TestAttack_EA_UnconnectedTrustee(t *testing.T) {
	n := newNet(t)
	x, a, b := n.create("mallory"), n.create("a"), n.create("b")
	setup := sync.EmergencySetup{Authority: logs.NewID(), Threshold: 2, Wait: emWait, Shares: []sync.EmergencyShareUpload{
		{Trustee: n.acct(a.d), Index: 1, Envelope: []byte("s")}, {Trustee: n.acct(b.d), Index: 2, Envelope: []byte("s")}}}
	closed := func(what string, y *device) {
		t.Helper()
		_, err := x.em().GetLog(n.ctx, logs.LogID{Kind: logs.KindAccount, ID: n.acct(y.d)}, 0)
		wantAny(t, what, err, sync.ErrNotFound)
	}
	wantAny(t, "two strangers", x.em().CreateEmergencySetup(n.ctx, setup), sync.ErrInvalid)
	link(t, n, x, a)
	wantAny(t, "one stranger", x.em().CreateEmergencySetup(n.ctx, setup), sync.ErrInvalid)
	closed("log of the stranger", b)
	link(t, n, x, b)
	noErr(t, x.em().CreateEmergencySetup(n.ctx, setup))
}

// forgeRequest signs a request for the owner's authority with x's identity in x's own name (x is not listed).
func forgeRequest(t *testing.T, x *device, ol *logs.AccountLog, auth logs.ID) []byte {
	t.Helper()
	a, _ := ol.Authority(auth)
	r := &emergency.Request{V: emergency.Version, Account: ol.Account(), Authority: auth, Entry: a.AddedEntry,
		Requester: x.d.Log().Ref(), Ref: x.d.Log().Head(), Nonce: logs.NewID(), Time: 1}
	sig, err := x.d.Identity().Sign("emergency-request", encode(t, r))
	noErr(t, err)
	return encode(t, struct {
		Request []byte `cbor:"request"`
		Sig     []byte `cbor:"sig"`
	}{encode(t, r), sig.Bytes()})
}

// requestBytes returns the stored request wire of a request id.
func requestBytes(t *testing.T, x *device, id logs.ID) []byte {
	t.Helper()
	l, err := x.em().ListEmergencyRequests(x.n.ctx)
	noErr(t, err)
	for _, r := range l.Requests {
		if r.ID == id {
			return r.Request
		}
	}
	t.Fatal("request not listed")
	return nil
}

// TestRule_AL14_EmergencySigner: after an activation, the holder of the secret signs an entry other than
// add-authority(device) with the emergency authority (here: the removal of the owner's device) and the server
// serves it; the owner's device refuses it (logs.ErrUnauthorised, AL-14). The activation entry itself is accepted.
// The parameter rules of AL-13 are covered in core/logs (TestRule_AL13_EmergencyParams).
func TestRule_AL14_EmergencySigner(t *testing.T) {
	s := newEmScene(t, 2, "t1", "t2")
	n := s.n
	t1, t2 := s.trustees[0], s.trustees[1]
	ownerID := n.acct(s.owner.d)
	id := s.request(t, 0)
	s.see(t, 1)
	n.clock += emWait
	noErr(t, approve(n.ctx, t2.e, t2.d, t2.em(), id))
	act, err := t1.e.CombineEmergency(n.ctx, t1.d, t1.em(), id)
	noErr(t, err)
	defer act.Secret.Wipe()
	served, err := n.back.Session(ownerID).GetLog(n.ctx, logs.LogID{Kind: logs.KindAccount, ID: ownerID}, 0)
	noErr(t, err)
	envs := account.Envelopes{}
	for _, env := range n.back.Envelopes(ownerID) {
		if env.LogSeq == nil || len(env.Recipient) != crypto.KidSize {
			continue
		}
		envs[account.EnvelopeKey{Entry: decodeAll(t, served)[*env.LogSeq].Hash(), Recipient: crypto.Kid(env.Recipient)}] = env.Payload
	}
	heir, out, err := account.JoinEmergency(ownerID, account.EmergencyJoin{Served: decodeAll(t, served), Envelopes: envs,
		Authority: s.auth, Secret: act.Secret}, logsOpts("heir"))
	noErr(t, err)
	hd := n.attach("heir", heir)
	noErr(t, hd.e.Publish(n.ctx, out))
	_, err = s.owner.e.SyncAccount(n.ctx) // the activation entry is valid
	noErr(t, err)
	// the emergency authority signs the removal of the owner's device
	keys, err := crypto.DeriveAuthorityKeysOf(testGen(), act.Secret, s.auth[:])
	noErr(t, err)
	l := s.owner.d.Log()
	head := l.Head()
	bad, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: ownerID}, Seq: head.Seq + 1,
		Prev: &head.Hash, Type: logs.TypeRemoveAuthority, Body: logs.RemoveAuthorityBody{Authority: s.owner.d.Authority()}})
	noErr(t, err)
	bad = bad.Sign(keys)
	h := bad.Hash()
	noErr(t, n.back.Session(ownerID).AppendLog(n.ctx, logs.LogID{Kind: logs.KindAccount, ID: ownerID},
		sync.Append{Seq: bad.Seq, Prev: bad.Prev, Hash: h, Bytes: bad.Encode()}))
	_, err = s.owner.e.SyncAccount(n.ctx)
	wantAny(t, "entry signed by the emergency authority", err, logs.ErrUnauthorised)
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
