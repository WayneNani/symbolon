package sync_test

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const emWait = logs.MinEmergencyWait

// emFail is an EmergencyTransport whose calls fail by name.
type emFail struct {
	sync.EmergencyTransport
	fail     map[string]bool
	setupErr func() error // returned by CreateEmergencySetup after the call, if not nil (a lost answer)
	deletes  int          // calls of DeleteEmergencySetup
	requests func([]sync.EmergencyRequest) []sync.EmergencyRequest
	shares   func([]sync.EmergencyShare) []sync.EmergencyShare
	releases func([]sync.EmergencyRelease) []sync.EmergencyRelease
	puts     int // calls of PutEmergencyRelease
}

func (f *emFail) CreateEmergencySetup(ctx context.Context, s sync.EmergencySetup) error {
	if f.fail["setup"] {
		return errBoom
	}
	err := f.EmergencyTransport.CreateEmergencySetup(ctx, s)
	if f.setupErr != nil {
		return f.setupErr()
	}
	return err
}

func (f *emFail) DeleteEmergencySetup(ctx context.Context, auth logs.ID) error {
	f.deletes++
	if f.fail["delete"] {
		return errBoom
	}
	return f.EmergencyTransport.DeleteEmergencySetup(ctx, auth)
}

func (f *emFail) CreateEmergencyRequest(ctx context.Context, id, owner, auth logs.ID, r []byte) (uint64, error) {
	if f.fail["request"] {
		return 0, errBoom
	}
	return f.EmergencyTransport.CreateEmergencyRequest(ctx, id, owner, auth, r)
}

func (f *emFail) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	if f.fail["requests"] {
		return sync.EmergencyRequestList{}, errBoom
	}
	l, err := f.EmergencyTransport.ListEmergencyRequests(ctx)
	if f.requests != nil {
		l.Requests = f.requests(l.Requests)
	}
	return l, err
}

func (f *emFail) ListEmergencyShares(ctx context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	if f.fail["shares"] {
		return sync.EmergencyShareList{}, errBoom
	}
	l, err := f.EmergencyTransport.ListEmergencyShares(ctx, owner)
	if f.shares != nil {
		l.Shares = f.shares(l.Shares)
	}
	return l, err
}

func (f *emFail) PutEmergencyRelease(ctx context.Context, id logs.ID, env []byte) error {
	f.puts++
	if f.fail["release"] {
		return errBoom
	}
	return f.EmergencyTransport.PutEmergencyRelease(ctx, id, env)
}

func (f *emFail) ListEmergencyReleases(ctx context.Context, id logs.ID) ([]sync.EmergencyRelease, error) {
	if f.fail["releases"] {
		return nil, errBoom
	}
	l, err := f.EmergencyTransport.ListEmergencyReleases(ctx, id)
	if f.releases != nil {
		l = f.releases(l)
	}
	return l, err
}

func (x *dev) em() *memserver.Session { return x.w.srv.Session(x.d.Log().Account()) }

// emWorld: an owner and trustees in one vault (they read each other's logs), verified contacts of each other.
type emWorld struct {
	w        *world
	owner    *dev
	trustees []*dev
	auth     logs.ID
}

func newEmWorld(t *testing.T, names ...string) *emWorld {
	t.Helper()
	w := newWorld(t)
	s := &emWorld{w: w, owner: w.create("owner")}
	for _, n := range names {
		s.trustees = append(s.trustees, w.create(n))
	}
	link(t, w, append([]*dev{s.owner}, s.trustees...)...)
	for _, tr := range s.trustees {
		verifyContact(t, s.owner, tr)
		verifyContact(t, tr, s.owner)
	}
	return s
}

func link(t *testing.T, w *world, xs ...*dev) {
	t.Helper()
	v := logs.NewID()
	ok(t, xs[0].tr.CreateVault(w.ctx, v))
	for _, x := range xs[1:] {
		w.srv.SetRole(v, acct(x), memserver.RoleRead)
	}
}

func verifyContact(t *testing.T, x, y *dev) {
	t.Helper()
	_, err := x.e.Contact(x.w.ctx, acct(y))
	ok(t, err)
	sn, err := x.e.SafetyNumber(acct(y))
	ok(t, err)
	ok(t, x.e.VerifyContact(x.w.ctx, acct(y), sn))
}

func (s *emWorld) ids() []logs.ID {
	var out []logs.ID
	for _, tr := range s.trustees {
		out = append(out, acct(tr))
	}
	return out
}

func (s *emWorld) setup(t *testing.T, k uint64) {
	t.Helper()
	auth, err := s.owner.e.SetupEmergency(s.w.ctx, s.owner.d, s.owner.em(), sync.EmergencyParams{Threshold: k,
		Wait: emWait, Trustees: s.ids()})
	ok(t, err)
	s.auth = auth
}

func (s *emWorld) request(t *testing.T, i int) logs.ID {
	t.Helper()
	id, err := s.trustees[i].e.RequestEmergency(s.w.ctx, s.trustees[i].d, s.trustees[i].em(), acct(s.owner))
	ok(t, err)
	return id
}

// forgedLog is a genesis for account id with fresh keys (another genesis kid than the genuine one).
func forgedLog(t *testing.T, id logs.ID) [][]byte {
	t.Helper()
	l, _ := forgedLogWith(t, id)
	return l
}

// forgedLogWith is forgedLog and returns the forged identity's keys too.
func forgedLogWith(t *testing.T, id logs.ID) ([][]byte, *crypto.AuthorityKeys) {
	t.Helper()
	ik, dk := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	rec := logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dk.Bundle()),
		Name: bytes.Repeat([]byte{0xab}, crypto.Overhead+8), Storage: logs.StorageHardware}
	e, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: id}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: id, Identity: logs.KeyOf(ik.Bundle()), Authority: rec, AKCommit: logs.Hash{1},
			PersonalVault: logs.NewID(), MinVersion: 1}})
	ok(t, err)
	return [][]byte{e.Sign(ik, dk).Encode()}, ik
}

// forging serves a forged log for one account.
type forging struct {
	sync.Transport
	account logs.ID
	log     [][]byte
}

func (f *forging) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if id.Kind == logs.KindAccount && id.ID == f.account {
		if from > 0 {
			return nil, nil
		}
		return f.log, nil
	}
	return f.Transport.GetLog(ctx, id, from)
}

// countingStore fails every save after the first n.
type countingStore struct {
	sync.Store
	n int
}

// failingIn fails every save made inside the function whose name ends in fn (on the call stack).
type failingIn struct {
	sync.Store
	fn string
}

func (s failingIn) Save(name string, b []byte) error {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, s.fn) {
			return errBoom
		}
		if !more {
			return s.Store.Save(name, b)
		}
	}
}

func (s *countingStore) Save(name string, b []byte) error {
	if s.n == 0 {
		return errBoom
	}
	s.n--
	return s.Store.Save(name, b)
}

func TestSetupEmergency(t *testing.T) {
	s := newEmWorld(t, "t1", "t2")
	w, o := s.w, s.owner
	p := sync.EmergencyParams{Threshold: 2, Wait: emWait, Trustees: s.ids()}
	stranger := w.create("stranger")
	bad := p
	bad.Trustees = []logs.ID{acct(stranger), acct(s.trustees[0])}
	_, err := o.e.SetupEmergency(w.ctx, o.d, o.em(), bad)
	want(t, err, sync.ErrTrustee) // not pinned
	link(t, w, o, stranger)
	_, err = o.e.Contact(w.ctx, acct(stranger))
	ok(t, err)
	_, err = o.e.SetupEmergency(w.ctx, o.d, o.em(), bad)
	want(t, err, sync.ErrTrustee) // tofu, not verified
	sp := o.withSpy()
	sp.getLog = func(logs.LogID, uint64) error { return errBoom }
	_, err = o.e.SetupEmergency(w.ctx, o.d, o.em(), p)
	want(t, err, errBoom)
	o.reopen()
	k1 := p
	k1.Threshold = 1
	_, err = o.e.SetupEmergency(w.ctx, o.d, o.em(), k1)
	want(t, err, logs.ErrMalformed)
	o.reopen() // the failed commit is local only
	faulty := &faulty{Transport: o.tr, hook: failOn("AppendLog")}
	e, err := o.open(func(c *sync.Config) { c.Transport = faulty })
	ok(t, err)
	_, err = e.SetupEmergency(w.ctx, o.d, o.em(), p)
	want(t, err, errBoom)
	o.reopen()
	ok(t, o.d.Discard())
	_, err = o.e.SetupEmergency(w.ctx, o.d, &emFail{EmergencyTransport: o.em(), fail: map[string]bool{"setup": true}}, p)
	want(t, err, errBoom) // the authority exists without shares now: TestFinishEmergency
	if _, active := o.d.Log().ActiveEmergency(); !active {
		t.Fatal("no emergency authority after the failed upload")
	}
}

// pending checks whether the owner's device reports an unfinished setup, and how many trustees hold a valid share.
func (s *emWorld) pending(t *testing.T, unfinished bool, shares int) {
	t.Helper()
	a, err := s.owner.e.PendingEmergency()
	ok(t, err)
	if (a != nil) != unfinished {
		t.Fatalf("pending %+v, want %v", a, unfinished)
	}
	n := 0
	for _, tr := range s.trustees {
		l, err := tr.e.EmergencyShares(s.w.ctx, tr.d, tr.em())
		ok(t, err)
		n += len(l.Shares)
	}
	if n != shares {
		t.Fatalf("%d valid shares, want %d", n, shares)
	}
}

// restart is the owner's device after its process ended: what only that process knew is gone.
func (s *emWorld) restart(t *testing.T) {
	t.Helper()
	s.owner.reopen()
	ok(t, s.owner.d.Discard())
	_, err := s.owner.e.SyncAccount(s.w.ctx)
	ok(t, err)
}

// TestFinishEmergency (12 EA-7): wherever the setup breaks off once the authority is in the log, the device reports it
// as unfinished, also after a restart and another failure, and completes it; then the trustees hold valid shares and
// the emergency authority its AK envelope.
func TestFinishEmergency(t *testing.T) {
	for name, cut := range map[string]struct {
		hook  func(sync.Transport) func(string, logs.ID) error
		fail  string
		after error
	}{
		"shares":             {fail: "setup"},
		"the answer to them": {after: errBoom},
		"AK envelope":        {hook: func(sync.Transport) func(string, logs.ID) error { return failOn("PutEnvelope") }},
		"the answer to the entry": {hook: func(sync.Transport) func(string, logs.ID) error {
			appended := false
			return func(op string, _ logs.ID) error { // the entry arrives, the sync after it fails
				if op == "AppendLog" {
					appended = true
				}
				if appended && op == "GetLog" {
					return errBoom
				}
				return nil
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newEmWorld(t, "t1", "t2", "t3")
			w, o := s.w, s.owner
			s.pending(t, false, 0)
			if _, err := o.e.FinishEmergency(w.ctx, o.em()); !errors.Is(err, sync.ErrNotFound) {
				t.Fatalf("nothing to finish: %v", err)
			}
			if cut.hook != nil {
				o.withFaults(cut.hook(o.tr))
			}
			et := &emFail{EmergencyTransport: o.em(), fail: map[string]bool{cut.fail: true}}
			if cut.after != nil {
				et.setupErr = func() error { return cut.after }
			}
			_, err := o.e.SetupEmergency(w.ctx, o.d, et, sync.EmergencyParams{Threshold: 2, Wait: emWait, Trustees: s.ids()})
			want(t, err, errBoom)
			s.restart(t)
			held := 0
			if cut.after != nil {
				held = 3
			}
			s.pending(t, true, held)
			o.withFaults(failOn("PutEnvelope"))
			_, err = o.e.FinishEmergency(w.ctx, o.em())
			want(t, err, errBoom)
			o.reopen()
			_, err = o.e.FinishEmergency(w.ctx, &emFail{EmergencyTransport: o.em(), fail: map[string]bool{"setup": true}})
			want(t, err, errBoom)
			s.pending(t, true, held)
			id, err := o.e.FinishEmergency(w.ctx, o.em())
			ok(t, err)
			s.pending(t, false, 3)
			o.reopen()
			s.pending(t, false, 3)
			a, _ := o.d.Log().ActiveEmergency()
			if a.ID != id || a.Emergency.Threshold != 2 || a.Emergency.Wait != emWait {
				t.Fatalf("authority %+v", a)
			}
			kid := a.Bundle.B.Kid()
			envs, err := o.tr.GetEnvelopes(w.ctx, kid[:], 0)
			ok(t, err)
			if len(envs) == 0 {
				t.Fatal("the emergency authority has no AK envelope")
			}
			s.request(t, 0) // a trustee can use it
		})
	}
}

// TestFinishEmergencyConflict (12 EA-33): the server holds a setup of the account already. Its own one is replaced, but
// left alone when a request names it; another one stays a conflict, and the setup stays unfinished.
func TestFinishEmergencyConflict(t *testing.T) {
	s := newEmWorld(t, "t1", "t2")
	w, o := s.w, s.owner
	et := &emFail{EmergencyTransport: o.em(), fail: map[string]bool{}, setupErr: func() error { return errBoom }}
	_, err := o.e.SetupEmergency(w.ctx, o.d, et, sync.EmergencyParams{Threshold: 2, Wait: emWait, Trustees: s.ids()})
	want(t, err, errBoom)
	et.setupErr = nil
	for _, op := range []string{"requests", "delete"} {
		et.fail = map[string]bool{op: true}
		_, err = o.e.FinishEmergency(w.ctx, et)
		want(t, err, errBoom)
		s.pending(t, true, 2)
	}
	et.fail = nil
	a, err := o.e.PendingEmergency()
	ok(t, err)
	et.requests = func([]sync.EmergencyRequest) []sync.EmergencyRequest { // a request against another setup says nothing
		return []sync.EmergencyRequest{{ID: logs.NewID(), Authority: logs.NewID()}}
	}
	et.deletes = 0
	et.setupErr = func() error { return sync.ErrConflict } // the server keeps refusing
	_, err = o.e.FinishEmergency(w.ctx, et)
	want(t, err, sync.ErrConflict)
	s.pending(t, true, 2)
	if et.deletes != 1 {
		t.Fatalf("%d deletions", et.deletes)
	}
	ok(t, o.em().DeleteEmergencySetup(w.ctx, a.ID))
	et.setupErr = func() error { _ = o.em().DeleteEmergencySetup(w.ctx, a.ID); return sync.ErrConflict } // another setup
	_, err = o.e.FinishEmergency(w.ctx, et)
	want(t, err, sync.ErrConflict)
	s.pending(t, true, 0)
	et.setupErr, et.requests = nil, nil
	e, err := o.open(func(c *sync.Config) { c.Store = failingIn{Store: o.store, fn: ".(*Engine).uploadEmergency"} })
	ok(t, err)
	_, err = e.FinishEmergency(w.ctx, et) // stored at the server, but not noted here: finished once more
	want(t, err, errBoom)
	o.reopen()
	s.pending(t, true, 2)
	_, err = o.e.FinishEmergency(w.ctx, et)
	ok(t, err)
	s.pending(t, false, 2)
}

// TestFinishEmergencyRequested: the answer to the upload was lost and a trustee has requested access since. The setup is
// at the server, so finishing it keeps the request.
func TestFinishEmergencyRequested(t *testing.T) {
	s := newEmWorld(t, "t1", "t2")
	w, o := s.w, s.owner
	et := &emFail{EmergencyTransport: o.em(), setupErr: func() error { return errBoom }}
	_, err := o.e.SetupEmergency(w.ctx, o.d, et, sync.EmergencyParams{Threshold: 2, Wait: emWait, Trustees: s.ids()})
	want(t, err, errBoom)
	id := s.request(t, 0)
	et.setupErr = nil
	_, err = o.e.FinishEmergency(w.ctx, et)
	ok(t, err)
	s.pending(t, false, 2)
	l, err := o.em().ListEmergencyRequests(w.ctx)
	ok(t, err)
	if len(l.Requests) != 1 || l.Requests[0].ID != id || et.deletes != 0 {
		t.Fatalf("requests %+v, %d deletions", l.Requests, et.deletes)
	}
}

// TestPendingEmergencyFile: a setup that never reached the log, or was revoked, is not pending; a setup that cannot be
// kept is not begun; a file that does not open is an error, not a finished setup.
func TestPendingEmergencyFile(t *testing.T) {
	s := newEmWorld(t, "t1", "t2")
	w, o := s.w, s.owner
	p := sync.EmergencyParams{Threshold: 2, Wait: emWait, Trustees: s.ids()}
	e, err := o.open(func(c *sync.Config) { c.Store = failingIn{Store: o.store, fn: ".(*Engine).saveEmergency"} })
	ok(t, err)
	_, err = e.SetupEmergency(w.ctx, o.d, o.em(), p)
	want(t, err, errBoom)
	s.restart(t)
	if _, active := o.d.Log().ActiveEmergency(); active {
		t.Fatal("an authority whose shares are kept nowhere")
	}
	o.withFaults(failOn("AppendLog"))
	_, err = o.e.SetupEmergency(w.ctx, o.d, o.em(), p)
	want(t, err, errBoom)
	s.restart(t)
	s.pending(t, false, 0) // not in the log

	_, err = o.e.SetupEmergency(w.ctx, o.d, &emFail{EmergencyTransport: o.em(), fail: map[string]bool{"setup": true}}, p)
	want(t, err, errBoom)
	s.pending(t, true, 0)
	const file = "emergency-setup"
	kept, err := o.store.Load(file)
	ok(t, err)
	ad, err := cbor.Marshal(struct {
		Holder  logs.ID `cbor:"holder"`
		File    string  `cbor:"file"`
		Counter uint64  `cbor:"counter"`
	}{o.holder, file, 0})
	ok(t, err)
	pt, err := crypto.CAEADOpen(o.key, "client-state", ad, kept)
	ok(t, err)
	var fields map[string]any
	ok(t, cbor.Unmarshal(pt, &fields))
	fields["v"] = uint64(2)
	v2, err := cbor.Marshal(fields)
	ok(t, err)
	for name, content := range map[string][]byte{"no CBOR": {0xff}, "another version": v2} {
		ct, err := crypto.CAEADSeal(o.key, "client-state", ad, content)
		ok(t, err)
		ok(t, o.store.Save(file, ct))
		_, err = o.e.PendingEmergency()
		want(t, err, sync.ErrState)
		if caused := err.Error() != sync.ErrState.Error(); caused != (name == "no CBOR") { // the reason is kept
			t.Fatalf("%s: %v", name, err)
		}
	}
	ok(t, o.store.Save(file, append(slices.Clone(kept), 0)))
	_, err = o.e.PendingEmergency()
	want(t, err, sync.ErrState)
	if err.Error() == sync.ErrState.Error() {
		t.Fatal("the reason is missing")
	}
	_, err = o.e.FinishEmergency(w.ctx, o.em())
	want(t, err, sync.ErrState)
	ok(t, o.store.Save(file, kept))

	first, _ := o.d.Log().ActiveEmergency()
	ok(t, o.e.SyncVaultLog(w.ctx, o.vault))
	out, err := o.d.RemoveAndRotate(logs.ReasonRemoval, o.e.VaultLog(o.vault), first.ID)
	ok(t, err)
	ok(t, o.e.Publish(w.ctx, out))
	s.pending(t, false, 0) // revoked
	s.setup(t, 2)
	s.pending(t, false, 2)
	ok(t, o.store.Save(file, kept)) // left over from the first one
	s.pending(t, false, 2)
	bad := failingStore{Store: o.store, load: errBoom}
	e, err = o.open(func(c *sync.Config) { c.Store = &loadSwitch{Store: o.store, bad: bad, name: file} })
	ok(t, err)
	_, err = e.PendingEmergency()
	want(t, err, errBoom)
}

// loadSwitch loads the file name from bad.
type loadSwitch struct {
	sync.Store
	bad  sync.Store
	name string
}

func (l *loadSwitch) Load(name string) ([]byte, error) {
	if name == l.name {
		return l.bad.Load(name)
	}
	return l.Store.Load(name)
}

func TestEmergencyFlowEngine(t *testing.T) {
	s := newEmWorld(t, "t1", "t2", "t3")
	w := s.w
	t1, t2, t3 := s.trustees[0], s.trustees[1], s.trustees[2]
	_, err := t1.e.RequestEmergency(w.ctx, t1.d, t1.em(), acct(s.owner))
	want(t, err, emergency.ErrSetup) // no setup yet
	s.setup(t, 2)

	// requests: owner not pinned, pinned only as seen, transport failure
	stranger := w.create("stranger")
	_, err = stranger.e.RequestEmergency(w.ctx, stranger.d, stranger.em(), acct(s.owner))
	want(t, err, sync.ErrTrustee)
	link(t, w, stranger, s.owner)
	_, err = stranger.e.PeerLog(w.ctx, acct(s.owner)) // pinned as seen
	ok(t, err)
	_, err = stranger.e.RequestEmergency(w.ctx, stranger.d, stranger.em(), acct(s.owner))
	want(t, err, sync.ErrTrustee)
	verifyContact(t, stranger, s.owner)
	_, err = stranger.e.RequestEmergency(w.ctx, stranger.d, stranger.em(), acct(s.owner))
	want(t, err, emergency.ErrNotTrustee)
	_, err = t1.e.RequestEmergency(w.ctx, t1.d, &emFail{EmergencyTransport: t1.em(), fail: map[string]bool{"request": true}}, acct(s.owner))
	want(t, err, errBoom)
	sp := t1.withSpy()
	sp.getLog = func(logs.LogID, uint64) error { return errBoom }
	_, err = t1.e.RequestEmergency(w.ctx, t1.d, t1.em(), acct(s.owner))
	want(t, err, errBoom)
	t1.reopen()
	id := s.request(t, 0)

	// views: owner, requester, other trustee
	for _, c := range []struct {
		x          *dev
		own, mine  bool
		trusteeRec bool
	}{{s.owner, true, false, false}, {t1, false, true, false}, {t2, false, false, true}} {
		v, err := c.x.e.EmergencyRequests(w.ctx, c.x.em())
		ok(t, err)
		if len(v.Requests) != 1 || v.Requests[0].Err != nil || v.Requests[0].Own != c.own || v.Requests[0].Mine != c.mine || (v.Requests[0].Seen != 0) != c.trusteeRec {
			t.Fatalf("view %+v", v)
		}
	}
	_, err = t2.e.EmergencyRequests(w.ctx, &emFail{EmergencyTransport: t2.em(), fail: map[string]bool{"requests": true}})
	want(t, err, errBoom)
	e, err := t3.open(func(c *sync.Config) { c.Store = &countingStore{Store: t3.store, n: 2} })
	ok(t, err)
	_, err = e.EmergencyRequests(w.ctx, t3.em()) // the logs are stored, the first sight is not
	want(t, err, errBoom)
	t3.reopen()
	_, err = t3.e.EmergencyRequests(w.ctx, t3.em())
	ok(t, err)
	// a request whose bytes do not parse, one re-labelled for another authority, one whose requester log fails
	garbled := &emFail{EmergencyTransport: t2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		a, b, c := l[0], l[0], l[0]
		a.Request = []byte{0xff}
		b.Authority = logs.NewID()
		c.Requester = acct(stranger)
		return []sync.EmergencyRequest{a, b, c}
	}}
	v, err := t2.e.EmergencyRequests(w.ctx, garbled)
	ok(t, err)
	if len(v.Requests) != 3 || v.Requests[0].Err == nil || v.Requests[1].Err == nil {
		t.Fatalf("garbled views %+v", v)
	}
	if v.Requests[2].Err != emergency.ErrRequest {

		t.Fatalf("garbled views %+v", v)
	}
	if v.Requests[0].Unchecked() || v.Requests[2].Unchecked() {
		t.Fatal("a verdict passes for a failed fetch")
	}
	sp2 := t2.withSpy()
	sp2.getLog = func(id logs.LogID, _ uint64) error {
		if id.ID == acct(t1) {
			return errBoom
		}
		return nil
	}
	v, err = t2.e.EmergencyRequests(w.ctx, t2.em())
	ok(t, err)
	want(t, v.Requests[0].Err, errBoom)
	if !v.Requests[0].Unchecked() {
		t.Fatal("a log that cannot be fetched passes for a verdict on the request")
	}
	t2.reopen()

	// approve: errors, then the release
	want(t, approve(w.ctx, t2.e, t2.d, t2.em(), logs.NewID()), sync.ErrNotFound)
	want(t, approve(w.ctx, t2.e, t2.d, &emFail{EmergencyTransport: t2.em(), fail: map[string]bool{"requests": true}}, id), errBoom)
	want(t, approve(w.ctx, s.owner.e, s.owner.d, s.owner.em(), id), emergency.ErrNotTrustee)
	want(t, approve(w.ctx, t2.e, t2.d, garbled, id), emergency.ErrRequest)
	want(t, approve(w.ctx, t2.e, t2.d, t2.em(), id), emergency.ErrWaiting)
	w.clock += emWait
	e, err = t3.open(func(c *sync.Config) { c.Store = failingStore{Store: t3.store, save: errBoom} })
	ok(t, err)
	want(t, approve(w.ctx, e, t3.d, t3.em(), id), errBoom) // the owner's log cannot be persisted
	want(t, approve(w.ctx, t2.e, t2.d, &emFail{EmergencyTransport: t2.em(), fail: map[string]bool{"shares": true}}, id), errBoom)
	noShare := &emFail{EmergencyTransport: t2.em(), shares: func(l []sync.EmergencyShare) []sync.EmergencyShare {
		a, b := l[0], l[0]
		a.Owner = logs.NewID()
		b.Authority = logs.NewID()
		return []sync.EmergencyShare{a, b}
	}}
	want(t, approve(w.ctx, t2.e, t2.d, noShare, id), sync.ErrNotFound)
	rotate(t, t2) // so that Identities fetches the identity wraps
	sp2 = t2.withSpy()
	sp2.getEnvs = func([]byte) error { return errBoom }
	want(t, approve(w.ctx, t2.e, t2.d, t2.em(), id), errBoom)
	t2.reopen()
	want(t, approve(w.ctx, t2.e, t2.d, &emFail{EmergencyTransport: t2.em(), fail: map[string]bool{"release": true}}, id), errBoom)
	// the record of the first sight cannot be persisted: nothing is released
	e, err = t3.open(func(c *sync.Config) { c.Store = failingIn{Store: t3.store, fn: ".(*Engine).SeeEmergency"} })
	ok(t, err)
	spy := &emFail{EmergencyTransport: t3.em()}
	want(t, approve(w.ctx, e, t3.d, spy, id), errBoom)
	if spy.puts != 0 {
		t.Fatal("released although the first sight was not persisted")
	}
	t3.reopen()
	// released, but the mark failed to persist: the failure is reported (the next attempt releases again)
	e, err = t3.open(func(c *sync.Config) { c.Store = failingIn{Store: t3.store, fn: ".(*Engine).EmergencyReleased"} })
	ok(t, err)
	want(t, approve(w.ctx, e, t3.d, t3.em(), id), errBoom)
	t3.reopen()
	ok(t, approve(w.ctx, t2.e, t2.d, t2.em(), id))                          // share sealed to t2's superseded identity
	want(t, approve(w.ctx, t2.e, t2.d, t2.em(), id), emergency.ErrReleased) // EA-18, before the server

	// shares listing
	sh, err := t2.e.EmergencyShares(w.ctx, t2.d, t2.em())
	ok(t, err)
	if len(sh.Shares) != 1 {
		t.Fatalf("%d shares", len(sh.Shares))
	}
	truth := sh.Shares[0]
	sh, err = t2.e.EmergencyShares(w.ctx, t2.d, &emFail{EmergencyTransport: t2.em(), // the terms are the owner's log's (EA-8)
		shares: func(l []sync.EmergencyShare) []sync.EmergencyShare {
			a := l[0]
			a.Threshold, a.Wait = 1, 90*24*3600
			return []sync.EmergencyShare{a}
		}})
	ok(t, err)
	if s := sh.Shares[0]; s.Threshold != truth.Threshold || s.Threshold < logs.MinEmergencyThreshold || s.Wait != emWait {
		t.Fatalf("the server's terms are taken over: %+v", s)
	}
	_, err = t2.e.EmergencyShares(w.ctx, t2.d, &emFail{EmergencyTransport: t2.em(), fail: map[string]bool{"shares": true}})
	want(t, err, errBoom)
	odd := &emFail{EmergencyTransport: t2.em(), shares: func(l []sync.EmergencyShare) []sync.EmergencyShare {
		a, b := l[0], l[0]
		a.Owner = acct(stranger) // not a pinned owner of t2
		b.Envelope = []byte{0xa0}
		return []sync.EmergencyShare{a, b}
	}}
	sh, err = t2.e.EmergencyShares(w.ctx, t2.d, odd)
	ok(t, err)
	if len(sh.Shares) != 0 || len(sh.Unchecked) != 0 {
		t.Fatalf("invalid shares listed: %+v", sh)
	}
	sp2 = t2.withSpy() // the owner's log cannot be fetched: the share is neither valid nor gone
	sp2.getLog = func(id logs.LogID, _ uint64) error {
		if id.ID == acct(s.owner) {
			return errBoom
		}
		return nil
	}
	sh, err = t2.e.EmergencyShares(w.ctx, t2.d, t2.em())
	ok(t, err)
	if len(sh.Shares) != 0 || !slices.Equal(sh.Unchecked, []logs.ID{acct(s.owner)}) {
		t.Fatalf("shares %+v", sh)
	}
	t2.reopen()

	// combine: errors, then the secret
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, t1.em(), logs.NewID())
	want(t, err, sync.ErrNotFound)
	_, err = t2.e.CombineEmergency(w.ctx, t2.d, t2.em(), id)
	want(t, err, sync.ErrNotFound) // not t2's request
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, &emFail{EmergencyTransport: t1.em(), requests: garbled.requests}, id)
	want(t, err, emergency.ErrRequest)
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, &emFail{EmergencyTransport: t1.em(), fail: map[string]bool{"shares": true}}, id)
	want(t, err, errBoom)
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, &emFail{EmergencyTransport: t1.em(), fail: map[string]bool{"releases": true}}, id)
	want(t, err, errBoom)
	rels, err := t1.em().ListEmergencyReleases(w.ctx, id)
	ok(t, err)
	junk := &emFail{EmergencyTransport: t1.em(), releases: func(l []sync.EmergencyRelease) []sync.EmergencyRelease {
		r := l[0]
		var out []sync.EmergencyRelease
		for i := range uint64(5) { // 0, the own index, the other trustee's index, beyond n
			if i != r.Index {
				out = append(out, sync.EmergencyRelease{Index: i, Envelope: r.Envelope})
			}
		}
		return out
	}}
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, junk, id)
	want(t, err, emergency.ErrShares)
	act, err := t1.e.CombineEmergency(w.ctx, t1.d, t1.em(), id)
	ok(t, err)
	if act.Owner != acct(s.owner) || act.Authority != s.auth || len(act.Secret) != emergency.SecretSize {
		t.Fatalf("activation %+v", act)
	}
	// a co-trustee log the server forges (another genesis kid than the record lists), or cannot serve
	a, _ := s.owner.d.Log().ActiveEmergency()
	var trustee *dev
	for _, tr := range s.trustees { // the record lists trustees by account id
		if a.Emergency.Trustees[rels[0].Index-1].Account == acct(tr) {
			trustee = tr
		}
	}
	only := &emFail{EmergencyTransport: t1.em(), releases: func(l []sync.EmergencyRelease) []sync.EmergencyRelease {
		return []sync.EmergencyRelease{l[0]}
	}}
	fresh := w.device(t1.d, &forging{Transport: t1.tr, account: acct(trustee), log: forgedLog(t, acct(trustee))}, sync.JoinedGenesis)
	verifyContact(t, fresh, s.owner)
	_, err = fresh.e.CombineEmergency(w.ctx, t1.d, only, id)
	want(t, err, emergency.ErrShares)
	if errors.Is(err, sync.ErrPeerLog) {
		t.Fatalf("a forged log passes for a failed fetch: %v", err)
	}
	sp1 := t1.withSpy()
	sp1.getLog = func(l logs.LogID, _ uint64) error {
		if l.ID == acct(trustee) {
			return errBoom
		}
		return nil
	}
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, only, id)
	want(t, err, emergency.ErrShares)
	want(t, err, sync.ErrPeerLog) // and says that a release was not tried
	want(t, err, errBoom)
}

// TestEmergencyMutationGuards: inputs that only the targeted checks catch (docs/engineering.md 9). The requester is
// the trustee at index 1, so that the two releases have an index below n and the index n.
func TestEmergencyMutationGuards(t *testing.T) {
	s := newEmWorld(t, "t1", "t2", "t3")
	w := s.w
	s.setup(t, 2)
	a, _ := s.owner.d.Log().ActiveEmergency()
	byIndex := map[uint64]*dev{}
	for i, ref := range a.Emergency.Trustees {
		for _, tr := range s.trustees {
			if acct(tr) == ref.Account {
				byIndex[uint64(i+1)] = tr
			}
		}
	}
	req, r2, r3 := byIndex[1], byIndex[2], byIndex[3]
	id, err := req.e.RequestEmergency(w.ctx, req.d, req.em(), acct(s.owner))
	ok(t, err)
	for _, x := range []*dev{r2, r3} {
		v, err := x.e.EmergencyRequests(w.ctx, x.em())
		ok(t, err)
		if v.Requests[0].Request == nil || v.Requests[0].ReleaseAt != v.Requests[0].Seen+emWait {
			t.Fatalf("view %+v", v.Requests[0])
		}
	}
	w.clock += emWait
	for _, x := range []*dev{r2, r3} {
		ok(t, approve(w.ctx, x.e, x.d, x.em(), id))
	}
	rels, err := req.em().ListEmergencyReleases(w.ctx, id)
	ok(t, err)
	pick := func(f func([]sync.EmergencyRelease) []sync.EmergencyRelease) *emFail {
		return &emFail{EmergencyTransport: req.em(), releases: f}
	}
	// one release with an index below n, one with the index n: each alone completes the combination
	for _, want := range []uint64{2, 3} {
		only := pick(func(l []sync.EmergencyRelease) []sync.EmergencyRelease {
			for _, r := range l {
				if r.Index == want {
					return []sync.EmergencyRelease{r}
				}
			}
			return nil
		})
		act, err := req.e.CombineEmergency(w.ctx, req.d, only, id)
		ok(t, err)
		act.Secret.Wipe()
	}
	// invalid releases before a valid one are skipped, not combined: index 0, beyond n, the requester's own index,
	// another trustee's envelope under an index, a release whose sender's log fails or is forged
	valid := rels[1]
	junk := pick(func([]sync.EmergencyRelease) []sync.EmergencyRelease {
		e := rels[0].Envelope
		return []sync.EmergencyRelease{{Index: 0, Envelope: e}, {Index: 4, Envelope: e}, {Index: 1, Envelope: e},
			{Index: valid.Index, Envelope: e}, rels[0], valid}
	})
	other := byIndex[rels[0].Index]
	fresh := w.device(req.d, &forging{Transport: req.tr, account: acct(other), log: forgedLog(t, acct(other))}, sync.JoinedGenesis)
	verifyContact(t, fresh, s.owner)
	act, err := fresh.e.CombineEmergency(w.ctx, req.d, junk, id)
	ok(t, err)
	act.Secret.Wipe()
	sp := req.withSpy()
	sp.getLog = func(l logs.LogID, _ uint64) error {
		if l.ID == acct(other) {
			return errBoom
		}
		return nil
	}
	act, err = req.e.CombineEmergency(w.ctx, req.d, pick(func([]sync.EmergencyRelease) []sync.EmergencyRelease {
		return []sync.EmergencyRelease{rels[0], valid}
	}), id)
	ok(t, err)
	act.Secret.Wipe()
	req.reopen()
	// the server forges the other trustee's log with its own identity and seals that trustee's genuine share (known
	// here) to the requester under the trustee's index: refused, the record lists another genesis kid
	flog, fkeys := forgedLogWith(t, acct(other))
	ol, err := req.e.PeerLog(w.ctx, acct(s.owner))
	ok(t, err)
	oshares, err := other.em().ListEmergencyShares(w.ctx, logs.ID{})
	ok(t, err)
	share, err := emergency.OpenShare([]*crypto.AuthorityKeys{other.d.Identity()}, ol, s.auth, other.d.Log().Ref(),
		oshares.Shares[0].Envelope)
	ok(t, err)
	wire, err := req.em().ListEmergencyRequests(w.ctx)
	ok(t, err)
	parsed, err := emergency.ParseRequest(wire.Requests[0].Request)
	ok(t, err)
	forgedRel := emergency.SealRelease(fkeys, parsed, share, req.d.Identity().Bundle())
	fresh2 := w.device(req.d, &forging{Transport: req.tr, account: acct(other), log: flog}, sync.JoinedGenesis)
	verifyContact(t, fresh2, s.owner)
	_, err = fresh2.e.CombineEmergency(w.ctx, req.d, pick(func([]sync.EmergencyRelease) []sync.EmergencyRelease {
		return []sync.EmergencyRelease{{Index: share.Index, Envelope: forgedRel}}
	}), id)
	want(t, err, emergency.ErrShares)
	// the owner's view of a request for an owner the holder has not pinned names the missing pin
	stranger := w.create("stranger")
	unknown := &emFail{EmergencyTransport: r2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		l[0].Owner = acct(stranger)
		return l
	}}
	v, err := r2.e.EmergencyRequests(w.ctx, unknown)
	ok(t, err)
	want(t, v.Requests[0].Err, sync.ErrTrustee)
	// the requester's own request is not found among the others' and vice versa
	want(t, approve(w.ctx, req.e, req.d, req.em(), id), sync.ErrNotFound)
	_, err = r2.e.CombineEmergency(w.ctx, r2.d, r2.em(), id)
	want(t, err, sync.ErrNotFound)
}

// TestEmergencyRotation (EA-24, EA-30): a request signed by an identity its requester has since superseded is
// refused by the owner and the trustees (the requester's own client keeps it); a new request at the new position
// works; releases still combine after the trustee and the requester rotated between release and combination.
func TestEmergencyRotation(t *testing.T) {
	s := newEmWorld(t, "t1", "t2", "t3")
	w := s.w
	s.setup(t, 2)
	t1, t2, t3 := s.trustees[0], s.trustees[1], s.trustees[2]
	old := s.request(t, 0)
	rotate(t, t1)
	for _, x := range []*dev{s.owner, t2} {
		v, err := x.e.EmergencyRequests(w.ctx, x.em())
		ok(t, err)
		want(t, v.Requests[0].Err, emergency.ErrSuperseded)
	}
	v, err := t1.e.EmergencyRequests(w.ctx, t1.em())
	ok(t, err)
	if v.Requests[0].Err != nil || !v.Requests[0].Mine {
		t.Fatalf("own view %+v", v.Requests[0])
	}
	id := s.request(t, 0)
	for _, x := range []*dev{t2, t3} {
		_, err := x.e.EmergencyRequests(w.ctx, x.em())
		ok(t, err)
	}
	w.clock += emWait
	want(t, approve(w.ctx, t2.e, t2.d, t2.em(), old), emergency.ErrSuperseded)
	ok(t, approve(w.ctx, t2.e, t2.d, t2.em(), id))
	// t2 and t1 rotate after the release
	rotate(t, t2)
	rotate(t, t1)
	act, err := t1.e.CombineEmergency(w.ctx, t1.d, t1.em(), id)
	ok(t, err)
	act.Secret.Wipe()
	// the identity wraps cannot be fetched: listing the shares and combining fail
	sp := t1.withSpy()
	sp.getEnvs = func([]byte) error { return errBoom }
	_, err = t1.e.CombineEmergency(w.ctx, t1.d, t1.em(), id)
	want(t, err, errBoom)
	_, err = t1.e.EmergencyShares(w.ctx, t1.d, t1.em())
	want(t, err, errBoom)
}

// TestSeeEmergencyNoAliasing: a failed save leaves the in-memory records unchanged, also when the new record is
// inserted in front of others into a list with spare capacity.
func TestSeeEmergencyNoAliasing(t *testing.T) {
	w := newWorld(t)
	x := w.create("trustee")
	e, err := x.open(func(c *sync.Config) { c.Store = &countingStore{Store: x.store, n: 3} })
	ok(t, err)
	for _, b := range []byte{0x30, 0x40, 0x50} {
		_, err := e.SeeEmergency(w.ctx, logs.Hash{b}, logs.ID{1}, logs.ID{2})
		ok(t, err)
	}
	_, err = e.SeeEmergency(w.ctx, logs.Hash{0x10}, logs.ID{1}, logs.ID{2})
	want(t, err, errBoom)
	for _, b := range []byte{0x30, 0x40, 0x50} {
		if _, found := e.Emergency(logs.Hash{b}); !found {
			t.Fatalf("record %#x lost", b)
		}
	}
	if _, found := e.Emergency(logs.Hash{0x10}); found {
		t.Fatal("unsaved record visible")
	}
}

// cutEmergency marks every listing incomplete.
type cutEmergency struct{ sync.EmergencyTransport }

func (c cutEmergency) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	l, err := c.EmergencyTransport.ListEmergencyRequests(ctx)
	l.OwnTruncated = true
	return l, err
}

func (c cutEmergency) ListEmergencyShares(ctx context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	l, err := c.EmergencyTransport.ListEmergencyShares(ctx, owner)
	l.Truncated = owner == (logs.ID{})
	return l, err
}

// TestRule_EA32_IncompleteListing: the marks of an incomplete listing reach the caller with what was listed; the
// holder's share is asked for by its owner, so that a long list of others does not hide it.
func TestRule_EA32_IncompleteListing(t *testing.T) {
	s := newEmWorld(t, "t1", "t2", "t3")
	w := s.w
	s.setup(t, 2)
	id := s.request(t, 0)
	t2 := s.trustees[1]
	v, err := t2.e.EmergencyRequests(w.ctx, cutEmergency{t2.em()})
	ok(t, err)
	if len(v.Requests) != 1 || !v.OwnTruncated || v.Truncated {
		t.Fatalf("views %+v", v)
	}
	sh, err := t2.e.EmergencyShares(w.ctx, t2.d, cutEmergency{t2.em()})
	ok(t, err)
	if len(sh.Shares) != 1 || !sh.Truncated {
		t.Fatalf("shares %+v", sh)
	}
	w.clock += emWait
	crowded := &emFail{EmergencyTransport: byOwner{t2.em()}}
	ok(t, approve(w.ctx, t2.e, t2.d, crowded, id))
}

// byOwner lists no share unless one owner's is asked for (the holder's own ones are beyond the pages it reads).
type byOwner struct{ sync.EmergencyTransport }

func (b byOwner) ListEmergencyShares(ctx context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	if owner == (logs.ID{}) {
		return sync.EmergencyShareList{Truncated: true}, nil
	}
	return b.EmergencyTransport.ListEmergencyShares(ctx, owner)
}

// TestRule_EA17_ShownRequest: a trustee releases for the request it was shown. The server can neither name another
// requester for it nor put another genuine request under its id.
func TestRule_EA17_ShownRequest(t *testing.T) {
	s := newEmWorld(t, "t1", "t2", "t3")
	w, t1, t2 := s.w, s.trustees[0], s.trustees[1]
	s.setup(t, 2)
	kim, other := s.request(t, 0), s.request(t, 2)
	v, err := t2.e.EmergencyRequests(w.ctx, t2.em())
	ok(t, err)
	i := slices.IndexFunc(v.Requests, func(r sync.EmergencyRequestView) bool { return r.Server.ID == kim })
	shown := v.Requests[i].Request.Hash()
	w.clock += emWait
	swapped := &emFail{EmergencyTransport: t2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		r := l[slices.IndexFunc(l, func(r sync.EmergencyRequest) bool { return r.ID == other })]
		r.ID = kim
		return []sync.EmergencyRequest{r}
	}}
	want(t, t2.e.ApproveEmergency(w.ctx, t2.d, swapped, kim, shown), emergency.ErrRequest)
	named := &emFail{EmergencyTransport: t2.em(), requests: func(l []sync.EmergencyRequest) []sync.EmergencyRequest {
		r := l[slices.IndexFunc(l, func(r sync.EmergencyRequest) bool { return r.ID == other })]
		r.Requester = acct(t1)
		return []sync.EmergencyRequest{r}
	}}
	v, err = t2.e.EmergencyRequests(w.ctx, named)
	ok(t, err)
	want(t, v.Requests[0].Err, emergency.ErrRequest)
	want(t, t2.e.ApproveEmergency(w.ctx, t2.d, t2.em(), kim, logs.Hash{}), emergency.ErrRequest)
	ok(t, t2.e.ApproveEmergency(w.ctx, t2.d, t2.em(), kim, shown))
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
