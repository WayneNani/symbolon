package machine_test

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestInitOpenAndFetch(t *testing.T) {
	w := newWorld(t)
	item := logs.NewID()
	w.write(item, apiKey("PAYMENT_API_KEY", "s3cr3t"))
	st := newStore()
	m := w.initMachine(st)
	if s := m.State(); s.TTL != machine.DefaultTTL || *s.Trust.Account != w.admin.Log().Ref() {
		t.Fatalf("state after init: ttl %d", s.TTL)
	}
	if m.Identity().String() != crypto.Redacted {
		t.Fatal("identity must print redacted")
	}
	w.approve(m, "prod")

	m2, err := machine.Open(st, platform, w.now)
	ok(t, err)
	if m2.Identity().ID() != m.Identity().ID() || m2.Identity().Fingerprint() != m.Identity().Fingerprint() {
		t.Fatal("reopened machine has another identity")
	}
	r, err := m2.Secrets(w.ctx, w.session(m2), "prod")
	ok(t, err)
	if r.Offline || len(r.Entry.Secrets) != 1 {
		t.Fatalf("live fetch: offline %v, %d secrets", r.Offline, len(r.Entry.Secrets))
	}
	s, found := r.Entry.Lookup("PAYMENT_API_KEY")
	if !found {
		t.Fatal("secret missing")
	}
	if v, _ := s.Value(); v != "s3cr3t" {
		t.Fatal("wrong value")
	}
	if _, found := r.Entry.Lookup("OTHER"); found {
		t.Fatal("unexpected secret")
	}

	// A second fetch after an update, from a third process.
	w.write(item, apiKey("PAYMENT_API_KEY", "rotated"))
	w.write(logs.NewID(), &items.Plain{Type: items.TypeTombstone})
	m3, err := machine.Open(st, platform, w.now)
	ok(t, err)
	r, err = m3.Secrets(w.ctx, w.session(m3), "prod")
	ok(t, err)
	s, _ = r.Entry.Lookup("PAYMENT_API_KEY")
	if v, _ := s.Value(); v != "rotated" || len(r.Entry.Secrets) != 1 {
		t.Fatal("update not seen or tombstone interpreted")
	}
	ms := m3.State()
	if len(ms.Heads) != 1 || len(ms.Cache) != 1 || len(ms.Logs.Vaults) != 1 || len(ms.Logs.Accounts) != 1 {
		t.Fatal("state not updated")
	}
}

func TestEmptyVault(t *testing.T) {
	w := newWorld(t)
	m := w.initMachine(newStore())
	w.approve(m, "prod")
	r, err := m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	if len(r.Entry.Secrets) != 0 || r.Entry.Head != (logs.Hash{}) {
		t.Fatal("empty vault has secrets")
	}
	// A second fetch of a still empty vault passes MS-4 (zero head on both sides).
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
}

func TestCacheTTL(t *testing.T) {
	w := newWorld(t)
	w.write(logs.NewID(), apiKey("DB_PASSWORD", "pw"))
	m := w.initMachine(newStore())
	w.approve(m, "prod")
	_, err := m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)

	w.clock += machine.DefaultTTL - 1
	r, err := m.Secrets(w.ctx, down, "prod")
	ok(t, err)
	if !r.Offline || len(r.Entry.Secrets) != 1 {
		t.Fatal("cache not used while the server is unreachable")
	}
	w.clock++
	_, err = m.Secrets(w.ctx, down, "prod")
	want(t, err, machine.ErrExpired)

	// A configured TTL applies to entries written afterwards.
	ok(t, m.SetTTL(60))
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	w.clock += 59
	_, err = m.Secrets(w.ctx, down, "prod")
	ok(t, err)
	w.clock++
	_, err = m.Secrets(w.ctx, down, "prod")
	want(t, err, machine.ErrExpired)
	want(t, m.SetTTL(machine.MaxTTL+1), machine.ErrTTL)
}

func TestSecretsFailClosed(t *testing.T) {
	w := newWorld(t)
	w.write(logs.NewID(), apiKey("K", "v"))
	st := newStore()
	m := w.initMachine(st)
	w.approve(m, "prod")

	_, err := m.Secrets(w.ctx, w.session(m), "other")
	want(t, err, machine.ErrUnknownVault)
	_, err = m.Secrets(w.ctx, down, "prod")
	want(t, err, machine.ErrNoCache)

	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	// A server that answers with garbage is an attack, not an outage: no fallback to the cache.
	bad := hook{Transport: w.session(m), getLog: func(logs.LogID, uint64) ([][]byte, error) {
		return [][]byte{{0xff}}, nil
	}}
	_, err = m.Secrets(w.ctx, bad, "prod")
	if err == nil {
		t.Fatal("garbage accepted")
	}
	// Withheld blobs fail as well.
	w.write(logs.NewID(), apiKey("K2", "v"))
	withheld := hook{Transport: w.session(m), getBlobs: func() ([]sync.BlobData, error) { return nil, nil }}
	_, err = m.Secrets(w.ctx, withheld, "prod")
	want(t, err, sync.ErrMissing)

	// The cache file cannot be read: the error is returned.
	st.failLoad["cache-"+hexID(w.vault)] = errDisk
	_, err = m.Secrets(w.ctx, down, "prod")
	want(t, err, errDisk)
	delete(st.failLoad, "cache-"+hexID(w.vault))
	// A corrupt cache file fails closed.
	ok(t, st.MemStore.Save("cache-"+hexID(w.vault), []byte{0xa0}))
	_, err = m.Secrets(w.ctx, down, "prod")
	want(t, err, machine.ErrState)
}

func TestFetchFailures(t *testing.T) {
	t.Run("engine state corrupt", func(t *testing.T) {
		w := newWorld(t)
		st := newStore()
		m := w.initMachine(st)
		w.approve(m, "prod")
		ok(t, st.MemStore.Save(sync.StateFile, []byte{0xa0}))
		_, err := m.Secrets(w.ctx, w.session(m), "prod")
		want(t, err, sync.ErrState)
	})
	t.Run("vault log refused", func(t *testing.T) {
		w := newWorld(t)
		m := w.initMachine(newStore())
		w.approve(m, "prod")
		w.srv.SetRole(w.vault, m.Identity().ID(), "")
		_, err := m.Secrets(w.ctx, w.session(m), "prod")
		want(t, err, sync.ErrForbidden)
	})
	t.Run("vault of another owner", func(t *testing.T) {
		w := newWorld(t)
		m := w.initMachine(newStore())
		d, e := w.account("mallory")
		v, _ := w.secretsVault(d, e)
		ok(t, m.Accept(w.grant(m, "foreign", d, e, v)))
		_, err := m.Secrets(w.ctx, w.session(m), "foreign")
		want(t, err, machine.ErrTrust)
	})
	t.Run("envelope does not open", func(t *testing.T) {
		w := newWorld(t)
		m := w.initMachine(newStore())
		g := w.approve(m, "prod")
		g.Envelope = bytes.Clone(g.Envelope)
		g.Envelope[len(g.Envelope)-1] ^= 1
		ok(t, m.Accept(g))
		_, err := m.Secrets(w.ctx, w.session(m), "prod")
		want(t, err, logs.ErrEnvelope)
	})
	t.Run("account log refused", func(t *testing.T) {
		w := newWorld(t)
		m := w.initMachine(newStore())
		w.approve(m, "prod")
		tr := hook{Transport: w.session(m), getLog: func(id logs.LogID, _ uint64) ([][]byte, error) {
			return nil, sync.ErrForbidden
		}}
		_, err := m.Secrets(w.ctx, tr, "prod")
		want(t, err, sync.ErrForbidden)
	})
	t.Run("cache not writable", func(t *testing.T) {
		w := newWorld(t)
		st := newStore()
		m := w.initMachine(st)
		w.approve(m, "prod")
		st.failSave["cache-"+hexID(w.vault)] = errDisk
		_, err := m.Secrets(w.ctx, w.session(m), "prod")
		want(t, err, errDisk)
	})
	t.Run("state not writable", func(t *testing.T) {
		w := newWorld(t)
		st := newStore()
		m := w.initMachine(st)
		w.approve(m, "prod")
		st.failSave["machine-state"] = errDisk
		_, err := m.Secrets(w.ctx, w.session(m), "prod")
		want(t, err, errDisk)
	})
}

// TestRollbackAfterLostEngineState: the engine state is lost, the machine state is not; a server that serves the
// vault as it was before the last fetch is caught by MS-4.
func TestRollbackAfterLostEngineState(t *testing.T) {
	w := newWorld(t)
	w.write(logs.NewID(), apiKey("A", "1"))
	st := newStore()
	m := w.initMachine(st)
	w.approve(m, "prod")
	before := w.srv.Writes()
	w.write(logs.NewID(), apiKey("B", "2"))
	_, err := m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	st.forgot[sync.StateFile] = true
	_, err = m.Secrets(w.ctx, w.srv.Session(m.Identity().ID()).AsOf(before), "prod")
	want(t, err, sync.ErrRollback)
}

// TestDialed (MS-3): only a dial that did not reach the server leads to the cache; its error stays visible where
// there is none. Any other error is returned, and a session is passed on.
func TestDialed(t *testing.T) {
	_, err := down.GetLog(t.Context(), logs.LogID{}, 0)
	want(t, err, errDial)
	if got, err := machine.Dialed(headsUntil{}, nil); err != nil || got == nil {
		t.Fatal(got, err)
	}
	got, err := machine.Dialed(nil, errDisk)
	want(t, err, errDisk)
	if got != nil {
		t.Fatal(got)
	}
}

func TestInitFailures(t *testing.T) {
	w := newWorld(t)
	base := func() machine.InitParams { return w.params(newStore()) }
	cases := []struct {
		name   string
		mod    func(*machine.InitParams)
		target error
	}{
		{"bad fingerprint", func(p *machine.InitParams) { p.Trust = "nope" }, machine.ErrFingerprint},
		{"server not NFC", func(p *machine.InitParams) { p.Server = "é" }, machine.ErrInvalid},
		{"ttl too long", func(p *machine.InitParams) { p.TTL = machine.MaxTTL + 1 }, machine.ErrTTL},
		{"short platform secret", func(p *machine.InitParams) { p.Platform = p.Platform[:31] }, machine.ErrInvalid},
		{"dial fails", func(p *machine.InitParams) {
			p.Dial = func(*machine.Identity) (sync.Transport, error) { return nil, errDisk }
		}, errDisk},
		{"unreachable", func(p *machine.InitParams) {
			p.Dial = func(*machine.Identity) (sync.Transport, error) { return down, nil }
		}, machine.ErrUnreachable},
		{"garbage log", func(p *machine.InitParams) {
			p.Dial = func(*machine.Identity) (sync.Transport, error) {
				return hook{getLog: func(logs.LogID, uint64) ([][]byte, error) { return [][]byte{{0xff}}, nil }}, nil
			}
		}, logs.ErrMalformed},
		{"log without genesis", func(p *machine.InitParams) {
			raw := w.srv.Log(logs.LogID{Kind: logs.KindAccount, ID: w.admin.Log().Account()})
			p.Dial = func(*machine.Identity) (sync.Transport, error) {
				return hook{getLog: func(logs.LogID, uint64) ([][]byte, error) { return [][]byte{raw[0], raw[0]}, nil }}, nil
			}
		}, nil},
		{"unknown account", func(p *machine.InitParams) { p.Account = logs.NewID() }, sync.ErrNotFound},
		{"other fingerprint", func(p *machine.InitParams) {
			p.Trust = crypto.Fingerprint(crypto.Kid{1})
		}, machine.ErrTrust},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := base()
			c.mod(&p)
			_, err := machine.Init(w.ctx, p)
			if err == nil {
				t.Fatal("accepted")
			}
			if c.target != nil {
				want(t, err, c.target)
			}
			if found, _ := machine.Exists(p.Store); found {
				t.Fatal("a failed init stored an identity")
			}
		})
	}
	t.Run("identity not writable", func(t *testing.T) {
		st := newStore()
		st.failSave["machine-identity"] = errDisk
		_, err := machine.Init(w.ctx, w.params(st))
		want(t, err, errDisk)
	})
	t.Run("state not writable", func(t *testing.T) {
		st := newStore()
		st.failSave["machine-state"] = errDisk
		_, err := machine.Init(w.ctx, w.params(st))
		want(t, err, errDisk)
	})
	t.Run("explicit ttl", func(t *testing.T) {
		p := base()
		p.TTL = 3600
		m, err := machine.Init(w.ctx, p)
		ok(t, err)
		if m.State().TTL != 3600 {
			t.Fatal("ttl not kept")
		}
	})
}

func TestExistsAndOpen(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	found, err := machine.Exists(st)
	ok(t, err)
	if found {
		t.Fatal("empty store has a machine")
	}
	_, err = machine.Open(st, platform, w.now)
	want(t, err, sync.ErrNotFound)
	w.initMachine(st)
	found, err = machine.Exists(st)
	ok(t, err)
	if !found {
		t.Fatal("machine not found")
	}
	st.failLoad["machine-identity"] = errDisk
	_, err = machine.Exists(st)
	want(t, err, errDisk)
	delete(st.failLoad, "machine-identity")

	_, err = machine.Open(st, append(crypto.Secret{}, bytes.Repeat([]byte{0x25}, 32)...), w.now)
	want(t, err, machine.ErrState)
	_, err = machine.Open(st, platform[:31], w.now)
	want(t, err, machine.ErrInvalid)

	st.failLoad["machine-state"] = errDisk
	_, err = machine.Open(st, platform, w.now)
	want(t, err, errDisk)
	delete(st.failLoad, "machine-state")
	ok(t, st.MemStore.Save("machine-state", []byte{0xa0}))
	_, err = machine.Open(st, platform, w.now)
	want(t, err, machine.ErrState)

	ok(t, st.MemStore.Save("machine-identity", []byte{0xa0}))
	_, err = machine.Open(st, platform, w.now)
	want(t, err, machine.ErrState)
}

func TestRequestAcceptAndTTL(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	m := w.initMachine(st)
	_, err := m.Request("bad name")
	want(t, err, machine.ErrInvalid)
	r, err := m.Request("web-01")
	ok(t, err)
	if r.Fingerprint() != m.Identity().Fingerprint() {
		t.Fatal("request fingerprint")
	}
	want(t, m.Accept(&machine.Grant{Name: "", Vault: logs.NewID(), Envelope: []byte{1}}), machine.ErrInvalid)
	want(t, m.Accept(&machine.Grant{Name: "prod", Vault: logs.NewID()}), machine.ErrInvalid)
	g1 := &machine.Grant{Name: "prod", Vault: logs.NewID(), Envelope: []byte{1}}
	ok(t, m.Accept(g1))
	ok(t, m.Accept(&machine.Grant{Name: "dev", Vault: logs.NewID(), Envelope: []byte{1}}))
	ok(t, m.Accept(&machine.Grant{Name: "prod", Vault: g1.Vault, Envelope: []byte{2}}))
	want(t, m.Accept(&machine.Grant{Name: "prod", Vault: logs.NewID(), Envelope: []byte{1}}), machine.ErrInvalid)
	if n := len(m.State().Grants); n != 2 {
		t.Fatalf("%d grants", n)
	}
	want(t, m.SetTTL(0), machine.ErrTTL)
	st.failSave["machine-state"] = errDisk
	want(t, m.SetTTL(10), errDisk)
}

func hexID(id logs.ID) string { return id.String() }

// TestPrepareAndAcceptFrom (05 §10 steps 1, 3, 4; MS-5): a prepared identity is stored only by Init; AcceptFrom
// takes the envelope the server delivered for the machine, checks it against the vault-log entry it names (a
// wrong position, a missing position, an envelope that does not open are skipped), stores the grant and fetches
// the vault once.
func TestPrepareAndAcceptFrom(t *testing.T) {
	w := newWorld(t)
	w.write(logs.NewID(), apiKey("KEY", "v1"))
	_, err := machine.Prepare(crypto.Secret{1})
	want(t, err, machine.ErrInvalid)
	prep, err := machine.Prepare(platform)
	ok(t, err)
	req, err := prep.Request("web-01")
	ok(t, err)
	if req.Machine != prep.Identity().ID() {
		t.Fatal("request names another machine")
	}
	_, err = prep.Request("bad name")
	want(t, err, machine.ErrInvalid)
	st := newStore()
	if exists, _ := machine.Exists(st); exists {
		t.Fatal("prepared identity stored")
	}
	p := w.params(st)
	p.Prepared = prep
	m, err := machine.Init(w.ctx, p)
	ok(t, err)
	if m.Identity().ID() != prep.Identity().ID() {
		t.Fatal("Init did not take the prepared identity")
	}

	g := w.grant(m, "prod", w.admin, w.e, w.vault)
	vl := w.e.VaultLog(w.vault)
	seq, _ := vl.Find(g.Entry)
	wrong, past := seq-1, seq+5
	envs := []sync.Envelope{
		{Payload: g.Envelope},                 // no position
		{Payload: g.Envelope, LogSeq: &past},  // no entry there
		{Payload: g.Envelope, LogSeq: &wrong}, // the genesis: not a grant for the machine
		{Payload: []byte{0xa0}, LogSeq: &seq}, // does not open
		{Payload: g.Envelope, LogSeq: &seq},   // the real one
	}
	tr := w.session(m)
	_, err = m.AcceptFrom(w.ctx, tr, "bad name", w.vault, envs)
	want(t, err, machine.ErrInvalid)
	_, err = m.AcceptFrom(w.ctx, tr, "prod", w.vault, nil)
	want(t, err, machine.ErrUnknownVault)
	_, err = m.AcceptFrom(w.ctx, tr, "prod", w.vault, envs[:4])
	want(t, err, logs.ErrEnvelope)
	_, err = m.AcceptFrom(w.ctx, hook{Transport: tr, getLog: func(logs.LogID, uint64) ([][]byte, error) {
		return nil, errDisk
	}}, "prod", w.vault, envs)
	want(t, err, errDisk)
	r, err := m.AcceptFrom(w.ctx, tr, "prod", w.vault, envs)
	ok(t, err)
	if len(r.Entry.Secrets) != 1 || r.Offline {
		t.Fatalf("result %+v", r)
	}
	got := m.State().Grants
	if len(got) != 1 || got[0].Entry != g.Entry || got[0].Name != "prod" {
		t.Fatalf("grants %+v", got)
	}
	// A grant name already used for another vault is refused.
	other, _ := w.secretsVault(w.admin, w.e)
	g2 := w.grant(m, "prod", w.admin, w.e, other)
	seq2, _ := w.e.VaultLog(other).Find(g2.Entry)
	_, err = m.AcceptFrom(w.ctx, tr, "prod", other, []sync.Envelope{{Payload: g2.Envelope, LogSeq: &seq2}})
	want(t, err, machine.ErrInvalid)
}

func TestOwner(t *testing.T) { // spec/23 AG-7, AG-12
	w := newWorld(t)
	m := w.initMachine(newStore())
	l, err := m.Owner(w.ctx, w.session(m))
	ok(t, err)
	if l.Ref() != w.admin.Log().Ref() || l.Epoch().Identity.Kid() != w.admin.Log().Epoch().Identity.Kid() {
		t.Fatal("owner log")
	}
	if _, err := m.Owner(w.ctx, down); err == nil {
		t.Fatal("unreachable server accepted")
	}
}
