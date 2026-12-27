package machine

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
)

// Machine is a machine client: its identity, state key and persistent state in a sync.Store. A Machine is not safe
// for concurrent use.
type Machine struct {
	store sync.Store
	file  *sync.Guarded // the stored form of st
	now   func() uint64
	id    *Identity
	key   crypto.Secret
	st    *State
}

// InitParams are the parameters of Init (05 §10 step 1).
type InitParams struct {
	Store    sync.Store
	Platform crypto.Secret // platform secret from which KEK_machine is derived (02 §7), at least 32 bytes
	Server   string        // server origin
	Account  logs.ID       // the vault owner's account id
	Trust    string        // fingerprint of the owner's genesis kid, as typed (MS-1)
	TTL      uint64        // cache TTL in seconds (MS-3); 0 means DefaultTTL
	Now      func() uint64
	// Prepared is an identity created before (Prepare), for example to send its request to the admin and wait for
	// the approval before Init; nil means a fresh identity from Platform.
	Prepared *Prepared
	// Dial returns a transport for the new machine identity (the machine's session).
	Dial func(*Identity) (sync.Transport, error)
}

// Prepared is a machine identity that is not stored yet (MK-1): the machine sends its request (Request) to the
// owner's admin and only after the approval runs Init, which stores it.
type Prepared struct {
	id  *Identity
	key crypto.Secret
	loc *local
}

// Prepare creates a machine id, its keys and its state key, wrapped under KEK_machine (02 §7), without storing
// anything.
func Prepare(platform crypto.Secret) (*Prepared, error) {
	id, sk, loc, err := newIdentity(platform)
	if err != nil {
		return nil, err
	}
	return &Prepared{id: id, key: sk, loc: loc}, nil
}

// Identity returns the prepared machine identity.
func (p *Prepared) Identity() *Identity { return p.id }

// Request returns the request the admin approves (05 §10 steps 1–2) under a local machine name.
func (p *Prepared) Request(name string) (*Request, error) { return request(p.id, name) }

// Init creates a machine (MK-1): it generates the identity and the state key (or takes a Prepared one), fetches the
// owner's account log, validates it from genesis and pins the full AccountRef whose genesis-kid fingerprint matches
// the typed trust anchor (MS-1, 05 §10). Nothing is stored unless every check passes.
func Init(ctx context.Context, p InitParams) (*Machine, error) {
	if _, err := NormalizeFingerprint(p.Trust); err != nil {
		return nil, err
	}
	if text.CheckNFC(p.Server) != nil {
		return nil, ErrInvalid
	}
	ttl := p.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if err := CheckTTL(ttl); err != nil {
		return nil, err
	}
	prep := p.Prepared
	if prep == nil {
		var err error
		if prep, err = Prepare(p.Platform); err != nil {
			return nil, err
		}
	}
	id, sk, loc := prep.id, prep.key, prep.loc
	t, err := p.Dial(id)
	if err != nil {
		return nil, err
	}
	l, err := fetchAccount(ctx, t, p.Account)
	if err != nil {
		return nil, err
	}
	if err := MatchFingerprint(p.Trust, l.GenesisKid()); err != nil {
		return nil, err
	}
	ref := l.Ref()
	st := &State{V: formatVersion, Holder: id.id, Server: p.Server, Trust: Trust{Account: &ref}, MinVersion: logs.BaseVersion,
		Logs:  StateLogs{Accounts: []sync.LogHWM{}, Orgs: []sync.LogHWM{}, Vaults: []sync.LogHWM{}},
		Heads: []sync.HeadRef{}, Cache: []CacheRef{}, Grants: []Grant{}, TTL: ttl}
	m := &Machine{store: p.Store, file: sync.NewGuarded(p.Store, fileState), now: p.Now, id: id, key: sk, st: st}
	_, _ = m.file.Load() // a state left by an Init that did not end is replaced; an error returns with the save
	if err := p.Store.Save(fileLocal, encodeLocal(loc)); err != nil {
		return nil, err
	}
	if err := m.save(st); err != nil {
		return nil, err
	}
	return m, nil
}

// fetchAccount fetches and validates an account log from genesis.
func fetchAccount(ctx context.Context, t sync.Transport, account logs.ID) (*logs.AccountLog, error) {
	raw, err := t.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: account}, 0)
	if err != nil {
		return nil, err
	}
	entries, err := logs.DecodeEntries(raw)
	if err != nil {
		return nil, err
	}
	l, err := logs.ReplayAccount(account, entries)
	if err != nil {
		return nil, err
	}
	if l.Len() == 0 {
		return nil, ErrTrust
	}
	return l, nil
}

// Exists reports whether the store holds a machine identity.
func Exists(store sync.Store) (bool, error) {
	_, err := store.Load(fileLocal)
	if errors.Is(err, sync.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Open loads the machine from its store: the identity file, the unwrapped seed and state key, and the state.
// Failures of stored files are ErrState.
func Open(store sync.Store, platform crypto.Secret, now func() uint64) (*Machine, error) {
	b, err := store.Load(fileLocal)
	if err != nil {
		return nil, err
	}
	id, sk, err := openIdentity(platform, b)
	if err != nil {
		return nil, err
	}
	m := &Machine{store: store, file: sync.NewGuarded(store, fileState), now: now, id: id, key: sk}
	if m.st, err = m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

// load reads the stored state.
func (m *Machine) load() (*State, error) {
	raw, err := m.file.Load()
	if err != nil {
		return nil, err
	}
	return openState(m.key, m.id.id, raw)
}

// lockState is the name of the lock that one operation on the machine's directory holds, and lockWait how long
// another one waits for it: the operations of several processes (services of one host that each call
// 'symbolon read') run one after the other (07 CS-4a).
const lockState = "session"

// lockWait is a variable for the tests.
var lockWait = time.Minute

// locked runs fn under the lock of the machine's directory and on the state as it is stored now. A directory that
// takes no lock file takes no writes either (a read-only mount): fn then runs without the lock, for what the cache
// answers offline, and every write in it fails. A stored state older than the one this process holds is not used
// (sync.ErrStateChanged).
func (m *Machine) locked(ctx context.Context, fn func() error) error {
	release, err := sync.Lock(ctx, m.store, lockState, lockWait)
	switch {
	case err == nil:
		defer release()
	case errors.Is(err, sync.ErrLocked), ctx.Err() != nil:
		return err
	}
	st, err := m.load()
	if err != nil {
		return err
	}
	if st.Counter < m.st.Counter {
		return sync.ErrStateChanged
	}
	m.st = st
	return fn()
}

// encodeLocal encodes the identity file.
func encodeLocal(l *local) []byte { return must(cbor.Marshal(l)) }

// save persists st with the next write counter and makes it current (CS-4, CS-4a). It runs under the lock.
func (m *Machine) save(st *State) error {
	st.Counter = m.st.Counter + 1
	if err := m.file.Save(sealState(m.key, st)); err != nil {
		return err
	}
	m.st = st
	return nil
}

// Identity returns the machine identity.
func (m *Machine) Identity() *Identity { return m.id }

// State returns a copy of the persisted state.
func (m *Machine) State() State { return *m.st.clone() }

// Request returns the request the admin approves (05 §10 step 2) under a local machine name.
func (m *Machine) Request(name string) (*Request, error) { return request(m.id, name) }

func request(id *Identity, name string) (*Request, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return &Request{Machine: id.id, Name: name, Bundle: id.keys.Bundle()}, nil
}

// SetTTL changes the locally configured cache TTL (MS-3); it applies to cache entries written afterwards.
func (m *Machine) SetTTL(ttl uint64) error {
	if err := CheckTTL(ttl); err != nil {
		return err
	}
	return m.locked(context.Background(), func() error {
		st := m.st.clone()
		st.TTL = ttl
		return m.save(st)
	})
}

// HintKey returns the K_hint of the last decision (23 AG-28), nil before one.
func (m *Machine) HintKey() crypto.Secret { return m.st.HintKey }

// SetHintKey keeps the K_hint of a decision; an unchanged one is not written again.
func (m *Machine) SetHintKey(ctx context.Context, k crypto.Secret) error {
	if bytes.Equal(k, m.st.HintKey) {
		return nil
	}
	return m.locked(ctx, func() error {
		st := m.st.clone()
		st.HintKey = k
		return m.save(st)
	})
}

// Accept stores a grant handed over by the admin (it replaces an earlier grant for the same vault). The grant is
// not trusted: every fetch checks the grant entry and the envelope against the vault log.
func (m *Machine) Accept(g *Grant) error {
	return m.locked(context.Background(), func() error { return m.accept(g) })
}

func (m *Machine) accept(g *Grant) error {
	if err := checkGrant(g); err != nil {
		return err
	}
	for _, o := range m.st.Grants {
		if o.Name != g.Name {
			continue
		}
		if o.Vault != g.Vault {
			return ErrInvalid
		}
	}
	st := m.st.clone()
	st.Grants = upsert(st.Grants, *g, grantKey)
	return m.save(st)
}

// grant returns the grant with the given vault name.
func (m *Machine) grant(name string) (Grant, bool) {
	for _, g := range m.st.Grants {
		if g.Name == name {
			return g, true
		}
	}
	return Grant{}, false
}

// Result is the outcome of Secrets: the secrets and whether they came from the cache (server unreachable).
type Result struct {
	Entry   *Entry
	Offline bool
}

// Dialed turns the outcome of a sign-in into the transport for Secrets (MS-3). If the server could not be reached
// (ErrUnreachable), it is a transport whose first call fails with that error, so that Secrets falls back to the cache;
// every other error is returned.
func Dialed(t sync.Transport, err error) (sync.Transport, error) {
	if errors.Is(err, ErrUnreachable) {
		return down{err: err}, nil
	}
	return t, err
}

// down stands for a server that could not be dialled: Secrets calls GetLog of the owner's account log first and makes
// no other call after it fails.
type down struct {
	sync.Transport
	err error
}

func (d down) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return nil, d.err }

// Secrets returns the secrets of the vault with the given name (MS-3): it always tries the server first and
// writes the cache after a successful live fetch. Only if the live fetch fails with ErrUnreachable it falls back to
// the cache, and only while the entry has not expired by the machine's clock; otherwise it fails closed
// (ErrNoCache, ErrExpired). Any other failure (a rollback, fork, forged entry, missing blob) is returned as is and
// never falls back to the cache.
func (m *Machine) Secrets(ctx context.Context, t sync.Transport, name string) (r *Result, err error) {
	err = m.locked(ctx, func() error {
		r, err = m.secrets(ctx, t, name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (m *Machine) secrets(ctx context.Context, t sync.Transport, name string) (*Result, error) {
	g, ok := m.grant(name)
	if !ok {
		return nil, ErrUnknownVault
	}
	e, err := m.fetch(ctx, t, g)
	if err == nil {
		return &Result{Entry: e}, nil
	}
	if !errors.Is(err, ErrUnreachable) {
		return nil, err
	}
	c, err := m.cached(g.Vault)
	if err != nil {
		return nil, err
	}
	if err := c.Usable(m.now()); err != nil {
		return nil, err
	}
	return &Result{Entry: c, Offline: true}, nil
}

// cached loads the cache entry of a vault (ErrNoCache if there is none).
func (m *Machine) cached(vault logs.ID) (*Entry, error) {
	b, err := m.store.Load(cacheName(vault))
	if errors.Is(err, sync.ErrNotFound) {
		return nil, ErrNoCache
	}
	if err != nil {
		return nil, err
	}
	return openCache(m.key, m.id.id, vault, b)
}

// Owner syncs the trusted owner's account log over t (pinned genesis kid, MS-1; the persisted high-water marks
// refuse a rollback) and returns the validated copy. An agent identity (spec/23 AG-7, AG-12) takes the account
// identity of the current epoch and the device authorities from it.
func (m *Machine) Owner(ctx context.Context, t sync.Transport) (l *logs.AccountLog, err error) {
	err = m.locked(ctx, func() error {
		_, l, err = m.account(ctx, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}

// account syncs the trusted owner's account log in a sync.Engine over t.
func (m *Machine) account(ctx context.Context, t sync.Transport) (*sync.Engine, *logs.AccountLog, error) {
	trust := *m.st.Trust.Account
	rep := sync.NewLogReplica(trust.Account)
	e, err := sync.Open(sync.Config{Transport: t, Store: m.store, StateKey: m.key, Account: rep, Holder: m.id.id,
		Server: m.st.Server, Joined: sync.JoinedMachine, Status: sync.StatusConfirmed, Now: m.now})
	if err != nil {
		return nil, nil, err
	}
	if _, err := e.SyncAccount(ctx); err != nil {
		return nil, nil, err
	}
	if err := crypto.CheckPin(trust.Genesis, rep.Log().GenesisKid()); err != nil {
		return nil, nil, ErrTrust
	}
	if err := reached(m.st.Logs.Accounts, trust.Account, rep.Log()); err != nil {
		return nil, nil, err
	}
	return e, rep.Log(), nil
}

// chain is a validated log.
type chain interface {
	Entry(seq uint64) (*logs.Entry, bool)
}

// reached checks a log against the mark of the last successful fetch: a log that ends before it is a rollback, one
// with another entry there a fork. The engine's own marks catch both as well; this check also holds when the
// engine's state was lost (07 CS-23), which a machine cannot tell from a first start.
func reached(marks []sync.LogHWM, id logs.ID, l chain) error {
	old, ok := find(marks, id[:], hwmKey)
	if !ok {
		return nil
	}
	e, ok := l.Entry(old.HWM.Seq)
	if !ok {
		return sync.ErrRollback
	}
	if e.Hash() != old.HWM.Hash {
		return sync.ErrFork
	}
	return nil
}

// open syncs the trusted owner's account log (pinned genesis kid, MS-1) and a vault log (owner = trust anchor) in
// a sync.Engine over t (05 §10 step 3).
func (m *Machine) open(ctx context.Context, t sync.Transport, vault logs.ID) (*sync.Engine, *logs.VaultLog, error) {
	trust := *m.st.Trust.Account
	e, _, err := m.account(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	// The engine asks nobody here: its account is the trusted owner, so the owner's vaults count as own ones and every
	// other vault is refused (05 SH-11).
	err = e.SyncVaultLog(ctx, vault)
	if errors.Is(err, sync.ErrNotAccepted) {
		return nil, nil, ErrTrust
	}
	if err != nil {
		return nil, nil, err
	}
	vl := e.VaultLog(vault)
	if err := reached(m.st.Logs.Vaults, vault, vl); err != nil {
		return nil, nil, err
	}
	if err := checkOwner(vl.Owner(), trust); err != nil {
		return nil, nil, err
	}
	return e, vl, nil
}

// AcceptFrom accepts a vault granted to the machine under a local name (05 §10 step 4, MS-5): it syncs the owner's
// account log and the vault log, and takes the first of the envelopes the server delivered for the machine
// (GetMachineEnvelopes) that opens against the vault-log entry it names (take). Then it stores the grant (replacing
// one for the same vault) and fetches the vault once, with the keys of the other epochs (content). Without an envelope
// that opens the result is the last failure (ErrUnknownVault for none).
func (m *Machine) AcceptFrom(ctx context.Context, t sync.Transport, name string, vault logs.ID,
	envs []sync.Envelope) (r *Result, err error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	err = m.locked(ctx, func() error {
		r, err = m.acceptFrom(ctx, t, name, vault, envs)
		return err
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (m *Machine) acceptFrom(ctx context.Context, t sync.Transport, name string, vault logs.ID,
	envs []sync.Envelope) (*Result, error) {
	e, vl, err := m.open(ctx, t, vault)
	if err != nil {
		return nil, err
	}
	var last error = ErrUnknownVault
	for _, env := range envs {
		r, err := m.take(e, vl, env)
		if err != nil {
			last = err
			continue
		}
		if err := m.accept(&Grant{Name: name, Vault: vault, Entry: r.Entry, Envelope: r.Envelope}); err != nil {
			return nil, err
		}
		return m.secrets(ctx, t, name)
	}
	return nil, last
}

// fetch performs a live fetch of one vault (05 §10 step 3) through a sync.Engine over the trusted owner's account
// log: account log (pinned genesis kid), vault log (owner = trust anchor, the machine still a principal), the
// envelopes of the grant and of later rotations (VL-6, MS-7), the head chain and blobs. It checks MS-4 against the
// cached head, writes the cache entry and the state.
func (m *Machine) fetch(ctx context.Context, t sync.Transport, g Grant) (*Entry, error) {
	trust := *m.st.Trust.Account
	e, vl, err := m.open(ctx, t, g.Vault)
	if err != nil {
		return nil, err
	}
	if err := e.Keys().AddEnvelope(vl, m.id.keys, m.id.id, g.Entry, g.Envelope); err != nil {
		return nil, err
	}
	if role, _ := vl.RoleAt(m.id.id, vl.Head()); role == logs.RoleNone { // the head of a log is always usable
		return nil, ErrRevoked
	}
	list := m.stored(g.Vault)
	for _, r := range list { // one that does not open any more gives no key
		_ = e.Keys().AddEnvelope(vl, m.id.keys, m.id.id, r.Entry, r.Envelope)
	}
	head, secrets, err := m.content(ctx, t, e, vl, list)
	if err != nil {
		return nil, err
	}
	entry := &Entry{Vault: g.Vault, Head: head.Hash, Fetched: m.now(), TTL: m.st.TTL, Secrets: secrets}
	if err := m.store.Save(cacheName(g.Vault), sealCache(m.key, m.id.id, entry)); err != nil {
		return nil, err
	}
	st := m.st.clone()
	es := e.State()
	st.Logs.Accounts = upsert(st.Logs.Accounts, sync.LogHWM{ID: trust.Account, HWM: es.Logs.Account}, hwmKey)
	st.Logs.Vaults = upsert(st.Logs.Vaults, sync.LogHWM{ID: g.Vault, HWM: vl.Head()}, hwmKey)
	st.Heads = upsert(st.Heads, head, headKey)
	st.Cache = upsert(st.Cache, CacheRef{Vault: g.Vault, Head: head.Hash, Fetched: entry.Fetched, TTL: entry.TTL}, cacheKey)
	st.MinVersion = max(st.MinVersion, es.MinVersion)
	if err := m.save(st); err != nil {
		return nil, err
	}
	return entry, nil
}

// checkOwner requires the vault to be owned by the trusted account (MS-1).
func checkOwner(o logs.Owner, trust logs.AccountRef) error {
	if o.Account == nil {
		return ErrTrust
	}
	if *o.Account != trust {
		return ErrTrust
	}
	return nil
}

// collect returns the accepted head of a vault and the secrets of its items, sorted by item id, after checking the
// head against MS-4 (fresh). A vault without a head has no secrets (zero head reference).
func (m *Machine) collect(e *sync.Engine, vault logs.ID) (sync.HeadRef, []Secret, error) {
	head := sync.HeadRef{Vault: vault}
	out := []Secret{}
	// Without a head, hs is the zero HeadState: the zero head reference and no items.
	hs, _ := find(e.State().Heads, vault[:], func(h sync.HeadState) []byte { return h.Vault[:] })
	head.Seq, head.Hash = hs.Seq, hs.Hash
	for _, tr := range hs.Items {
		rev, err := e.Open(vault, logs.ID(tr.Item))
		if err != nil {
			return head, nil, err
		}
		if s, ok := secretOf(logs.ID(tr.Item), rev); ok {
			out = append(out, s)
		}
	}
	return head, out, m.fresh(head)
}

// fresh checks MS-4: a live head older than the head of the last successful fetch is a rollback, the same position
// with another hash a fork. (The engine's own high-water marks catch this as well; this check also holds when the
// engine state was lost.)
func (m *Machine) fresh(head sync.HeadRef) error {
	// No earlier head (not found, or found without a hash) imposes nothing.
	old, _ := find(m.st.Heads, head.Vault[:], headKey)
	if old.Hash == (logs.Hash{}) {
		return nil
	}
	if head.Seq < old.Seq {
		return sync.ErrRollback
	}
	if head.Hash == (logs.Hash{}) {
		return sync.ErrRollback
	}
	if head.Seq > old.Seq {
		return nil
	}
	if head.Hash != old.Hash {
		return sync.ErrFork
	}
	return nil
}

// plainer is the part of *items.Revision that collect needs.
type plainer interface{ Plain() (*items.Plain, error) }

// secretOf converts an opened revision into a secret; a plaintext outside the schema is an unsupported item
// (IT-13) and is never interpreted.
func secretOf(item logs.ID, rev plainer) (Secret, bool) {
	p, err := rev.Plain()
	if err != nil {
		return Secret{}, false
	}
	return FromPlain(item, p)
}
