package machine

import (
	"context"
	"errors"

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
	// Dial returns a transport for the new machine identity (the machine's session).
	Dial func(*Identity) (sync.Transport, error)
}

// Init creates a machine (MK-1): it generates the identity and the state key, fetches the owner's account log,
// validates it from genesis and pins the full AccountRef whose genesis-kid fingerprint matches the typed trust
// anchor (MS-1, 05 §10). Nothing is stored unless every check passes.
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
	id, sk, loc, err := newIdentity(p.Platform)
	if err != nil {
		return nil, err
	}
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
	st := &State{V: formatVersion, Holder: id.id, Server: p.Server, Trust: Trust{Account: &ref}, MinVersion: logs.Version,
		Logs:  StateLogs{Accounts: []sync.LogHWM{}, Orgs: []sync.LogHWM{}, Vaults: []sync.LogHWM{}},
		Heads: []sync.HeadRef{}, Cache: []CacheRef{}, Grants: []Grant{}, TTL: ttl}
	m := &Machine{store: p.Store, now: p.Now, id: id, key: sk, st: st}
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
	entries := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		e, err := logs.Decode(b)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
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
	raw, err := store.Load(fileState)
	if err != nil {
		return nil, err
	}
	st, err := openState(sk, id.id, raw)
	if err != nil {
		return nil, err
	}
	return &Machine{store: store, now: now, id: id, key: sk, st: st}, nil
}

// encodeLocal encodes the identity file.
func encodeLocal(l *local) []byte { return must(cbor.Marshal(l)) }

// save persists st with the next write counter and makes it current (CS-4).
func (m *Machine) save(st *State) error {
	st.Counter = m.st.Counter + 1
	if err := m.store.Save(fileState, sealState(m.key, st)); err != nil {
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
func (m *Machine) Request(name string) (*Request, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return &Request{Machine: m.id.id, Name: name, Bundle: m.id.keys.Bundle()}, nil
}

// SetTTL changes the locally configured cache TTL (MS-3); it applies to cache entries written afterwards.
func (m *Machine) SetTTL(ttl uint64) error {
	if err := CheckTTL(ttl); err != nil {
		return err
	}
	st := m.st.clone()
	st.TTL = ttl
	return m.save(st)
}

// Accept stores a grant handed over by the admin (it replaces an earlier grant for the same vault). The grant is
// not trusted: every fetch checks the grant entry and the envelope against the vault log.
func (m *Machine) Accept(g *Grant) error {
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

// Secrets returns the secrets of the vault with the given name (MS-3): it always tries the server first and
// writes the cache after a successful live fetch. Only if the live fetch fails with ErrUnreachable it falls back to
// the cache, and only while the entry has not expired by the machine's clock; otherwise it fails closed
// (ErrNoCache, ErrExpired). Any other failure (a rollback, fork, forged entry, missing blob) is returned as is and
// never falls back to the cache.
func (m *Machine) Secrets(ctx context.Context, t sync.Transport, name string) (*Result, error) {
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

// fetch performs a live fetch of one vault (05 §10 step 3) through a sync.Engine over the trusted owner's account
// log: account log (pinned genesis kid), vault log (owner = trust anchor), the grant envelope (VL-6), the head chain
// and blobs. It checks MS-4 against the cached head, writes the cache entry and the state.
func (m *Machine) fetch(ctx context.Context, t sync.Transport, g Grant) (*Entry, error) {
	trust := *m.st.Trust.Account
	rep := sync.NewLogReplica(trust.Account)
	e, err := sync.Open(sync.Config{Transport: t, Store: m.store, StateKey: m.key, Account: rep, Holder: m.id.id,
		Server: m.st.Server, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: m.now})
	if err != nil {
		return nil, err
	}
	if _, err := e.SyncAccount(ctx); err != nil {
		return nil, err
	}
	if err := crypto.CheckPin(trust.Genesis, rep.Log().GenesisKid()); err != nil {
		return nil, ErrTrust
	}
	if err := e.SyncVaultLog(ctx, g.Vault); err != nil {
		return nil, err
	}
	vl := e.VaultLog(g.Vault)
	if err := checkOwner(vl.Owner(), trust); err != nil {
		return nil, err
	}
	if err := e.Keys().AddEnvelope(vl, m.id.keys, m.id.id, g.Entry, g.Envelope); err != nil {
		return nil, err
	}
	if _, err := e.SyncVault(ctx, g.Vault); err != nil {
		return nil, err
	}
	head, secrets, err := m.collect(e, g.Vault)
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
	hs, ok := find(e.State().Heads, vault[:], func(h sync.HeadState) []byte { return h.Vault[:] })
	if !ok {
		return head, out, m.fresh(head)
	}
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
	old, ok := find(m.st.Heads, head.Vault[:], headKey)
	if !ok {
		return nil
	}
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
