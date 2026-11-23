package machine

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var testPlatform = crypto.Secret(bytes.Repeat([]byte{0x24}, 32))

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestMustPanics(t *testing.T) {
	for _, f := range []func(){
		func() { must(0, errors.New("x")) },
		func() { must2(0, 0, errors.New("x")) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("no panic")
				}
			}()
			f()
		}()
	}
}

func TestOpenIdentityCrafted(t *testing.T) {
	id := logs.NewID()
	kek, err := DeriveKEK(testPlatform, id)
	noErr(t, err)
	ad := must(cbor.Marshal(seedAD{Machine: id}))
	shortSeed := must(crypto.Wrap(kek, labelSeed, ad, crypto.Secret(bytes.Repeat([]byte{1}, 32))))
	goodSeed := must(crypto.Wrap(kek, labelSeed, ad, crypto.GenerateAuthorityKeys().Seed()))
	cases := map[string]*local{
		"seed of wrong size": {V: formatVersion, Machine: id, Seed: shortSeed, StateKey: []byte{1}},
		"state key garbage":  {V: formatVersion, Machine: id, Seed: goodSeed, StateKey: []byte{1}},
		"wrong version":      {V: 2, Machine: id, Seed: goodSeed, StateKey: []byte{1}},
	}
	for name, l := range cases {
		if _, _, err := openIdentity(testPlatform, encodeLocal(l)); err != ErrState {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := decodeLocal(make([]byte, MaxLocal+1)); err != ErrState {
		t.Fatal("oversized identity file")
	}
	if _, _, _, err := newIdentity(testPlatform[:5]); err != ErrInvalid {
		t.Fatal("short platform secret")
	}
}

func TestFingerprintSymbol(t *testing.T) {
	for r, want := range map[rune]byte{'-': 0, ' ': 0, 'I': '1', 'L': '1', 'O': '0', 'Z': 'Z', '7': '7'} {
		c, ok := fingerprintSymbol(r)
		if !ok || c != want {
			t.Fatalf("%q", r)
		}
	}
	if _, ok := fingerprintSymbol('U'); ok {
		t.Fatal("U accepted")
	}
}

func TestNameRune(t *testing.T) {
	for _, r := range []rune{' ', '\n', '/', '@', 0x7f} {
		if nameRune(r) {
			t.Fatalf("%q accepted", r)
		}
	}
	if !nameRune('a') {
		t.Fatal("a refused")
	}
}

func validState() *State {
	ref := logs.AccountRef{Account: logs.NewID()}
	return &State{V: formatVersion, Holder: logs.NewID(), Server: "https://vault.example.org", Trust: Trust{Account: &ref},
		MinVersion: 1, Logs: StateLogs{Accounts: []sync.LogHWM{}, Orgs: []sync.LogHWM{}, Vaults: []sync.LogHWM{}},
		Heads: []sync.HeadRef{}, Cache: []CacheRef{}, Grants: []Grant{}, TTL: DefaultTTL}
}

func TestDecodeState(t *testing.T) {
	a, b := logs.ID{1}, logs.ID{2}
	twoHWM := []sync.LogHWM{{ID: b}, {ID: a}}
	cases := map[string]func(*State){
		"version":        func(s *State) { s.V = 2 },
		"no trust":       func(s *State) { s.Trust.Account = nil },
		"org trust":      func(s *State) { s.Trust.Org = &logs.OrgRef{} },
		"server not NFC": func(s *State) { s.Server = "é" },
		"ttl":            func(s *State) { s.TTL = 0 },
		"accounts":       func(s *State) { s.Logs.Accounts = twoHWM },
		"orgs":           func(s *State) { s.Logs.Orgs = twoHWM },
		"vaults":         func(s *State) { s.Logs.Vaults = twoHWM },
		"heads":          func(s *State) { s.Heads = []sync.HeadRef{{Vault: a}, {Vault: a}} },
		"cache order":    func(s *State) { s.Cache = []CacheRef{{Vault: b, TTL: 1}, {Vault: a, TTL: 1}} },
		"grant order": func(s *State) {
			s.Grants = []Grant{{Name: "x", Vault: b, Envelope: []byte{1}}, {Name: "y", Vault: a, Envelope: []byte{1}}}
		},
		"cache ttl":  func(s *State) { s.Cache = []CacheRef{{Vault: a, TTL: 0}} },
		"grant name": func(s *State) { s.Grants = []Grant{{Name: "", Vault: a, Envelope: []byte{1}}} },
	}
	for name, mod := range cases {
		s := validState()
		mod(s)
		if _, err := DecodeState(must(cbor.Marshal(s))); err != ErrState {
			t.Fatalf("%s: %v", name, err)
		}
	}
	s := validState()
	s.Cache = []CacheRef{{Vault: a, TTL: 5}}
	s.Grants = []Grant{{Name: "p", Vault: a, Envelope: []byte{1}}}
	s.Logs.Vaults = []sync.LogHWM{{ID: a}, {ID: b}}
	got, err := DecodeState(s.Encode())
	noErr(t, err)
	if len(got.Logs.Vaults) != 2 {
		t.Fatal("round trip")
	}
	for _, raw := range [][]byte{make([]byte, MaxStateFile+1), {0xff}} {
		if _, err := DecodeState(raw); err != ErrState {
			t.Fatal("bad input accepted")
		}
	}
}

func TestOpenState(t *testing.T) {
	key := crypto.Secret(bytes.Repeat([]byte{7}, 32))
	s := validState()
	s.Counter = 3
	sealed := sealState(key, s)
	got, err := openState(key, s.Holder, sealed)
	noErr(t, err)
	if got.Counter != 3 {
		t.Fatal("counter")
	}
	wrongFile := func(mod func(*stateFile)) []byte {
		var f stateFile
		noErr(t, cbor.Unmarshal(sealed, &f))
		mod(&f)
		return must(cbor.Marshal(f))
	}
	// A state whose inner holder or counter differs from the AD it was sealed with.
	other := validState()
	other.Counter = 3
	ad := must(cbor.Marshal(stateAD{Holder: s.Holder, File: fileState, Counter: 3}))
	innerHolder := must(cbor.Marshal(stateFile{V: 1, Counter: 3, Sealed: must(crypto.CAEADSeal(key, labelState, ad, other.Encode()))}))
	other.Holder, other.Counter = s.Holder, 4
	innerCounter := must(cbor.Marshal(stateFile{V: 1, Counter: 3, Sealed: must(crypto.CAEADSeal(key, labelState, ad, other.Encode()))}))
	other.Counter, other.V = 3, 9
	innerBad := must(cbor.Marshal(stateFile{V: 1, Counter: 3, Sealed: must(crypto.CAEADSeal(key, labelState, ad, other.Encode()))}))
	cases := map[string][]byte{
		"oversized":     make([]byte, MaxStateFile+1),
		"garbage":       {0xff},
		"version":       wrongFile(func(f *stateFile) { f.V = 2 }),
		"counter":       wrongFile(func(f *stateFile) { f.Counter = 4 }),
		"inner holder":  innerHolder,
		"inner counter": innerCounter,
		"inner state":   innerBad,
	}
	for name, raw := range cases {
		if _, err := openState(key, s.Holder, raw); err != ErrState {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestOpenCache(t *testing.T) {
	key := crypto.Secret(bytes.Repeat([]byte{7}, 32))
	m, v := logs.NewID(), logs.NewID()
	e := &Entry{Vault: v, Head: logs.Hash{1}, Fetched: 10, TTL: 20, Secrets: []Secret{{Item: logs.ID{1}, Name: "A",
		Fields: []Field{{Kind: "api-key", Value: "x"}}}}}
	raw := sealCache(key, m, e)
	got, err := openCache(key, m, v, raw)
	noErr(t, err)
	if got.Head != e.Head || len(got.Secrets) != 1 {
		t.Fatal("round trip")
	}
	mod := func(f func(*cacheFile)) []byte {
		var c cacheFile
		noErr(t, cbor.Unmarshal(raw, &c))
		f(&c)
		return must(cbor.Marshal(c))
	}
	ad := must(cbor.Marshal(cacheAD{Machine: m, Vault: v, Fetched: 10, TTL: 20}))
	seal := func(pt []byte) []byte {
		return must(cbor.Marshal(cacheFile{V: 1, Vault: v, Fetched: 10, TTL: 20, Sealed: must(crypto.CAEADSeal(key, labelCache, ad, pt))}))
	}
	unsorted := must(cbor.Marshal(cachePayload{Files: []Secret{{Item: logs.ID{2}, Fields: []Field{}}, {Item: logs.ID{1}, Fields: []Field{}}}}))
	cases := map[string][]byte{
		"oversized":   make([]byte, MaxCacheFile+1),
		"garbage":     {0xff},
		"version":     mod(func(c *cacheFile) { c.V = 2 }),
		"other vault": mod(func(c *cacheFile) { c.Vault = logs.NewID() }),
		"ttl":         mod(func(c *cacheFile) { c.TTL = 0 }),
		"fetched":     mod(func(c *cacheFile) { c.Fetched = 11 }),
		"payload":     seal([]byte{0xff}),
		"unsorted":    seal(unsorted),
	}
	for name, b := range cases {
		if _, err := openCache(key, m, v, b); err != ErrState {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestCheckOwnerAndFresh(t *testing.T) {
	ref := logs.AccountRef{Account: logs.NewID()}
	other := logs.AccountRef{Account: logs.NewID()}
	if checkOwner(logs.Owner{Org: &logs.OrgRef{}}, ref) != ErrTrust {
		t.Fatal("org owner")
	}
	if checkOwner(logs.Owner{Account: &other}, ref) != ErrTrust {
		t.Fatal("other owner")
	}
	noErr(t, checkOwner(logs.Owner{Account: &ref}, ref))

	v := logs.NewID()
	m := &Machine{st: validState()}
	noErr(t, m.fresh(sync.HeadRef{Vault: v, Seq: 0}))
	m.st.Heads = []sync.HeadRef{{Vault: v}}
	noErr(t, m.fresh(sync.HeadRef{Vault: v, Seq: 0}))
	m.st.Heads = []sync.HeadRef{{Vault: v, Seq: 3, Hash: logs.Hash{3}}}
	cases := []struct {
		head   sync.HeadRef
		target error
	}{
		{sync.HeadRef{Vault: v, Seq: 2, Hash: logs.Hash{2}}, sync.ErrRollback},
		{sync.HeadRef{Vault: v, Seq: 3}, sync.ErrRollback},
		{sync.HeadRef{Vault: v, Seq: 3, Hash: logs.Hash{4}}, sync.ErrFork},
		{sync.HeadRef{Vault: v, Seq: 3, Hash: logs.Hash{3}}, nil},
		{sync.HeadRef{Vault: v, Seq: 4, Hash: logs.Hash{4}}, nil},
	}
	for i, c := range cases {
		if err := m.fresh(c.head); !errors.Is(err, c.target) {
			if c.target != nil || err != nil {
				t.Fatalf("case %d: %v", i, err)
			}
		}
	}
}

type badPlain struct{}

func (badPlain) Plain() (*items.Plain, error) { return nil, items.ErrUnknownFormat }

func TestSecretOf(t *testing.T) {
	if _, ok := secretOf(logs.NewID(), badPlain{}); ok {
		t.Fatal("unsupported plaintext interpreted")
	}
	if !sortedByItem([]Secret{{Item: logs.ID{1}}, {Item: logs.ID{2}}}) || sortedByItem([]Secret{{Item: logs.ID{1}}, {Item: logs.ID{1}}}) {
		t.Fatal("sortedByItem")
	}
}

// TestCollectMissingBlob: an engine that restored a head from its state but holds no blobs fails collect
// (ErrMissing) instead of returning a partial secret list.
func TestCollectMissingBlob(t *testing.T) {
	ctx := context.Background()
	kek := crypto.Secret(bytes.Repeat([]byte{0x42}, 32))
	d, out, err := account.Create(account.Options{Platform: kek, Storage: logs.StorageSoftware, Name: "a"})
	noErr(t, err)
	srv := memserver.New(func() uint64 { return 1 })
	st := sync.NewMemStore()
	cfg := sync.Config{Transport: srv.Session(d.Log().Account()), Store: st, StateKey: kek, Account: d,
		Holder: d.Authority(), Server: "o", Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed,
		Now: func() uint64 { return 1 }}
	e, err := sync.Open(cfg)
	noErr(t, err)
	noErr(t, e.Publish(ctx, out))
	_, err = e.LoadKeyring(ctx, d)
	noErr(t, err)
	pv, _ := d.Log().PersonalVault()
	pos, epoch := e.Position(pv)
	tk, err := e.Keys().TK(items.ID(pv), epoch)
	noErr(t, err)
	s, err := items.Seal(items.NewRevisionKey(items.ID(pv), items.ID(logs.NewID()), 0, nil), tk, d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: e.Author()},
		&items.Plain{Type: items.TypeNote, Title: "n"})
	noErr(t, err)
	step, err := e.NextHead(pv, d.Identity(), []*items.Sealed{s})
	noErr(t, err)
	_, err = e.WriteHead(ctx, pv, step, []*items.Sealed{s})
	noErr(t, err)
	fresh, err := sync.Open(cfg)
	noErr(t, err)
	m := &Machine{st: validState()}
	if _, _, err := m.collect(fresh, pv); !errors.Is(err, sync.ErrMissing) {
		t.Fatalf("collect: %v", err)
	}
}

// TestTrustPinMismatch: an account log whose genesis kid differs from the pinned trust anchor is refused (MS-1).
func TestTrustPinMismatch(t *testing.T) {
	ctx := context.Background()
	kek := crypto.Secret(bytes.Repeat([]byte{0x42}, 32))
	d, out, err := account.Create(account.Options{Platform: kek, Storage: logs.StorageSoftware, Name: "a"})
	noErr(t, err)
	srv := memserver.New(func() uint64 { return 1 })
	e, err := sync.Open(sync.Config{Transport: srv.Session(d.Log().Account()), Store: sync.NewMemStore(), StateKey: kek,
		Account: d, Holder: d.Authority(), Server: "o", Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed,
		Now: func() uint64 { return 1 }})
	noErr(t, err)
	noErr(t, e.Publish(ctx, out))
	l := d.Log()
	m, err := Init(ctx, InitParams{Store: sync.NewMemStore(), Platform: testPlatform, Server: "o", Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), Now: func() uint64 { return 1 },
		Dial: func(id *Identity) (sync.Transport, error) {
			srv.RegisterMachine(id.ID(), l.Account())
			return srv.Session(id.ID()), nil
		}})
	noErr(t, err)
	noErr(t, m.Accept(&Grant{Name: "prod", Vault: logs.NewID(), Envelope: []byte{1}}))
	forged := *m.st.Trust.Account
	forged.Genesis = crypto.Kid{1}
	m.st.Trust.Account = &forged
	if _, err := m.Secrets(ctx, srv.Session(m.id.id), "prod"); err != ErrTrust {
		t.Fatalf("got %v", err)
	}
}
