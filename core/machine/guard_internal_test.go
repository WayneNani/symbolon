package machine

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Guard tests: every check that rejects input must be observable on its own, so that removing or weakening it fails
// a test (mutation testing, mutonce categories "bypassable checks" and "untested error handling").

// withExtraField re-encodes a canonical CBOR map with an additional unknown key that sorts after every known key
// (canonical order puts longer keys last), so the decoder fills every known field before it meets the unknown one.
func withExtraField(t *testing.T, b []byte) []byte {
	t.Helper()
	var m map[string]any
	noErr(t, cbor.Unmarshal(b, &m))
	m[strings.Repeat("z", 23)] = uint64(0)
	return must(cbor.Marshal(m))
}

// TestStoredFileLimitsBeforeDecoding checks that oversized stored files are rejected before decoding (no
// allocation) and that a file of exactly the limit is decoded.
func TestStoredFileLimitsBeforeDecoding(t *testing.T) {
	key := crypto.Secret(bytes.Repeat([]byte{7}, 32))
	id := logs.NewID()
	for _, d := range []struct {
		name   string
		limit  int
		decode func([]byte) error
	}{
		{"decodeLocal", MaxLocal, func(b []byte) error { _, err := decodeLocal(b); return err }},
		{"DecodeState", MaxStateFile, func(b []byte) error { _, err := DecodeState(b); return err }},
		{"openState", MaxStateFile, func(b []byte) error { _, err := openState(key, id, b); return err }},
		{"openEnvelopes", MaxStateFile, func(b []byte) error { _, err := openEnvelopes(key, id, id, b); return err }},
		{"openCache", MaxCacheFile, func(b []byte) error { _, err := openCache(key, id, id, b); return err }},
	} {
		t.Run(d.name, func(t *testing.T) {
			over := make([]byte, d.limit+1)
			if err := d.decode(over); err != ErrState {
				t.Fatalf("oversized: %v", err)
			}
			if n := testing.AllocsPerRun(10, func() { _ = d.decode(over) }); n != 0 {
				t.Fatalf("oversized input: %v allocations, want 0 (decoded despite the limit)", n)
			}
			exact := make([]byte, d.limit)
			if err := d.decode(exact); err != ErrState {
				t.Fatalf("exact: %v", err)
			}
			if n := testing.AllocsPerRun(10, func() { _ = d.decode(exact) }); n == 0 {
				t.Fatal("input of exactly the limit was not decoded")
			}
		})
	}
}

// TestStoredFilesStrict checks that stored files with an unknown key are rejected although every known field is
// valid, and the content rules that only a crafted file reaches.
func TestStoredFilesStrict(t *testing.T) {
	key := crypto.Secret(bytes.Repeat([]byte{7}, 32))
	id := logs.NewID()
	kek, err := DeriveKEK(testPlatform, id)
	noErr(t, err)
	ad := must(cbor.Marshal(seedAD{Machine: id}))
	_, wk, err := sync.NewStateKey(kek, id)
	noErr(t, err)
	goodSeed := must(crypto.Wrap(kek, labelSeed, ad, crypto.GenerateAuthorityKeys().Seed()))
	l := &local{V: formatVersion, Machine: id, Seed: goodSeed, StateKey: wk}
	if _, _, err := openIdentity(testPlatform, encodeLocal(l)); err != nil {
		t.Fatal("control: valid identity file", err)
	}
	if _, _, err := openIdentity(testPlatform, withExtraField(t, encodeLocal(l))); err != ErrState {
		t.Fatal("identity file with unknown key", err)
	}
	if _, err := decodeLocal(encodeLocal(&local{V: 2, Machine: id, Seed: goodSeed, StateKey: wk})); err != ErrState {
		t.Fatal("identity file version", err)
	}
	// A seed of the wrong size that unwraps, next to a valid state key.
	short := &local{V: formatVersion, Machine: id, StateKey: wk,
		Seed: must(crypto.Wrap(kek, labelSeed, ad, crypto.Secret(bytes.Repeat([]byte{1}, 32))))}
	if _, _, err := openIdentity(testPlatform, encodeLocal(short)); err != ErrState {
		t.Fatal("seed of wrong size", err)
	}

	s := validState()
	if _, err := DecodeState(withExtraField(t, s.Encode())); err != ErrState {
		t.Fatal("state with unknown key", err)
	}
	s.Cache = []CacheRef{{Vault: logs.ID{1}, TTL: 5}, {Vault: logs.ID{2}, TTL: 5}}
	if _, err := DecodeState(s.Encode()); err != nil {
		t.Fatal("state with two cache entries", err)
	}
	s.Counter = 3
	sealed := sealState(key, s)
	if _, err := openState(key, s.Holder, withExtraField(t, sealed)); err != ErrState {
		t.Fatal("state file with unknown key", err)
	}
	inner := *s
	inner.Counter = 2
	stAD := must(cbor.Marshal(stateAD{Holder: s.Holder, File: fileState, Counter: 3}))
	lower := must(cbor.Marshal(stateFile{V: 1, Counter: 3, Sealed: must(crypto.CAEADSeal(key, labelState, stAD, inner.Encode()))}))
	if _, err := openState(key, s.Holder, lower); err != ErrState {
		t.Fatal("inner counter below the file counter", err)
	}

	v := logs.NewID()
	e := &Entry{Vault: v, Head: logs.Hash{1}, Fetched: 10, TTL: 20, Secrets: []Secret{}}
	raw := sealCache(key, id, e)
	if _, err := openCache(key, id, v, raw); err != nil {
		t.Fatal("control: valid cache file", err)
	}
	if _, err := openCache(key, id, v, withExtraField(t, raw)); err != ErrState {
		t.Fatal("cache file with unknown key", err)
	}
	if _, err := openCache(key, id, logs.NewID(), raw); err != ErrState {
		t.Fatal("cache file of another vault", err)
	}
	env := sealEnvelopes(key, id, v, []received{})
	if _, err := openEnvelopes(key, id, v, env); err != nil {
		t.Fatal("control: valid envelopes file", err)
	}
	pt := withExtraField(t, must(cbor.Marshal(envelopeList{V: formatVersion, Envelopes: []received{}})))
	if _, err := openEnvelopes(key, id, v, must(crypto.CAEADSeal(key, labelState, envelopesAD(id, v), pt))); err != ErrState {
		t.Fatal("envelopes file with unknown key", err)
	}
	if _, err := openEnvelopes(key, id, logs.NewID(), env); err != ErrState {
		t.Fatal("envelopes file of another vault", err)
	}
	for _, ttl := range []uint64{0, MaxTTL + 1} {
		bad := *e
		bad.TTL = ttl
		if _, err := openCache(key, id, v, sealCache(key, id, &bad)); err != ErrState {
			t.Fatalf("cache file with ttl %d: %v", ttl, err)
		}
	}
}

// TestOpenEnvelopes: the file of received envelopes opens for its machine and vault only, with sorted entries of the
// known version.
func TestOpenEnvelopes(t *testing.T) {
	key := crypto.Secret(bytes.Repeat([]byte{7}, 32))
	id, v := logs.NewID(), logs.NewID()
	list := []received{{Entry: logs.Hash{1}, Envelope: []byte{1}}, {Entry: logs.Hash{2}, Envelope: []byte{2}}}
	raw := sealEnvelopes(key, id, v, list)
	got, err := openEnvelopes(key, id, v, raw)
	noErr(t, err)
	if !reflect.DeepEqual(got, list) {
		t.Fatalf("%v", got)
	}
	other := crypto.Secret(bytes.Repeat([]byte{8}, 32))
	sealed := func(pt []byte) []byte { return must(crypto.CAEADSeal(key, labelState, envelopesAD(id, v), pt)) }
	for name, open := range map[string]func() ([]received, error){
		"other key":     func() ([]received, error) { return openEnvelopes(other, id, v, raw) },
		"other machine": func() ([]received, error) { return openEnvelopes(key, v, v, raw) },
		"other vault":   func() ([]received, error) { return openEnvelopes(key, id, id, raw) },
		"unsorted": func() ([]received, error) {
			return openEnvelopes(key, id, v, sealEnvelopes(key, id, v, []received{list[1], list[0]}))
		},
		"other version": func() ([]received, error) {
			return openEnvelopes(key, id, v, sealed(must(cbor.Marshal(envelopeList{V: 2, Envelopes: list}))))
		},
		"no CBOR": func() ([]received, error) { return openEnvelopes(key, id, v, sealed([]byte{0xff})) },
	} {
		if got, err := open(); err != ErrState || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestLineGuards checks decodeLine and the strict decoding of request lines.
func TestLineGuards(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	if _, err := decodeLine(enc([]byte{1})); err != ErrMalformed {
		t.Fatal("missing prefix", err)
	}
	if _, err := decodeLine(RequestPrefix + enc(make([]byte, MaxRequest+1))); err != ErrMalformed {
		t.Fatal("above the limit", err)
	}
	if b, err := decodeLine(RequestPrefix + enc(make([]byte, MaxRequest))); err != nil || len(b) != MaxRequest {
		t.Fatal("exactly the limit", err)
	}
	if _, err := decodeLine(RequestPrefix + "AB=C"); err != ErrMalformed {
		t.Fatal("invalid base64", err)
	}

	id, _, _, err := newIdentity(testPlatform)
	noErr(t, err)
	req, err := request(id, "web-01")
	noErr(t, err)
	b, err := decodeLine(req.Encode())
	noErr(t, err)
	if _, err := DecodeRequest(RequestPrefix + enc(withExtraField(t, b))); err != ErrMalformed {
		t.Fatal("request with unknown key", err)
	}
}

// TestFingerprintGuards checks NormalizeFingerprint and MatchFingerprint edge cases.
func TestFingerprintGuards(t *testing.T) {
	a, b := crypto.Kid{0x10}, crypto.Kid{0xf0}
	fa, fb := crypto.Fingerprint(a), crypto.Fingerprint(b)
	if _, err := NormalizeFingerprint(fa + "*"); err != ErrFingerprint {
		t.Fatal("invalid symbol after a valid fingerprint", err)
	}
	if _, err := NormalizeFingerprint("*" + fa); err != ErrFingerprint {
		t.Fatal("invalid symbol before a valid fingerprint", err)
	}
	// Overlong input is rejected without buffering it: as few allocations as for a valid fingerprint.
	long := strings.Repeat("A", 10000)
	if _, err := NormalizeFingerprint(long); err != ErrFingerprint {
		t.Fatal("overlong", err)
	}
	one := strings.Repeat("A", fingerprintSymbols+1)
	base := testing.AllocsPerRun(10, func() { _, _ = NormalizeFingerprint(one) })
	if n := testing.AllocsPerRun(10, func() { _, _ = NormalizeFingerprint(long) }); n > base {
		t.Fatalf("overlong input: %v allocations, one symbol too many needs %v", n, base)
	}
	if MatchFingerprint(fa, b) != ErrTrust || MatchFingerprint(fb, a) != ErrTrust {
		t.Fatal("fingerprint of another kid accepted")
	}
	if MatchFingerprint(fa, a) != nil {
		t.Fatal("own fingerprint refused")
	}
}

// TestSmallGuards covers comparisons in small helpers.
func TestSmallGuards(t *testing.T) {
	if _, err := DeriveKEK(append(bytes.Clone(testPlatform), 1), logs.NewID()); err != nil {
		t.Fatal("platform secret above the minimum", err)
	}
	id, _, _, err := newIdentity(testPlatform)
	noErr(t, err)
	if id.Keys() == nil || id.Keys().Kid() != id.keys.Kid() || crypto.Fingerprint(id.Keys().Kid()) != id.Fingerprint() {
		t.Fatal("Keys")
	}

	ttl := uint64(100)
	edge := &Entry{Fetched: math.MaxUint64 - ttl, TTL: ttl}
	if edge.Usable(math.MaxUint64-1) != nil {
		t.Fatal("entry ending exactly at the largest time")
	}
	e := &Entry{Fetched: 10, TTL: 20}
	if e.Usable(31) != ErrExpired || e.Usable(30) != ErrExpired || e.Usable(29) != nil {
		t.Fatal("Usable around fetched + ttl")
	}
	e.Secrets = []Secret{{Name: "a"}, {Name: "b", Item: logs.ID{2}}}
	if s, ok := e.Lookup("b"); !ok || s.Item != (logs.ID{2}) {
		t.Fatal("Lookup")
	}

	s := Secret{Fields: []Field{{Kind: "address", Value: "x"}, {Kind: valueKinds[0], Value: "k"}}}
	if v, _ := s.Value(); v != "k" {
		t.Fatalf("Value = %q", v)
	}
	s = Secret{Fields: []Field{{Label: "zz", Kind: "a", Value: "1"}, {Label: "name", Kind: "b", Value: "2"}}}
	if f, ok := s.Field("name"); !ok || f.Value != "2" {
		t.Fatal("Field by label")
	}

	m := &Machine{st: validState()}
	m.st.Grants = []Grant{{Name: "a", Vault: logs.ID{1}}, {Name: "b", Vault: logs.ID{2}}}
	if g, ok := m.grant("b"); !ok || g.Vault != (logs.ID{2}) {
		t.Fatal("grant by name")
	}
	if _, ok := m.grant("c"); ok {
		t.Fatal("unknown grant name found")
	}
}

// failingStore fails every Save.
type failingStore struct{ sync.Store }

var errSave = errors.New("save failed")

func (failingStore) Save(string, []byte) error { return errSave }

// TestSaveCounter checks that every save increments the write counter and that Accept reports a failed save.
func TestSaveCounter(t *testing.T) {
	key := crypto.Secret(bytes.Repeat([]byte{7}, 32))
	id, _, _, err := newIdentity(testPlatform)
	noErr(t, err)
	st := validState()
	st.Holder = id.id
	store := sync.NewMemStore()
	noErr(t, store.Save(fileState, sealState(key, st)))
	m := &Machine{store: store, file: sync.NewGuarded(store, fileState), id: id, key: key, st: st}
	noErr(t, m.Accept(&Grant{Name: "prod", Vault: logs.NewID(), Envelope: []byte{1}}))
	noErr(t, m.SetTTL(60))
	if m.st.Counter != 2 {
		t.Fatalf("counter %d after two saves", m.st.Counter)
	}
	m.file = sync.NewGuarded(failingStore{m.store}, fileState)
	if err := m.Accept(&Grant{Name: "dev", Vault: logs.NewID(), Envelope: []byte{1}}); err != errSave {
		t.Fatal("Accept with a failing store", err)
	}
	if m.st.Counter != 2 || len(m.st.Grants) != 1 {
		t.Fatal("state changed by a failed save")
	}

	// The hint key of a decision (MS-8): kept once, unchanged by a failed save.
	hint := crypto.Secret(bytes.Repeat([]byte{7}, crypto.KeySize))
	if err := m.SetHintKey(t.Context(), hint); err != errSave || m.HintKey() != nil {
		t.Fatal("SetHintKey with a failing store", err)
	}
	m.file = sync.NewGuarded(store, fileState)
	noErr(t, m.SetHintKey(t.Context(), hint))
	noErr(t, m.SetHintKey(t.Context(), bytes.Clone(hint)))
	stored, err := m.load()
	noErr(t, err)
	if !bytes.Equal(stored.HintKey, hint) || stored.Counter != 3 {
		t.Fatalf("hint key not stored once: counter %d", stored.Counter)
	}
}

// vaultLogCounter counts requests for vault logs.
type vaultLogCounter struct {
	sync.Transport
	n int
}

func (c *vaultLogCounter) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if id.Kind == logs.KindVault {
		c.n++
	}
	return c.Transport.GetLog(ctx, id, from)
}

// TestPinCheckedBeforeVault: an account log whose genesis kid differs from the pin stops the fetch before the
// vault log is requested (MS-1).
func TestPinCheckedBeforeVault(t *testing.T) {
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
	noErr(t, m.save(m.st))
	tr := &vaultLogCounter{Transport: srv.Session(m.id.id)}
	if _, err := m.Secrets(ctx, tr, "prod"); err != ErrTrust {
		t.Fatalf("got %v", err)
	}
	if tr.n != 0 {
		t.Fatalf("%d vault log requests despite a pin mismatch", tr.n)
	}
}

// TestFetchRaisesMinVersion: a live fetch raises the stored minimum log version to the engine's.
func TestFetchRaisesMinVersion(t *testing.T) {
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
	_, err = e.LoadKeyring(ctx, d)
	noErr(t, err)
	l := d.Log()
	v, tk := logs.NewID(), crypto.Secret(bytes.Repeat([]byte{0x33}, 32))
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: v, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)}})
	noErr(t, err)
	noErr(t, e.AppendVault(ctx, v, []*logs.Entry{g.Sign(d.Identity())}))
	m, err := Init(ctx, InitParams{Store: sync.NewMemStore(), Platform: testPlatform, Server: "o", Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), Now: func() uint64 { return 1 },
		Dial: func(id *Identity) (sync.Transport, error) {
			srv.RegisterMachine(id.ID(), l.Account())
			return srv.Session(id.ID()), nil
		}})
	noErr(t, err)
	req, err := request(m.id, "web-01")
	noErr(t, err)
	noErr(t, e.SyncVaultLog(ctx, v))
	entry, grant, err := Approve(ApproveParams{Vault: e.VaultLog(v), Name: "prod", Identity: d.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: m.id.Fingerprint(),
		TKs: []crypto.Secret{tk}, Now: 1})
	noErr(t, err)
	noErr(t, e.AppendVault(ctx, v, []*logs.Entry{entry}))
	srv.SetRole(v, m.id.id, memserver.RoleRead)
	noErr(t, m.Accept(grant))
	st := m.st.clone()
	st.MinVersion = 0
	noErr(t, m.save(st))
	_, err = m.Secrets(ctx, srv.Session(m.id.id), "prod")
	noErr(t, err)
	if m.st.MinVersion == 0 {
		t.Fatal("minimum version not raised by the fetch")
	}
}

// SetLockWait changes the wait for the lock for one test.
func SetLockWait(t testing.TB, d time.Duration) {
	old := lockWait
	lockWait = d
	t.Cleanup(func() { lockWait = old })
}

// TestReached: a log is checked against the mark of the last fetch.
func TestReached(t *testing.T) {
	d, _, err := account.Create(account.Options{Platform: testPlatform, Storage: logs.StorageSoftware, Name: "a"})
	noErr(t, err)
	l := d.Log()
	id := l.Account()
	mark := func(seq uint64, h logs.Hash) []sync.LogHWM {
		return []sync.LogHWM{{ID: id, HWM: logs.LogRef{Seq: seq, Hash: h}}}
	}
	for name, c := range map[string]struct {
		marks []sync.LogHWM
		want  error
	}{
		"none":     {nil, nil},
		"same":     {mark(l.Head().Seq, l.Head().Hash), nil},
		"rollback": {mark(l.Head().Seq+1, l.Head().Hash), sync.ErrRollback},
		"fork":     {mark(l.Head().Seq, logs.Hash{1}), sync.ErrFork},
	} {
		if err := reached(c.marks, id, l); err != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
