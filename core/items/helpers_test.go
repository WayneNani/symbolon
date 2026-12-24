package items

import (
	"errors"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

var (
	errFakeLog     = errors.New("fake: position not in validated log")
	errFakeNoWrite = errors.New("fake: no write right")
	errFakeNoKey   = errors.New("fake: no vault key")
)

// grant gives an account write access to the vault for vault-log seqs in [from, until).
type grant struct {
	identity    *crypto.Bundle
	from, until uint64
	rotatedAt   uint64 // > 0: the account log has a rotate at this seq (AN-1)
}

// fakeAuth implements WriteAuthority from fixed tables.
type fakeAuth struct {
	positions map[LogRef]uint64
	grants    map[ID]grant
	failEpoch bool // VaultEpoch fails although Writer succeeds (inconsistent authority)
	barriers  []Barrier
	noLog     bool // Barriers fails: no validated log
}

func (a *fakeAuth) Barriers(ID) ([]Barrier, error) {
	if a.noLog {
		return nil, errFakeLog
	}
	return a.barriers, nil
}

func (a *fakeAuth) VaultEpoch(_ ID, p LogRef) (uint64, error) {
	e, ok := a.positions[p]
	if !ok || a.failEpoch {
		return 0, errFakeLog
	}
	return e, nil
}

func (a *fakeAuth) Writer(_ ID, p LogRef, author Author) (Identity, error) {
	if _, ok := a.positions[p]; !ok {
		return Identity{}, errFakeLog
	}
	g, ok := a.grants[author.Account]
	if !ok || p.Seq < g.from || p.Seq >= g.until {
		return Identity{}, errFakeNoWrite
	}
	stale := g.rotatedAt > author.Ref.Seq
	return Identity{Bundle: g.identity, Superseded: stale, RotatedAt: g.rotatedAt}, nil
}

// fakeKeys implements KeySource.
type fakeKeys map[uint64]crypto.Secret

func (k fakeKeys) TK(_ ID, epoch uint64) (crypto.Secret, error) {
	tk, ok := k[epoch]
	if !ok {
		return nil, errFakeNoKey
	}
	return tk, nil
}

var (
	keysOnce sync.Once
	idA, idB *crypto.AuthorityKeys
)

// identities returns two identity key sets, generated once per test binary.
func identities() (*crypto.AuthorityKeys, *crypto.AuthorityKeys) {
	keysOnce.Do(func() {
		idA = crypto.GenerateAuthorityKeys()
		idB = crypto.GenerateAuthorityKeys()
	})
	return idA, idB
}

// fixture is a vault with two writers (A, B), vault-log positions 1 and 2 at epoch 0 and position 3 at epoch 1.
type fixture struct {
	vault            ID
	idA, idB         *crypto.AuthorityKeys
	acctA, acctB     ID
	auth             *fakeAuth
	keys             fakeKeys
	reader           *Reader
	log1, log2, log3 LogRef
	authorA, authorB Author
	// sealed records the blob hash of the first revision sealed per item and number; sealAs links revision rev to
	// the one recorded for rev − 1 (HI-1).
	sealed map[ID]map[uint64]Hash
}

func ref(seq uint64, b byte) LogRef { return LogRef{Seq: seq, Hash: Hash{b}} }

func newFixture(t testing.TB) *fixture {
	t.Helper()
	a, b := identities()
	f := &fixture{vault: randomID(), idA: a, idB: b, acctA: ID{0xa}, acctB: ID{0xb},
		log1: ref(1, 1), log2: ref(2, 2), log3: ref(3, 3), sealed: map[ID]map[uint64]Hash{}}
	f.auth = &fakeAuth{
		positions: map[LogRef]uint64{f.log1: 0, f.log2: 0, f.log3: 1},
		grants: map[ID]grant{
			f.acctA: {identity: a.Bundle(), from: 0, until: 100},
			f.acctB: {identity: b.Bundle(), from: 0, until: 3},
		},
	}
	f.keys = fakeKeys{0: randomKey(), 1: randomKey()}
	f.reader = &Reader{Authority: f.auth, Keys: f.keys}
	f.authorA = Author{Account: f.acctA, Ref: ref(5, 0xa5)}
	f.authorB = Author{Account: f.acctB, Ref: ref(7, 0xb7)}
	return f
}

func login(title string) *Plain {
	return &Plain{Type: TypeLogin, Title: title, URLs: []string{"https://example.org/login"},
		Fields: []Field{{Kind: KindUsername, Value: "alice"}, {Kind: KindPassword, Value: "hunter2"}}}
}

// seal seals plain as revision rev of item by writer A at log1/epoch 0.
func (f *fixture) seal(t testing.TB, item ID, rev uint64, p *Plain) *Sealed {
	t.Helper()
	return f.sealAs(t, item, rev, p, f.idA, f.authorA, f.log1, 0)
}

func (f *fixture) sealAs(t testing.TB, item ID, rev uint64, p *Plain, id *crypto.AuthorityKeys, author Author,
	log LogRef, epoch uint64) *Sealed {
	t.Helper()
	s, err := Seal(NewRevisionKey(f.vault, item, rev, f.prev(item, rev)), f.keys[epoch], id,
		SealParams{Epoch: epoch, VaultLog: log, Author: author}, p)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if f.sealed[item] == nil {
		f.sealed[item] = map[uint64]Hash{}
	}
	if _, ok := f.sealed[item][rev]; !ok {
		f.sealed[item][rev] = s.Hash
	}
	return s
}

// prev returns the recorded blob hash of revision rev − 1 of item: nil for rev 0, an unrelated hash when no
// revision rev − 1 was sealed (tests of skipped revisions).
func (f *fixture) prev(item ID, rev uint64) *Hash {
	if rev == 0 {
		return nil
	}
	h, ok := f.sealed[item][rev-1]
	if !ok {
		h = Hash{0xee}
	}
	return &h
}

// decodeWire decodes a blob into its wire form.
func decodeWire(t testing.TB, b []byte) blobWire {
	t.Helper()
	var w blobWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return w
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

// mutateBlob decodes a blob, applies fn and re-encodes it.
func mutateBlob(t testing.TB, b []byte, fn func(*blobWire)) []byte {
	t.Helper()
	w := decodeWire(t, b)
	fn(&w)
	return encode(t, w)
}

// resignBlob re-signs a blob wire with id (an adversary or writer holding keys).
func resignBlob(t testing.TB, w *blobWire, id *crypto.AuthorityKeys) {
	t.Helper()
	b := &Blob{Header: w.Header, wrappedIK: w.WrappedIK, body: w.Body}
	sig, err := id.Sign(labelItem, b.signedMessage())
	if err != nil {
		t.Fatal(err)
	}
	w.Sig = toSigWire(sig)
}

// signHead signs and encodes a head.
func signHead(t testing.TB, id *crypto.AuthorityKeys, h Head) []byte {
	t.Helper()
	sig, err := id.Sign(labelHead, encode(t, h))
	if err != nil {
		t.Fatal(err)
	}
	return encode(t, signedHeadWire{Head: h, Sig: toSigWire(sig)})
}

// errorsIs reports whether err matches every target.
func errorsIs(err error, targets ...error) bool {
	for _, t := range targets {
		if !errors.Is(err, t) {
			return false
		}
	}
	return err != nil
}

func unmarshal(b []byte, v any) error { return cbor.Unmarshal(b, v) }
