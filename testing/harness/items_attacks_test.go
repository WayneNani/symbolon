package harness_test

// Attack-matrix rows (spec/06-attack-matrix.md) decidable at the item and vault-head layer (core/items). The
// server is modelled by what it can do to the bytes it serves: modify, swap, replay, drop, roll back. Where a row
// needs an adversary that holds keys (a malicious writer, F1-style key leakage), the scenario says so.
//
// These scenarios exercise core/items directly with a fake log authority (the semantics of core/logs; its
// errItemsUnauthorised stands in for logs.ErrUnauthorised), so they assert the core/items stand-ins items.ErrRollback,
// items.ErrFork and items.ErrMissing. core/sync maps them to sync.ErrRollback, sync.ErrFork and sync.ErrMissing (and
// sync's errors match the stand-ins); the end-to-end parts through core/sync and the harness are in
// sync_attacks_test.go (rollbackEndToEnd for R14).

import (
	"bytes"
	"crypto/rand"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

var (
	errItemsNotInLog     = errors.New("harness: vault-log position not validated")
	errItemsUnauthorised = errors.New("harness: author holds no write right (logs.ErrUnauthorised)")
	errItemsNoKey        = errors.New("harness: no TK for epoch")
)

// itemsAuthority is a vault log as core/logs would present it: positions with their epoch and writers with the
// range of positions at which they hold write.
type itemsAuthority struct {
	epochs  map[items.LogRef]uint64
	writers map[items.ID]itemsWriter
}

type itemsWriter struct {
	identity    *crypto.Bundle
	from, until uint64
}

func (a *itemsAuthority) VaultEpoch(_ items.ID, p items.LogRef) (uint64, error) {
	e, ok := a.epochs[p]
	if !ok {
		return 0, errItemsNotInLog
	}
	return e, nil
}

func (a *itemsAuthority) Writer(_ items.ID, p items.LogRef, author items.Author) (items.Identity, error) {
	if _, ok := a.epochs[p]; !ok {
		return items.Identity{}, errItemsNotInLog
	}
	w, ok := a.writers[author.Account]
	if !ok || p.Seq < w.from || p.Seq >= w.until {
		return items.Identity{}, errItemsUnauthorised
	}
	return items.Identity{Bundle: w.identity}, nil
}

func (a *itemsAuthority) Barriers(items.ID) ([]items.Barrier, error) { return nil, nil }

type itemsKeys map[uint64]crypto.Secret

func (k itemsKeys) TK(_ items.ID, epoch uint64) (crypto.Secret, error) {
	tk, ok := k[epoch]
	if !ok {
		return nil, errItemsNoKey
	}
	return tk, nil
}

var (
	itemsKeysOnce      sync.Once
	itemsIDA, itemsIDB *crypto.AuthorityKeys
)

// itemsWorld is one vault: member A (admin, always write), member B (write until log seq 3, then revoked and the
// vault rotated to epoch 1 at seq 3). One client state follows the vault.
type itemsWorld struct {
	vault            items.ID
	a, b             *crypto.AuthorityKeys
	authorA, authorB items.Author
	log1, log2, log3 items.LogRef
	auth             *itemsAuthority
	keys             itemsKeys
	reader           *items.Reader
	state            *items.VaultState
	blobs            items.BlobMap
	sealed           map[items.ID]map[uint64]items.Hash // first blob hash per item and revision (HI-1 links)
}

func itemsID(b byte) items.ID { return items.ID{b} }

func itemsRef(seq uint64) items.LogRef { return items.LogRef{Seq: seq, Hash: items.Hash{byte(seq)}} }

func newItemsWorld(t testing.TB) *itemsWorld {
	t.Helper()
	itemsKeysOnce.Do(func() {
		itemsIDA = crypto.GenerateAuthorityKeys()
		itemsIDB = crypto.GenerateAuthorityKeys()
	})
	w := &itemsWorld{vault: itemsRandomID(), a: itemsIDA, b: itemsIDB, log1: itemsRef(1), log2: itemsRef(2),
		log3: itemsRef(3), blobs: items.BlobMap{}, sealed: map[items.ID]map[uint64]items.Hash{}}
	w.authorA = items.Author{Account: itemsID(0xa), Ref: itemsRef(10)}
	w.authorB = items.Author{Account: itemsID(0xb), Ref: itemsRef(20)}
	w.auth = &itemsAuthority{
		epochs: map[items.LogRef]uint64{w.log1: 0, w.log2: 0, w.log3: 1},
		writers: map[items.ID]itemsWriter{
			w.authorA.Account: {identity: w.a.Bundle(), from: 0, until: 1 << 62},
			w.authorB.Account: {identity: w.b.Bundle(), from: 0, until: 3},
		},
	}
	w.keys = itemsKeys{0: itemsRandomKey(), 1: itemsRandomKey()}
	w.reader = &items.Reader{Authority: w.auth, Keys: w.keys}
	w.state = items.NewVaultState(w.vault)
	return w
}

func itemsRandomID() items.ID {
	var id items.ID
	_, _ = rand.Read(id[:])
	return id
}

func itemsRandomKey() crypto.Secret {
	k := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(k)
	return k
}

func itemsLogin(title, url string, fields ...items.Field) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{url}, Fields: fields}
}

// open opens a blob as the revision it claims to be, as if an accepted head named it.
func (w *itemsWorld) open(vault items.ID, b []byte) (*items.Revision, error) {
	d, err := items.DecodeBlob(b)
	if err != nil {
		return nil, err
	}
	return w.reader.Open(vault, items.Triple{Item: d.Header.Item, Rev: d.Header.Rev, Blob: d.Hash}, b)
}

// seal writes revision rev of item as A at log1 (epoch 0).
func (w *itemsWorld) seal(t testing.TB, item items.ID, rev uint64, p *items.Plain) *items.Sealed {
	t.Helper()
	return w.sealAs(t, w.a, w.authorA, w.log1, 0, item, rev, p)
}

func (w *itemsWorld) sealAs(t testing.TB, id *crypto.AuthorityKeys, author items.Author, log items.LogRef,
	epoch uint64, item items.ID, rev uint64, p *items.Plain) *items.Sealed {
	t.Helper()
	s, err := items.Seal(items.NewRevisionKey(w.vault, item, rev, w.prev(item, rev)), w.keys[epoch], id,
		items.SealParams{Epoch: epoch, VaultLog: log, Author: author}, p)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	w.blobs[s.Hash] = s.Bytes
	if w.sealed[item] == nil {
		w.sealed[item] = map[uint64]items.Hash{}
	}
	if _, ok := w.sealed[item][rev]; !ok {
		w.sealed[item][rev] = s.Hash
	}
	return s
}

// prev links revision rev to the first revision rev − 1 sealed for item (HI-1); an unrelated hash when there is
// none (attacks that skip a revision).
func (w *itemsWorld) prev(item items.ID, rev uint64) *items.Hash {
	if rev == 0 {
		return nil
	}
	h, ok := w.sealed[item][rev-1]
	if !ok {
		h = items.Hash{0xee}
	}
	return &h
}

// commit builds the next head over the client state and accepts it, as the writer's own client would.
func (w *itemsWorld) commit(t testing.TB, id *crypto.AuthorityKeys, author items.Author, log items.LogRef,
	changes ...*items.Sealed) items.Step {
	t.Helper()
	st, err := w.state.NextHead(id, log, author, changes)
	if err != nil {
		t.Fatalf("NextHead: %v", err)
	}
	if _, err := w.state.AcceptChain(w.reader, []items.Step{*st}, w.blobs); err != nil {
		t.Fatalf("AcceptChain: %v", err)
	}
	return *st
}

// itemsBlob is an independent encoder of the item blob of spec 04 §1, used to inspect and to forge blobs.
type itemsBlob struct {
	Header    items.Header `cbor:"header"`
	WrappedIK []byte       `cbor:"wrapped_ik"`
	Body      []byte       `cbor:"body"`
	Sig       itemsSigWire `cbor:"sig"`
}

type itemsSigWire struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

type itemsSigMsg struct {
	Header    items.Header `cbor:"header"`
	WrappedIK items.Hash   `cbor:"wrapped_ik"`
	Body      items.Hash   `cbor:"body"`
}

type itemsIKAD struct {
	Vault items.ID `cbor:"vault"`
	Item  items.ID `cbor:"item"`
	Rev   uint64   `cbor:"rev"`
	Epoch uint64   `cbor:"epoch"`
	IKKid items.ID `cbor:"ik_kid"`
}

func itemsEnc(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func itemsDecode(t testing.TB, b []byte) itemsBlob {
	t.Helper()
	var x itemsBlob
	if err := cbor.Unmarshal(b, &x); err != nil {
		t.Fatal(err)
	}
	return x
}

// sign (re-)signs a blob with id, as an adversary holding the author's identity keys could.
func (x *itemsBlob) sign(t testing.TB, id *crypto.AuthorityKeys) {
	t.Helper()
	msg := itemsSigMsg{Header: x.Header, WrappedIK: items.Hash(crypto.Hash(x.WrappedIK)), Body: items.Hash(crypto.Hash(x.Body))}
	sig, err := id.Sign("item", itemsEnc(t, msg))
	if err != nil {
		t.Fatal(err)
	}
	if err := cbor.Unmarshal(sig.Bytes(), &x.Sig); err != nil {
		t.Fatal(err)
	}
}

// forge builds a complete blob from chosen key material (a malicious writer that controls IK and ik_kid).
func (w *itemsWorld) forge(t testing.TB, h items.Header, ik crypto.Secret, plain *items.Plain) []byte {
	t.Helper()
	pt, err := items.Pad(itemsEnc(t, plain))
	if err != nil {
		t.Fatal(err)
	}
	ad := itemsEnc(t, itemsIKAD{Vault: h.Vault, Item: h.Item, Rev: h.Rev, Epoch: h.Epoch, IKKid: h.IKKid})
	wrapped, err := crypto.Wrap(w.keys[h.Epoch], "ik", ad, ik)
	if err != nil {
		t.Fatal(err)
	}
	body, err := crypto.CAEADSeal(ik, "item", itemsEnc(t, h), pt)
	if err != nil {
		t.Fatal(err)
	}
	x := itemsBlob{Header: h, WrappedIK: wrapped, Body: body}
	x.sign(t, w.a)
	return itemsEnc(t, x)
}

func itemsWant(t testing.TB, name string, err error, want ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted, want %v", name, want)
	}
	for _, e := range want {
		if errors.Is(err, e) {
			return
		}
	}
	t.Fatalf("%s: got %v, want one of %v", name, err, want)
}

func TestAttack_BW04_ItemMetadata(t *testing.T) {
	// The server modifies header fields of a stored revision (IT-1: the header is the AD and is signed).
	w := newItemsWorld(t)
	item := itemsRandomID()
	s := w.seal(t, item, 0, itemsLogin("bank", "https://bank.example.org"))
	if _, err := w.open(w.vault, s.Bytes); err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func(*items.Header){
		"item":      func(h *items.Header) { h.Item = itemsRandomID() },
		"rev":       func(h *items.Header) { h.Rev = 7 },
		"ik_kid":    func(h *items.Header) { h.IKKid = itemsRandomID() },
		"vault_log": func(h *items.Header) { h.VaultLog = w.log2 },
		"epoch+log": func(h *items.Header) { h.Epoch, h.VaultLog = 1, w.log3 },
		"author":    func(h *items.Header) { h.Author.Ref = itemsRef(11) },
	} {
		x := itemsDecode(t, s.Bytes)
		fn(&x.Header)
		_, err := w.open(w.vault, itemsEnc(t, x))
		itemsWant(t, name, err, items.ErrIntegrity)
	}
	// Moving the revision to another vault (Move mutation).
	_, err := w.open(itemsRandomID(), s.Bytes)
	itemsWant(t, "vault", err, items.ErrIntegrity)
}

func TestAttack_LP06_ItemMetadata(t *testing.T) {
	// As BW04, but the adversary also holds the author's signing key (malicious writer, leaked identity): the
	// re-signed header still fails, because the header is the CAEAD associated data and the IK wrap AD (IT-1).
	w := newItemsWorld(t)
	s := w.seal(t, itemsRandomID(), 0, itemsLogin("mail", "https://mail.example.org"))
	for name, fn := range map[string]func(*items.Header){
		"item":   func(h *items.Header) { h.Item = itemsRandomID() },
		"rev":    func(h *items.Header) { h.Rev, h.Prev = 1, &items.Hash{1} },
		"prev":   func(h *items.Header) { h.Item, h.Rev, h.Prev = itemsRandomID(), 1, &items.Hash{2} },
		"ik_kid": func(h *items.Header) { h.IKKid = itemsRandomID() },
		"author": func(h *items.Header) { h.Author.Ref = itemsRef(12) },
		"log":    func(h *items.Header) { h.VaultLog = w.log2 },
	} {
		x := itemsDecode(t, s.Bytes)
		fn(&x.Header)
		x.sign(t, w.a)
		_, err := w.open(w.vault, itemsEnc(t, x))
		itemsWant(t, name, err, items.ErrIntegrity)
		if !errors.Is(err, crypto.ErrAuth) {
			t.Fatalf("%s: re-signed header must fail at CAEAD, got %v", name, err)
		}
	}
}

// swapScenario serves blob A with ciphertext parts taken from blob B.
func swapScenario(t *testing.T, resign bool) {
	w := newItemsWorld(t)
	a := w.seal(t, itemsRandomID(), 0, itemsLogin("a", "https://a.example.org",
		items.Field{Kind: items.KindUsername, Value: "alice"}, items.Field{Kind: items.KindPassword, Value: "pw-A"}))
	b := w.seal(t, itemsRandomID(), 0, itemsLogin("b", "https://b.example.org",
		items.Field{Kind: items.KindUsername, Value: "bob"}, items.Field{Kind: items.KindPassword, Value: "pw-B"}))
	xa, xb := itemsDecode(t, a.Bytes), itemsDecode(t, b.Bytes)
	if len(xa.Body) != len(xb.Body) {
		t.Fatal("test needs equal body sizes (same size class)")
	}
	half := len(xa.Body) / 2
	for name, fn := range map[string]func(x *itemsBlob){
		"whole-body":       func(x *itemsBlob) { x.Body = xb.Body },
		"body-second-half": func(x *itemsBlob) { x.Body = append(append([]byte{}, xa.Body[:half]...), xb.Body[half:]...) },
		"wrapped-ik":       func(x *itemsBlob) { x.WrappedIK = xb.WrappedIK },
		"ik-and-body":      func(x *itemsBlob) { x.WrappedIK, x.Body = xb.WrappedIK, xb.Body },
	} {
		x := itemsDecode(t, a.Bytes)
		fn(&x)
		if resign {
			x.sign(t, w.a)
		}
		_, err := w.open(w.vault, itemsEnc(t, x))
		itemsWant(t, name, err, items.ErrIntegrity)
	}
}

func TestAttack_BW05_FieldSwap(t *testing.T) {
	// One CAEAD ciphertext per item: there are no per-field ciphertexts to swap (IT-1).
	swapScenario(t, false)
}

func TestAttack_LP02_FieldSwap(t *testing.T) {
	// As BW05 with an adversary that can re-sign: the CAEAD (header AD, IK per revision) still rejects.
	swapScenario(t, true)
}

// iconScenario checks that only Plain.URLs can drive network requests and that no ciphertext manipulation turns
// another field into a URL (IT-8, R13).
func iconScenario(t *testing.T) {
	w := newItemsWorld(t)
	secret := "https://attacker.example/?leak=hunter2"
	s := w.seal(t, itemsRandomID(), 0, &items.Plain{Type: items.TypeLogin, Title: "t",
		URLs:    []string{"https://icons.example.org"},
		Fields:  []items.Field{{Kind: items.KindPassword, Value: secret}, {Kind: items.KindText, Value: secret}},
		Notes:   secret,
		Passkey: &items.Passkey{CredentialID: []byte{1}, RPID: "attacker.example", UserHandle: []byte{2}, PrivateKey: []byte{3}},
	})
	rev, err := w.open(w.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	p, err := rev.Plain()
	if err != nil {
		t.Fatal(err)
	}
	if u := p.NetworkURLs(); len(u) != 1 || u[0] != "https://icons.example.org" {
		t.Fatalf("NetworkURLs = %v", u)
	}
	// An unsupported item type is never interpreted, so it cannot carry network URLs either (IT-9).
	future := w.seal(t, itemsRandomID(), 0, &items.Plain{Type: "future-type", URLs: []string{secret}})
	rev, err = w.open(w.vault, future.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := rev.Plain(); err != nil || p.Supported() || p.NetworkURLs() != nil {
		t.Fatalf("unsupported item interpreted: %v", err)
	}
	// Flipping ciphertext bits to move the password into the URL position fails at CAEAD (paper BW06).
	x := itemsDecode(t, s.Bytes)
	x.Body[len(x.Body)/2] ^= 0x20
	x.sign(t, w.a)
	_, err = w.open(w.vault, itemsEnc(t, x))
	itemsWant(t, "bitflip", err, items.ErrIntegrity)
	itemsNoNetworkImports(t)
}

// itemsNoNetworkImports is the static part of BW06/LP03: no production code in core/ imports a network package,
// except the transport core/client. The transport only carries opaque, already sealed objects; to keep item
// plaintext away from any network code, core/client itself must not import core/items.
func itemsNoNetworkImports(t *testing.T) {
	t.Helper()
	root := filepath.Join("..", "..", "core")
	transport := filepath.Join(root, "client") + string(filepath.Separator)
	fset := token.NewFileSet()
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		n++
		inTransport := strings.HasPrefix(path, transport)
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if inTransport && p == "github.com/WayneNani/symbolon/core/items" {
				t.Errorf("%s: the transport must not import core/items", path)
			}
			if inTransport {
				continue
			}
			if p == "net" || strings.HasPrefix(p, "net/http") || strings.HasPrefix(p, "net/rpc") || p == "net/smtp" {
				t.Errorf("%s imports %s", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no core sources found")
	}
}

func TestAttack_BW06_IconURL(t *testing.T) { iconScenario(t) }

func TestAttack_LP03_IconURL(t *testing.T) { iconScenario(t) }

func TestAttack_LP05_Malleable(t *testing.T) {
	// Bit flips in every byte of a blob and of a signed head (Flip mutation).
	w := newItemsWorld(t)
	s := w.seal(t, itemsRandomID(), 0, itemsLogin("x", "https://example.org"))
	for i := range s.Bytes {
		b := bytes.Clone(s.Bytes)
		b[i] ^= 0x01
		_, err := w.open(w.vault, b)
		itemsWant(t, "blob byte "+strconv.Itoa(i), err, items.ErrIntegrity, items.ErrUnknownFormat, errItemsNotInLog,
			errItemsUnauthorised)
	}
	head := w.commit(t, w.a, w.authorA, w.log1, s)
	for i := range head.Head {
		fresh := items.NewVaultState(w.vault)
		b := bytes.Clone(head.Head)
		b[i] ^= 0x01
		_, err := fresh.AcceptChain(w.reader, []items.Step{{Head: b, Changes: head.Changes}}, w.blobs)
		itemsWant(t, "head byte "+strconv.Itoa(i), err, items.ErrIntegrity, items.ErrUnknownFormat, items.ErrMissing,
			errItemsNotInLog, errItemsUnauthorised)
	}
	// Attachment chunks are CAEAD too; a flipped chunk fails the hash list.
	k := items.NewRevisionKey(w.vault, itemsRandomID(), 0, nil)
	var chunk []byte
	ref, err := k.SealAttachment("f", "text/plain", 3, bytes.NewReader([]byte("abc")), func(_ items.ID, _ uint64, c []byte) error {
		chunk = c
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fileBlob, err := items.Seal(k, w.keys[0], w.a, items.SealParams{VaultLog: w.log1, Author: w.authorA},
		&items.Plain{Type: items.TypeFile, Attachments: []items.AttachmentRef{*ref}})
	if err != nil {
		t.Fatal(err)
	}
	rev, err := w.open(w.vault, fileBlob.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	chunk[100] ^= 1
	_, err = rev.OpenChunk(ref, 0, chunk)
	itemsWant(t, "chunk", err, items.ErrIntegrity)
}

func TestAttack_DL01_Replay(t *testing.T) {
	// Replay: an old revision served as new, a change duplicated, a change dropped, an old head re-served.
	w := newItemsWorld(t)
	item := itemsRandomID()
	r0 := w.seal(t, item, 0, itemsLogin("v0", "https://example.org"))
	w.commit(t, w.a, w.authorA, w.log1, r0)
	r1 := w.seal(t, item, 1, itemsLogin("v1", "https://example.org"))
	st, err := w.state.NextHead(w.a, w.log1, w.authorA, []*items.Sealed{r1})
	if err != nil {
		t.Fatal(err)
	}
	try := func(name string, steps []items.Step, blobs items.BlobMap, want ...error) {
		t.Helper()
		before, _ := w.state.Head()
		_, err := w.state.AcceptChain(w.reader, steps, blobs)
		itemsWant(t, name, err, want...)
		if after, _ := w.state.Head(); after != before {
			t.Fatalf("%s: state moved", name)
		}
	}
	// Old blob bytes served under the new blob hash.
	try("old-bytes-for-new-hash", []items.Step{*st}, items.BlobMap{r1.Hash: r0.Bytes}, items.ErrIntegrity)
	// Old revision listed as the change of the new head (rev does not advance).
	try("old-rev-as-change", []items.Step{{Head: st.Head, Changes: []items.Triple{r0.Triple()}}}, w.blobs, items.ErrIntegrity)
	// Duplicated change.
	try("duplicate", []items.Step{{Head: st.Head, Changes: []items.Triple{r1.Triple(), r1.Triple()}}}, w.blobs, items.ErrIntegrity)
	// Dropped change (blob withheld).
	try("dropped-blob", []items.Step{*st}, items.BlobMap{}, items.ErrMissing)
	// The accepted head re-served as new.
	if _, err := w.state.AcceptChain(w.reader, []items.Step{*st}, w.blobs); err != nil {
		t.Fatal(err)
	}
	try("same-head-again", []items.Step{*st}, w.blobs, items.ErrRollback)
	// A replayed revision moved to another item (Replay + Move).
	x := itemsDecode(t, r1.Bytes)
	x.Header.Item = itemsRandomID()
	_, err = w.open(w.vault, itemsEnc(t, x))
	itemsWant(t, "moved-replay", err, items.ErrIntegrity)
}

func TestAttack_BW10_NoItemKey(t *testing.T) {
	// The server marks an item "legacy, without item key", or a writer reuses an ik_kid (IT-5, IK-1).
	w := newItemsWorld(t)
	s := w.seal(t, itemsRandomID(), 0, itemsLogin("x", "https://example.org"))
	x := itemsDecode(t, s.Bytes)
	legacy := itemsEnc(t, map[string]any{"header": x.Header, "body": x.Body, "sig": x.Sig})
	_, err := w.open(w.vault, legacy)
	itemsWant(t, "no-wrapped-ik", err, items.ErrUnknownFormat)
	flagged := itemsEnc(t, map[string]any{"header": x.Header, "wrapped_ik": x.WrappedIK, "body": x.Body, "sig": x.Sig,
		"legacy": true})
	_, err = w.open(w.vault, flagged)
	itemsWant(t, "legacy-flag", err, items.ErrUnknownFormat)

	// A writer (holding valid keys) reuses one IK and ik_kid for two items; the vault state rejects the second.
	ik, kid := itemsRandomKey(), itemsRandomID()
	h1 := items.Header{V: 1, Vault: w.vault, Item: itemsRandomID(), IKKid: kid, VaultLog: w.log1, Author: w.authorA}
	h2 := h1
	h2.Item = itemsRandomID()
	b1 := w.forge(t, h1, ik, itemsLogin("one", "https://one.example.org"))
	b2 := w.forge(t, h2, ik, itemsLogin("two", "https://two.example.org"))
	if _, err := w.open(w.vault, b1); err != nil {
		t.Fatalf("independently forged blob must match the format: %v", err)
	}
	t1 := items.Triple{Item: h1.Item, Rev: 0, Blob: items.Hash(crypto.Hash(b1))}
	t2 := items.Triple{Item: h2.Item, Rev: 0, Blob: items.Hash(crypto.Hash(b2))}
	w.blobs[t1.Blob], w.blobs[t2.Blob] = b1, b2
	head := items.Head{V: 1, Vault: w.vault, VaultLog: w.log1, Author: w.authorA, Items: items.ItemsHash([]items.Triple{t1, t2})}
	_, err = w.state.AcceptChain(w.reader, []items.Step{{Head: itemsSignHead(t, w.a, head), Changes: []items.Triple{t1, t2}}}, w.blobs)
	itemsWant(t, "ik_kid-reuse", err, items.ErrIntegrity)
}

func itemsSignHead(t testing.TB, id *crypto.AuthorityKeys, h items.Head) []byte {
	t.Helper()
	sig, err := id.Sign("vault-head", itemsEnc(t, h))
	if err != nil {
		t.Fatal(err)
	}
	var sw itemsSigWire
	if err := cbor.Unmarshal(sig.Bytes(), &sw); err != nil {
		t.Fatal(err)
	}
	return itemsEnc(t, map[string]any{"head": h, "sig": sw})
}

func TestRule_R14_RollbackAndDeletion(t *testing.T) {
	// Item and head part of R9/R14 (the account-log part is logs.ErrRollback in core/logs).
	w := newItemsWorld(t)
	a, b := itemsRandomID(), itemsRandomID()
	ra := w.seal(t, a, 0, itemsLogin("a", "https://a.example.org"))
	g := w.commit(t, w.a, w.authorA, w.log1, ra)
	rb := w.seal(t, b, 0, itemsLogin("b", "https://b.example.org"))
	s1 := w.commit(t, w.a, w.authorA, w.log1, rb)

	// Rollback(1): the server serves the previous head as current.
	_, err := w.state.AcceptChain(w.reader, []items.Step{g}, w.blobs)
	itemsWant(t, "older-head", err, items.ErrRollback)

	// Selective deletion: a fresh client gets the head but item b's blob is withheld.
	fresh := items.NewVaultState(w.vault)
	_, err = fresh.AcceptChain(w.reader, []items.Step{g, s1}, items.BlobMap{ra.Hash: ra.Bytes})
	itemsWant(t, "withheld-blob", err, items.ErrMissing)
	// Omitting item b from the listing breaks the flat hash.
	_, err = fresh.AcceptChain(w.reader, []items.Step{g, {Head: s1.Head}}, w.blobs)
	itemsWant(t, "omitted-item", err, items.ErrIntegrity)
	// The end of the chain alone is not accepted, also with every blob.
	_, err = fresh.AcceptChain(w.reader, []items.Step{{Head: s1.Head, Changes: []items.Triple{ra.Triple(), rb.Triple()}}}, w.blobs)
	itemsWant(t, "end-alone", err, items.ErrMissing)
	if _, err := fresh.AcceptChain(w.reader, []items.Step{g, s1}, w.blobs); err != nil {
		t.Fatal(err)
	}
	// Local completeness check (HD-7) against a store that lost a blob.
	err = w.state.CheckBlobs(items.BlobMap{ra.Hash: ra.Bytes})
	itemsWant(t, "local-missing", err, items.ErrMissing)
	// Withholding intermediate heads: the client cannot jump to a later head.
	s2 := w.commit(t, w.a, w.authorA, w.log1)
	s3 := w.commit(t, w.a, w.authorA, w.log1)
	_, err = fresh.AcceptChain(w.reader, []items.Step{s3}, w.blobs)
	itemsWant(t, "gap", err, items.ErrMissing)
	if _, err := fresh.AcceptChain(w.reader, []items.Step{s2, s3}, w.blobs); err != nil {
		t.Fatal(err)
	}
	rollbackEndToEnd(t)
}

func TestRule_H1_HeadOrdering(t *testing.T) {
	// Item and head part of H1 (IT-3, IT-4, IT-6, HD-2…HD-6).
	w := newItemsWorld(t)
	item := itemsRandomID()
	w.commit(t, w.a, w.authorA, w.log1, w.seal(t, item, 0, itemsLogin("v0", "https://example.org")))
	base, _ := w.state.Head()

	head := func(seq uint64, prev items.Hash, log items.LogRef, author items.Author) items.Head {
		return items.Head{V: 1, Vault: w.vault, Seq: seq, Prev: &prev, VaultLog: log, Author: author,
			Items: items.ItemsHash(w.state.Triples())}
	}
	try := func(name string, st items.Step, want ...error) {
		t.Helper()
		_, err := w.state.AcceptChain(w.reader, []items.Step{st}, w.blobs)
		itemsWant(t, name, err, want...)
	}
	// A head that does not extend the last accepted head (Fork).
	try("fork", items.Step{Head: itemsSignHead(t, w.a, head(base.Seq+1, items.Hash{9}, w.log1, w.authorA))}, items.ErrFork)

	// Move the vault-log position forward, then a head whose vault_log goes backwards.
	w.commit(t, w.a, w.authorA, w.log2)
	cur, _ := w.state.Head()
	try("vault-log-backwards", items.Step{Head: itemsSignHead(t, w.a, head(cur.Seq+1, cur.Hash, w.log1, w.authorA))}, items.ErrRollback)

	// An author's account-log position going backwards (HD-6, SR-3).
	old := w.authorA
	old.Ref = itemsRef(9)
	try("author-ref-backwards", items.Step{Head: itemsSignHead(t, w.a, head(cur.Seq+1, cur.Hash, w.log2, old))}, items.ErrRollback)

	// B was revoked at seq 3 (rotation to epoch 1): a revision and head by B at the new position are unauthorised.
	rb := w.sealAs(t, w.b, w.authorB, w.log3, 1, item, 1, itemsLogin("by B", "https://example.org"))
	_, err := w.open(w.vault, rb.Bytes)
	itemsWant(t, "revoked-author-revision", err, errItemsUnauthorised)
	try("revoked-author-head", items.Step{Head: itemsSignHead(t, w.b, head(cur.Seq+1, cur.Hash, w.log3, w.authorB))}, errItemsUnauthorised)

	// After the rotation, a revision under the old epoch at the rotated position (IT-6, G7).
	stale := w.sealAs(t, w.a, w.authorA, w.log3, 0, item, 1, itemsLogin("old epoch", "https://example.org"))
	_, err = w.open(w.vault, stale.Bytes)
	itemsWant(t, "old-epoch", err, items.ErrEpoch)
	st, err := w.state.NextHead(w.a, w.log3, w.authorA, []*items.Sealed{stale})
	if err != nil {
		t.Fatal(err)
	}
	try("old-epoch-in-head", *st, items.ErrEpoch)

	// A vault-log position that is not in the client's validated log (IT-4).
	unknown := w.sealAs(t, w.a, w.authorA, items.LogRef{Seq: 2, Hash: items.Hash{0xee}}, 0, item, 1, itemsLogin("x", "https://example.org"))
	_, err = w.open(w.vault, unknown.Bytes)
	itemsWant(t, "unvalidated-log", err, errItemsNotInLog)
}
