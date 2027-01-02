package items

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// sealPadded builds a blob around an arbitrary padded plaintext (a writer that ignores IT-2).
// openBlob opens a blob as the revision it claims to be, as if an accepted head named it.
func openBlob(r *Reader, vault ID, b []byte) (*Revision, error) {
	d, err := DecodeBlob(b)
	if err != nil {
		return nil, err
	}
	return r.Open(vault, Triple{Item: d.Header.Item, Rev: d.Header.Rev, Blob: d.Hash}, b)
}

func (f *fixture) sealPadded(t testing.TB, item ID, padded []byte) []byte {
	t.Helper()
	k := NewRevisionKey(f.vault, item, 0, nil)
	h := Header{V: 1, Vault: f.vault, Item: item, IKKid: k.kid, VaultLog: f.log1, Author: f.authorA}
	wrapped, err := crypto.Wrap(f.keys[0], labelIK, h.ikAD(), k.ik)
	if err != nil {
		t.Fatal(err)
	}
	body, err := crypto.CAEADSeal(k.ik, labelItem, encode(t, h), padded)
	if err != nil {
		t.Fatal(err)
	}
	w := blobWire{Header: h, WrappedIK: wrapped, Body: body}
	resignBlob(t, &w, f.idA)
	return encode(t, w)
}

func TestSealOpen(t *testing.T) { // IT-1
	f := newFixture(t)
	item := randomID()
	pl := fullLogin()
	pl.Attachments = nil
	s := f.seal(t, item, 0, pl)
	if s.Triple() != (Triple{Item: item, Rev: 0, Blob: hash(s.Bytes)}) {
		t.Fatal("triple")
	}
	rev, err := openBlob(f.reader, f.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if rev.Header != s.Header || rev.Triple() != s.Triple() {
		t.Fatal("header or triple differs")
	}
	p, err := rev.Plain()
	if err != nil || p.Title != "Example" {
		t.Fatalf("plain: %v", err)
	}
	b, err := DecodeBlob(s.Bytes)
	if err != nil || b.Hash != s.Hash {
		t.Fatalf("decode: %v", err)
	}
	if len(s.Bytes) > 8<<10 {
		t.Fatalf("blob unexpectedly large: %d", len(s.Bytes))
	}
}

// TestRule_MV4_SameContent: two items of different vault and id with the same plaintext have the same content; any other
// plaintext is another one.
func TestRule_MV4_SameContent(t *testing.T) {
	f, g := newFixture(t), newFixture(t)
	open := func(f *fixture, title string) *Revision {
		t.Helper()
		rev, err := openBlob(f.reader, f.vault, f.seal(t, randomID(), 0, &Plain{Type: TypeNote, Title: title}).Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}
	a := open(f, "Mail")
	if !a.SameContent(open(g, "Mail")) || a.SameContent(open(g, "mail")) || a.SameContent(nil) {
		t.Fatal("same content")
	}
}

func TestSealErrors(t *testing.T) {
	f := newFixture(t)
	params := SealParams{VaultLog: f.log1, Author: f.authorA}
	k := NewRevisionKey(f.vault, ID{1}, 0, nil)
	if _, err := Seal(k, f.keys[0], f.idA, params, login("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(k, f.keys[0], f.idA, params, login("a")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("IT-5/key-reuse: %v", err)
	}
	k = NewRevisionKey(f.vault, ID{1}, 0, nil)
	if _, err := Seal(k, f.keys[0], f.idA, params, &Plain{Type: ""}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("schema: %v", err)
	}
	if _, err := Seal(k, f.keys[0], f.idA, params, &Plain{Type: TypeNote, Notes: strings.Repeat("x", MaxPlain)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("IT-2/too-large: %v", err)
	}
	other := NewRevisionKey(f.vault, ID{1}, 0, nil)
	ref, err := other.SealAttachment("a.txt", "text/plain", 3, bytes.NewReader([]byte("abc")), func(ID, uint64, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(k, f.keys[0], f.idA, params, &Plain{Type: TypeFile, Attachments: []AttachmentRef{*ref}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("AT-K1/foreign-attachment-key: %v", err)
	}
	if _, err := Seal(k, crypto.Secret{1}, f.idA, params, login("a")); !errorsIs(err, ErrInvalid, crypto.ErrKeySize) {
		t.Fatalf("tk size: %v", err)
	}
	if k.used {
		t.Fatal("failed seal consumed the key")
	}
	if k.Kid() != k.kid {
		t.Fatal("kid")
	}
}

// TestDecodeBlobHeader: a header of another version is an unknown format; any other deviation from the v1 header is
// damage.
func TestDecodeBlobHeader(t *testing.T) {
	f := newFixture(t)
	s := f.seal(t, ID{1}, 0, login("a"))
	w := decodeWire(t, s.Bytes)
	with := func(k string, v any) []byte {
		h := map[string]any{"v": uint64(1), "vault": s.Header.Vault[:], "item": s.Header.Item[:], "rev": uint64(0),
			"prev": (*Hash)(nil), "epoch": s.Header.Epoch, "ik_kid": s.Header.IKKid[:], "vault_log": s.Header.VaultLog,
			"author": s.Header.Author}
		h[k] = v
		if v == nil {
			delete(h, k)
		}
		return encode(t, map[string]any{"header": h, "wrapped_ik": w.WrappedIK, "body": w.Body, "sig": w.Sig})
	}
	if !bytes.Equal(with("v", uint64(1)), s.Bytes) {
		t.Fatal("generic map encoding differs from the blob")
	}
	for name, tc := range map[string]struct {
		b    []byte
		want error
	}{
		"missing-key":        {with("epoch", nil), ErrIntegrity},
		"extra-key":          {with("cipher", "aes-cbc"), ErrIntegrity},
		"G5/version-0":       {with("v", uint64(0)), ErrUnknownFormat},
		"version-negative":   {with("v", int64(-1)), ErrUnknownFormat},
		"version-text":       {with("v", "1"), ErrUnknownFormat},
		"version-missing":    {with("v", nil), ErrUnknownFormat},
		"short-vault":        {with("vault", []byte{1, 2}), ErrIntegrity},
		"rev-as-text":        {with("rev", "0"), ErrIntegrity},
		"HI-1/rev-no-prev":   {with("rev", uint64(1)), ErrIntegrity},
		"HI-1/prev-at-rev-0": {with("prev", &Hash{1}), ErrIntegrity},
	} {
		if _, err := DecodeBlob(tc.b); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestDecodeBlobFormat(t *testing.T) { // BW10, BW11
	f := newFixture(t)
	s := f.seal(t, ID{1}, 0, login("a"))
	w := decodeWire(t, s.Bytes)
	legacy := map[string]any{"header": w.Header, "body": w.Body, "sig": w.Sig}
	cbc := map[string]any{"header": w.Header, "wrapped_ik": w.WrappedIK, "body": w.Body, "sig": w.Sig, "iv": []byte{1}}
	hdr := map[string]any{"v": uint64(2), "vault": w.Header.Vault[:]}
	type oldHeader struct {
		V     uint64 `cbor:"v"`
		Vault ID     `cbor:"vault"`
	}
	for name, tc := range map[string]struct {
		b    []byte
		want error
	}{
		"too-large":            {make([]byte, MaxBlobSize+1), ErrIntegrity},
		"not-cbor":             {[]byte{0x5f}, ErrIntegrity},
		"BW10/no-item-key":     {encode(t, legacy), ErrUnknownFormat},
		"BW11/extra-cbc-field": {encode(t, cbc), ErrUnknownFormat},
		"BW11/raw-bytes":       {encode(t, []byte("Salted__0123456789abcdef")), ErrUnknownFormat},
		"G5/header-v2":         {encode(t, map[string]any{"header": hdr, "wrapped_ik": w.WrappedIK, "body": w.Body, "sig": w.Sig}), ErrUnknownFormat},
		"header-not-map":       {encode(t, map[string]any{"header": uint64(1), "wrapped_ik": w.WrappedIK, "body": w.Body, "sig": w.Sig}), ErrUnknownFormat},
		"header-missing-keys":  {encode(t, map[string]any{"header": oldHeader{V: 1}, "wrapped_ik": w.WrappedIK, "body": w.Body, "sig": w.Sig}), ErrIntegrity},
		"body-as-text":         {encode(t, map[string]any{"header": w.Header, "wrapped_ik": w.WrappedIK, "body": "x", "sig": w.Sig}), ErrIntegrity},
		"SG-1/short-ed25519":   {mutateBlob(t, s.Bytes, func(w *blobWire) { w.Sig.Ed = w.Sig.Ed[1:] }), ErrIntegrity},
		"SG-1/short-mldsa":     {mutateBlob(t, s.Bytes, func(w *blobWire) { w.Sig.ML = w.Sig.ML[1:] }), crypto.ErrSignature},
	} {
		if _, err := DecodeBlob(tc.b); !errorsIs(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestOpenRules(t *testing.T) {
	f := newFixture(t)
	f.auth.positions[ref(4, 4)] = 2 // epoch without a key
	item := randomID()
	good := f.seal(t, item, 0, login("a"))
	other := f.seal(t, randomID(), 0, login("b"))
	ow := decodeWire(t, other.Bytes)
	noKey, err := Seal(NewRevisionKey(f.vault, item, 0, nil), randomKey(), f.idA, SealParams{Epoch: 2, VaultLog: ref(4, 4), Author: f.authorA}, login("a"))
	if err != nil {
		t.Fatal(err)
	}
	resigned := func(fn func(*blobWire)) []byte {
		return mutateBlob(t, good.Bytes, func(w *blobWire) { fn(w); resignBlob(t, w, f.idA) })
	}
	for name, tc := range map[string]struct {
		vault ID
		blob  []byte
		want  []error
	}{
		"decode":                {f.vault, []byte{0xff}, []error{ErrIntegrity}},
		"BW04/other-vault":      {randomID(), good.Bytes, []error{ErrIntegrity}},
		"IT-4/unknown-log":      {f.vault, f.sealAs(t, item, 0, login("a"), f.idA, f.authorA, ref(1, 9), 0).Bytes, []error{errFakeLog}},
		"IT-6/old-epoch":        {f.vault, f.sealAs(t, item, 0, login("a"), f.idA, f.authorA, f.log3, 0).Bytes, []error{ErrEpoch}},
		"IT-6/future-epoch":     {f.vault, f.sealAs(t, item, 0, login("a"), f.idA, f.authorA, f.log1, 1).Bytes, []error{ErrEpoch}},
		"IT-3/no-write":         {f.vault, f.sealAs(t, item, 0, login("a"), f.idB, f.authorB, f.log3, 1).Bytes, []error{errFakeNoWrite}},
		"IT-3/wrong-identity":   {f.vault, f.sealAs(t, item, 0, login("a"), f.idB, f.authorA, f.log1, 0).Bytes, []error{ErrIntegrity, crypto.ErrSignature}},
		"BW04/rev-changed":      {f.vault, mutateBlob(t, good.Bytes, func(w *blobWire) { w.Header.Rev, w.Header.Prev = 1, &Hash{1} }), []error{ErrIntegrity, crypto.ErrSignature}},
		"HI-1/rev-without-prev": {f.vault, mutateBlob(t, good.Bytes, func(w *blobWire) { w.Header.Rev = 1 }), []error{ErrIntegrity}},
		"HI-1/prev-at-rev0":     {f.vault, mutateBlob(t, good.Bytes, func(w *blobWire) { w.Header.Prev = &Hash{1} }), []error{ErrIntegrity}},
		"BW04/item-changed":     {f.vault, mutateBlob(t, good.Bytes, func(w *blobWire) { w.Header.Item = ID{9} }), []error{ErrIntegrity, crypto.ErrSignature}},
		"LP05/body-bit":         {f.vault, mutateBlob(t, good.Bytes, func(w *blobWire) { w.Body[100] ^= 1 }), []error{ErrIntegrity, crypto.ErrSignature}},
		"TK-missing":            {f.vault, noKey.Bytes, []error{errFakeNoKey}},
		"BW05/swapped-ik":       {f.vault, resigned(func(w *blobWire) { w.WrappedIK = ow.WrappedIK }), []error{ErrIntegrity, crypto.ErrAuth}},
		"BW05/swapped-body":     {f.vault, resigned(func(w *blobWire) { w.Body = ow.Body }), []error{ErrIntegrity, crypto.ErrAuth}},
		"IT-1/header-ik-kid":    {f.vault, resigned(func(w *blobWire) { w.Header.IKKid = ID{7} }), []error{ErrIntegrity, crypto.ErrAuth}},
		"IT-1/header-log-hash":  {f.vault, resigned(func(w *blobWire) { w.Header.Author.Ref.Seq++ }), []error{ErrIntegrity, crypto.ErrAuth}},
		"IT-2/bad-padding":      {f.vault, f.sealPadded(t, item, make([]byte, 256)), []error{ErrIntegrity}},
		"IT-2/no-class":         {f.vault, f.sealPadded(t, item, append([]byte{0x80}, make([]byte, 99)...)), []error{ErrIntegrity}},
	} {
		_, err := openBlob(f.reader, tc.vault, tc.blob)
		if !errorsIs(err, tc.want...) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	f.auth.failEpoch = true
	if _, err := openBlob(f.reader, f.vault, good.Bytes); !errors.Is(err, errFakeLog) {
		t.Fatalf("epoch lookup error: %v", err)
	}
}

// TestOpenAccepted (HD-7): the signature of an accepted triple is not verified again; its hash and everything else are.
func TestOpenAccepted(t *testing.T) {
	f := newFixture(t)
	f.auth.positions[ref(4, 4)] = 2
	item := randomID()
	good := f.seal(t, item, 0, login("a"))
	forged := mutateBlob(t, good.Bytes, func(w *blobWire) { w.Sig.Ed[0] ^= 1 })
	if _, err := openBlob(f.reader, f.vault, forged); !errors.Is(err, crypto.ErrSignature) {
		t.Fatalf("Open: %v", err)
	}
	t1 := good.Triple()
	at := func(h Hash) Triple { return Triple{Item: t1.Item, Rev: t1.Rev, Blob: h} }
	broken := mutateBlob(t, good.Bytes, func(w *blobWire) { w.Body[100] ^= 1 })
	out := f.reader.OpenAccepted(f.vault, []Triple{t1, at(hash(forged)), t1, at(hash(broken)), {Item: randomID(), Blob: t1.Blob}},
		[][]byte{good.Bytes, forged, forged, broken, good.Bytes})
	for i, want := range []error{nil, nil, ErrIntegrity, crypto.ErrAuth, ErrIntegrity} {
		if !errors.Is(out[i].Err, want) {
			t.Errorf("%d: %v, want %v", i, out[i].Err, want)
		}
	}
}
