package logs

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

func TestEntryRoundTrip(t *testing.T) {
	a := newAcct(t, 110)
	a.addAuthority("d1", AuthorityDevice, "d0")
	for _, e := range a.entries {
		b := e.Encode()
		d, err := Decode(b)
		ok0(t, err)
		if d.Hash() != e.Hash() || !bytes.Equal(d.Encode(), b) || !bytes.Equal(d.Core(), e.Core()) {
			t.Fatal("round trip")
		}
	}
	// Vault entry with signers, org_ref and proposal round-trips too.
	e, err := NewEntry(Draft{Log: LogID{Kind: KindOrg, ID: ID{1}}, Seq: 1, Prev: hashp(Hash{1}), Type: TypeAnchor,
		Body: AnchorBody{}, Signers: []Signer{{Account: ID{2}, Ref: LogRef{Seq: 3, Hash: Hash{4}}}},
		OrgRef: &LogRef{Seq: 1}, Proposal: &ProposalRef{ID: ID{5}, Expiry: 6}})
	ok0(t, err)
	e = e.Sign(key(1))
	d, err := Decode(e.Encode())
	ok0(t, err)
	if d.Hash() != e.Hash() || d.Ref().Seq != 1 {
		t.Fatal("full round trip")
	}
}

// TestDecodeEntries: the entries come in the served order; one that does not decode fails all.
func TestDecodeEntries(t *testing.T) {
	a := newAcct(t, 111)
	a.addAuthority("d1", AuthorityDevice, "d0")
	raw := [][]byte{a.entries[0].Encode(), a.entries[1].Encode()}
	got, err := DecodeEntries(raw)
	ok0(t, err)
	if len(got) != 2 || got[0].Hash() != a.entries[0].Hash() || got[1].Hash() != a.entries[1].Hash() {
		t.Fatalf("entries %v", got)
	}
	if got, err := DecodeEntries(append(raw, []byte{0xff})); got != nil || !errors.Is(err, ErrMalformed) {
		t.Fatalf("garbage: %v, %v", got, err)
	}
}

// TestRule_H2_EntryHashWithoutSignatures: adding or changing signatures never changes entry_hash (03 §1).
func TestRule_H2_EntryHashWithoutSignatures(t *testing.T) {
	a := newAcct(t, 120)
	e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
	h := e.Hash()
	if e.Sign(key(1)).Hash() != h || e.Sign(key(1), key(2)).Hash() != h || e.WithSigs(nil).Hash() != h {
		t.Fatal("signatures changed entry_hash")
	}
	// Vector: the hash is H(LABEL("log-entry") ‖ CBOR(EntryCore)).
	if h != Hash(crypto.Hash([]byte("symbolon/v1/log-entry"), e.Core())) {
		t.Fatal("entry hash construction")
	}
}

func TestDecodeRules(t *testing.T) {
	a := newAcct(t, 130)
	good := a.entries[0].Encode()
	reencode := func(mut func(m map[string]any)) []byte {
		var m map[string]any
		ok0(t, cbor.Unmarshal(good, &m))
		mut(m)
		b, err := cbor.Marshal(m)
		ok0(t, err)
		return b
	}
	manySigs := func(m map[string]any) {
		s := m["sigs"].([]any)
		for len(s) <= MaxSigs {
			s = append(s, s[0])
		}
		m["sigs"] = s
	}
	cases := []struct {
		name string
		in   []byte
		err  error
	}{
		{"LV-1_oversize", make([]byte, MaxEntrySize+1), ErrMalformed},
		{"LV-1_garbage", []byte{0xff}, ErrMalformed},
		{"LV-1_unknown_key", reencode(func(m map[string]any) { m["extra"] = 1 }), ErrMalformed},
		{"EV-2_version_above", reencode(func(m map[string]any) { m["v"] = Version + 1 }), ErrUnsupportedVersion},
		{"EV-2_later_key", reencode(func(m map[string]any) { m["v"], m["extra"] = Version+1, 1 }), ErrUnsupportedVersion},
		{"EV-2_version_text", reencode(func(m map[string]any) { m["v"] = "1" }), ErrMalformed},
		{"EV-2_no_version", reencode(func(m map[string]any) { delete(m, "v") }), ErrMalformed},
		{"LV-1_version_0", reencode(func(m map[string]any) { m["v"] = 0 }), ErrUnsupportedVersion},
		{"LV-1_kind", reencode(func(m map[string]any) { m["log"].(map[any]any)["kind"] = "group" }), ErrMalformed},
		{"LV-1_id_length", reencode(func(m map[string]any) { m["log"].(map[any]any)["id"] = []byte{1} }), ErrMalformed},
		{"LV-1_sig_container", reencode(func(m map[string]any) { m["sigs"].([]any)[0].(map[any]any)["sig"] = 1 }), ErrMalformed},
		{"LV-1_too_many_sigs", reencode(manySigs), ErrMalformed},
		{"LV-1_too_many_signers", reencode(func(m map[string]any) {
			s := make([]any, MaxSigs+1)
			for i := range s {
				s[i] = map[string]any{"account": make([]byte, 16), "ref": map[string]any{"seq": 0, "hash": make([]byte, 32)}}
			}
			m["signers"] = s
		}), ErrMalformed},
		{"LV-1_non_canonical", append([]byte{0xb9, 0x00}, good[1:]...), ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decode(c.in)
			wantRule(t, err, c.err, "LV-1")
		})
	}
	for _, k := range []Kind{KindAccount, KindOrg, KindVault} {
		if !validKind(k) {
			t.Fatal(k)
		}
	}
}

func TestEmbeddedNil(t *testing.T) {
	// Absent embedded items encode as null and never decode as valid values.
	for _, v := range []any{RawCBOR(nil), Key{}, Sig{}} {
		b, err := cbor.Marshal(v)
		ok0(t, err)
		if !bytes.Equal(b, cborNull) {
			t.Fatal("not null")
		}
	}
	var k Key
	if err := cbor.Unmarshal(cborNull, &k); !errors.Is(err, crypto.ErrPublicKey) {
		t.Fatal(err)
	}
	var s Sig
	if err := cbor.Unmarshal(cborNull, &s); !errors.Is(err, crypto.ErrSignature) {
		t.Fatal(err)
	}
}

func TestNewEntryBadBody(t *testing.T) {
	_, err := NewEntry(Draft{Body: make(chan int)})
	wantRule(t, err, ErrMalformed, "LV-3")
}

func TestInvariantPanics(t *testing.T) {
	for name, f := range map[string]func(){
		"marshal": func() { mustMarshal(make(chan int)) },
		"sign":    func() { mustSign(key(1), "", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(r.(string), "invariant") {
					t.Fatal("no invariant panic", r)
				}
			}()
			f()
		})
	}
}

func TestErrorsAndIDs(t *testing.T) {
	re := &RuleError{Rule: "AL-4", Seq: 3, Err: ErrMalformed}
	if re.Error() != "logs: malformed entry (AL-4, seq 3)" || len(re.Unwrap()) != 1 {
		t.Fatal(re.Error())
	}
	re.Cause = crypto.ErrKeyChanged
	if !errors.Is(re, crypto.ErrKeyChanged) || !errors.Is(re, ErrMalformed) {
		t.Fatal("unwrap")
	}
	if ErrFork.Error() != "logs: fork detected" {
		t.Fatal("sentinel text")
	}
	if i1, i2 := NewID(), NewID(); i1 == i2 {
		t.Fatal("ids repeat")
	}
	if (ID{1}).String()[:2] != "01" || (Hash{2}).String()[:2] != "02" {
		t.Fatal("hex")
	}
	if HashOf([]byte("x")) != Hash(crypto.Hash([]byte("x"))) {
		t.Fatal("HashOf")
	}
	if TKCommit(ID{1}, 1, ak(1)) == TKCommit(ID{1}, 2, ak(1)) || AKCommit(ID{1}, 0, ak(1)) == AKCommit(ID{2}, 0, ak(1)) {
		t.Fatal("commitments must bind epoch and owner")
	}
	if SignatureLabel(KindVault) != "log/vault" {
		t.Fatal("label")
	}
	var h history[int]
	if _, ok := h.at(5); ok {
		t.Fatal("empty history")
	}
	h.set(3, 1)
	if _, ok := h.at(2); ok {
		t.Fatal("before first")
	}
	if v, _ := h.at(4); v != 1 {
		t.Fatal("at")
	}
}

// TestEntryEncodingKeys pins the wire field names of 03 §1 and 02 §2.
func TestEntryEncodingKeys(t *testing.T) {
	e, err := NewEntry(Draft{Log: LogID{Kind: KindVault, ID: ID{1}}, Seq: 1, Prev: hashp(Hash{1}), Type: TypeAnchor,
		Body: AnchorBody{}, Signers: []Signer{{Account: ID{2}}}, OrgRef: &LogRef{}, Proposal: &ProposalRef{}})
	ok0(t, err)
	var m map[string]any
	ok0(t, cbor.Unmarshal(e.Sign(key(1)).Encode(), &m))
	want := "body,g,log,org_ref,prev,proposal,seq,signers,sigs,time,type,v"
	if got := keysOf(m); got != want {
		t.Fatalf("keys %s", got)
	}
	if got := keysOf(m["log"]); got != "id,kind" {
		t.Fatalf("log keys %s", got)
	}
	if got := keysOf(m["signers"].([]any)[0]); got != "account,ref" {
		t.Fatalf("signer keys %s", got)
	}
	if got := keysOf(m["signers"].([]any)[0].(map[any]any)["ref"]); got != "hash,seq" {
		t.Fatalf("ref keys %s", got)
	}
	if got := keysOf(m["proposal"]); got != "expiry,id" {
		t.Fatalf("proposal keys %s", got)
	}
	if got := keysOf(m["sigs"].([]any)[0]); got != "kid,sig" {
		t.Fatalf("sig keys %s", got)
	}
}

func keysOf(v any) string {
	var ks []string
	switch m := v.(type) {
	case map[string]any:
		for k := range m {
			ks = append(ks, k)
		}
	case map[any]any:
		for k := range m {
			ks = append(ks, k.(string))
		}
	}
	slices.Sort(ks)
	return strings.Join(ks, ",")
}

// TestDecodeKeepsCause: a container that fails its own validation keeps the cause in the chain.
func TestDecodeKeepsCause(t *testing.T) {
	a := newAcct(t, 0)
	e := a.genesisEntry(a.deviceRecord("d0"))
	sigs := append([]SignerSig{}, e.Sigs...)
	sigs[0].Sig = Sig{} // encodes as null, which is no signature container (SG-1)
	_, err := Decode(e.WithSigs(sigs).Encode())
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, crypto.ErrSignature) {
		t.Fatal(err)
	}
	// A body with a bundle that fails BV-1…BV-5 decodes (bodies are raw) and keeps crypto.ErrPublicKey on replay.
	e2 := a.genesisEntry(a.deviceRecord("d0"))
	e2.Body = bytes.Replace(e2.Body, a.keys["d0"].Bundle().Ed25519PublicKey(), make([]byte, 32), 1)
	d, err := Decode(e2.Encode())
	ok0(t, err)
	_, err = ReplayAccount(a.id, []*Entry{d})
	if !errors.Is(err, crypto.ErrPublicKey) {
		t.Fatal(err)
	}
}

// TestCheckedBody: a validated body decodes as it is; one that does not decode stops the process instead of giving an
// empty body, also when it is a valid body of another type.
func TestCheckedBody(t *testing.T) {
	want := RevokeBody{Principal: ID{7}}
	if got := CheckedBody[RevokeBody](mustMarshal(want)); got != want {
		t.Fatalf("got %+v", got)
	}
	for name, body := range map[string]RawCBOR{"nothing": nil, "no CBOR": {0xff}, "another type": mustMarshal(AnchorBody{})} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			CheckedBody[RevokeBody](body)
		}()
	}
}
