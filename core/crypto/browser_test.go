package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// extPairing runs the pairing computations of both sides with fixed keys and nonces and returns the transcript,
// the key and the parts.
type extRun struct {
	e, a           *ExtKey
	ne, na, commit []byte
	th             []byte
	key            Secret
}

func newExtRun(t *testing.T, caller string) extRun {
	t.Helper()
	e, err := ExtKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ExtKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	r := extRun{e: e, a: a, ne: bytes.Repeat([]byte{3}, 32), na: bytes.Repeat([]byte{4}, 32)}
	if r.commit, err = ExtCommit(e.Public(), r.ne); err != nil {
		t.Fatal(err)
	}
	if r.th, err = ExtTranscript(caller, r.commit, a.Public(), r.na, e.Public(), r.ne); err != nil {
		t.Fatal(err)
	}
	se, err := e.Shared(a.Public())
	if err != nil {
		t.Fatal(err)
	}
	sa, err := a.Shared(e.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(se, sa) {
		t.Fatal("shared secrets differ")
	}
	if r.key, err = ExtPairKey(se, r.th); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExtPairing(t *testing.T) {
	r := newExtRun(t, "chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
	ce, ca, err := ExtCodes(r.th)
	if err != nil {
		t.Fatal(err)
	}
	if len(ce) != ExtCodeE || len(ca) != ExtCodeA {
		t.Fatalf("codes %q %q", ce, ca)
	}
	if !EqualCode(ce, ce) || EqualCode(ce, ca) || EqualCode(ce, ce[:7]) {
		t.Fatal("EqualCode")
	}
	id := bytes.Repeat([]byte{9}, ExtIDSize)
	tag, err := ExtPairConfirm(r.key, id, r.th)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyExtPairConfirm(r.key, id, r.th, tag); err != nil {
		t.Fatal(err)
	}
	if err := VerifyExtPairConfirm(r.key, id, r.th, flip(tag, 0)); !errors.Is(err, ErrAuth) {
		t.Fatalf("modified tag: %v", err)
	}
	other := newExtRun(t, "symbolon@symbolon.space")
	if bytes.Equal(other.th, r.th) || bytes.Equal(other.key, r.key) {
		t.Fatal("the caller must change transcript and key")
	}
	if err := VerifyExtPairConfirm(r.key, id, other.th, tag); !errors.Is(err, ErrAuth) {
		t.Fatalf("other transcript: %v", err)
	}
	// A fresh key differs and agrees with its peer.
	g := GenerateExtKey()
	s1, _ := g.Shared(r.a.Public())
	s2, _ := r.a.Shared(g.Public())
	if !bytes.Equal(s1, s2) || bytes.Equal(g.Public(), r.e.Public()) {
		t.Fatal("generated key")
	}
}

func TestExtCodesKnownAnswer(t *testing.T) {
	// The codes are u64be(HKDF(th, "", LABEL("ext-pair-sas"), 16)[0:8]) mod 10^8 and [8:16] mod 10^6.
	th := bytes.Repeat([]byte{0}, HashSize)
	s := hkdfKey(th, nil, []byte("symbolon/v1/ext-pair-sas"), 16)
	var e, a uint64
	for _, b := range s[:8] {
		e = e<<8 | uint64(b)
	}
	for _, b := range s[8:] {
		a = a<<8 | uint64(b)
	}
	ce, ca, err := ExtCodes(th)
	if err != nil {
		t.Fatal(err)
	}
	if ce != fmt.Sprintf("%08d", e%100000000) || ca != fmt.Sprintf("%06d", a%1000000) {
		t.Fatalf("codes %s %s", ce, ca)
	}
}

func TestExtSession(t *testing.T) {
	r := newExtRun(t, "symbolon@symbolon.space")
	id := bytes.Repeat([]byte{9}, ExtIDSize)
	ne, na := bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32)
	e2a, a2e, err := ExtSessionKeys(r.key, id, "symbolon@symbolon.space", ne, na)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(e2a, a2e) {
		t.Fatal("directions share a key")
	}
	e2b, _, _ := ExtSessionKeys(r.key, id, "symbolon@symbolon.space", ne, bytes.Repeat([]byte{7}, 32))
	if bytes.Equal(e2a, e2b) {
		t.Fatal("the app's nonce must change the keys")
	}
	box, err := ExtSeal(e2a, ExtRequest, id, 1, []byte(`{"op":"status"}`))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ExtOpen(e2a, ExtRequest, id, 1, box)
	if err != nil || string(pt) != `{"op":"status"}` {
		t.Fatalf("open: %v %q", err, pt)
	}
	rejects := []struct {
		name string
		key  Secret
		dir  ExtDirection
		id   []byte
		c    uint64
		box  []byte
	}{
		{"other counter", e2a, ExtRequest, id, 2, box},
		{"other direction", e2a, ExtResponse, id, 1, box},
		{"other key", a2e, ExtRequest, id, 1, box},
		{"other id", e2a, ExtRequest, bytes.Repeat([]byte{8}, ExtIDSize), 1, box},
		{"modified box", e2a, ExtRequest, id, 1, flip(box, -1)},
	}
	for _, tc := range rejects {
		if _, err := ExtOpen(tc.key, tc.dir, tc.id, tc.c, tc.box); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	res, err := ExtSeal(a2e, ExtResponse, id, 1, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExtOpen(a2e, ExtResponse, id, 1, res); err != nil {
		t.Fatal(err)
	}
}

func TestExtRejects(t *testing.T) {
	k32, n32, id := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 16)
	short := k32[:31]
	if _, err := ExtKeyFromSeed(short); !errors.Is(err, ErrKeySize) {
		t.Errorf("seed: %v", err)
	}
	g := GenerateExtKey()
	if _, err := g.Shared(short); !errors.Is(err, ErrPublicKey) {
		t.Errorf("short peer: %v", err)
	}
	if _, err := g.Shared(make([]byte, 32)); !errors.Is(err, ErrPublicKey) {
		t.Errorf("zero peer (small order): %v", err)
	}
	if _, err := ExtCommit(short, n32); !errors.Is(err, ErrMalformed) {
		t.Errorf("commit pub: %v", err)
	}
	if _, err := ExtCommit(k32, short); !errors.Is(err, ErrMalformed) {
		t.Errorf("commit nonce: %v", err)
	}
	for i, args := range [][5][]byte{
		{short, k32, n32, k32, n32}, {k32, short, n32, k32, n32}, {k32, k32, short, k32, n32},
		{k32, k32, n32, short, n32}, {k32, k32, n32, k32, short},
	} {
		if _, err := ExtTranscript("c", args[0], args[1], args[2], args[3], args[4]); !errors.Is(err, ErrMalformed) {
			t.Errorf("transcript %d: %v", i, err)
		}
	}
	for _, c := range []string{"", strings.Repeat("c", MaxExtCaller+1)} {
		if _, err := ExtTranscript(c, k32, k32, n32, k32, n32); !errors.Is(err, ErrMalformed) {
			t.Errorf("caller %d: %v", len(c), err)
		}
	}
	if _, err := ExtTranscript(strings.Repeat("c", MaxExtCaller), k32, k32, n32, k32, n32); err != nil {
		t.Errorf("longest caller: %v", err)
	}
	if _, _, err := ExtCodes(short); !errors.Is(err, ErrMalformed) {
		t.Errorf("codes: %v", err)
	}
	if _, err := ExtPairKey(short, k32); !errors.Is(err, ErrMalformed) {
		t.Errorf("pair key shared: %v", err)
	}
	if _, err := ExtPairKey(k32, short); !errors.Is(err, ErrMalformed) {
		t.Errorf("pair key th: %v", err)
	}
	if _, err := ExtPairConfirm(k32, short, k32); !errors.Is(err, ErrMalformed) {
		t.Errorf("confirm id: %v", err)
	}
	if _, err := ExtPairConfirm(k32, id, short); !errors.Is(err, ErrMalformed) {
		t.Errorf("confirm th: %v", err)
	}
	if _, err := ExtPairConfirm(short, id, k32); !errors.Is(err, ErrKeySize) {
		t.Errorf("confirm key: %v", err)
	}
	if err := VerifyExtPairConfirm(k32, short, k32, k32); !errors.Is(err, ErrMalformed) {
		t.Errorf("verify id: %v", err)
	}
	for i, args := range []struct {
		key, id []byte
		caller  string
		ne, na  []byte
	}{
		{short, id, "c", n32, n32}, {k32, short, "c", n32, n32}, {k32, id, "", n32, n32},
		{k32, id, "c", short, n32}, {k32, id, "c", n32, short},
	} {
		if _, _, err := ExtSessionKeys(args.key, args.id, args.caller, args.ne, args.na); !errors.Is(err, ErrMalformed) {
			t.Errorf("session %d: %v", i, err)
		}
	}
	if _, err := ExtSeal(k32, ExtRequest, short, 1, nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("seal id: %v", err)
	}
	if _, err := ExtOpen(k32, ExtRequest, short, 1, nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("open id: %v", err)
	}
}

func TestExtKeyRedacted(t *testing.T) {
	k := GenerateExtKey()
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %x %s", k, k, k, k, k), k.String(), k.GoString(),
		fmt.Sprint(*k)} {
		if strings.Contains(s, "0x") || !strings.Contains(s, Redacted) {
			t.Errorf("printed %q", s)
		}
	}
}
