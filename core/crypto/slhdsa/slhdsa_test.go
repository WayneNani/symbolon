package slhdsa

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
)

// acvp is testdata/acvp-shake-128s.json.gz: the NIST ACVP vectors of FIPS 205 (vsId 53, as shipped in
// github.com/cloudflare/circl v1.6.4 sign/slhdsa/testdata) for SLH-DSA-SHAKE-128s, the internal interface and the
// pure external one, without prehash. Byte fields are hex.
type acvp struct {
	KeyGen []struct {
		TcID                          int
		SkSeed, SkPrf, PkSeed, Pk, Sk string
	}
	SigGen []struct {
		TcID                                                  int
		Interface                                             string
		Deterministic                                         bool
		Sk, Message, Context, AdditionalRandomness, Signature string
	}
	Verify []struct {
		TcID                            int
		Interface                       string
		Pk, Message, Context, Signature string
		TestPassed                      bool
	}
}

var loadACVP = sync.OnceValues(func() (*acvp, error) {
	f, err := os.Open("testdata/acvp-shake-128s.json.gz")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	v := new(acvp)
	return v, json.NewDecoder(z).Decode(v)
})

func vectors(t *testing.T) *acvp {
	t.Helper()
	v, err := loadACVP()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParameterSizes(t *testing.T) {
	p := &shake128s
	if p.sigSize() != SignatureSize || 2*p.n != PublicKeySize || 4*p.n != PrivateKeySize || 3*p.n != SeedSize {
		t.Fatal("sizes", p.sigSize())
	}
	if l := (p.k*p.a+7)/8 + (p.h-p.h/p.d+7)/8 + (p.h/p.d+7)/8; l != p.m {
		t.Fatal("m", l)
	}
}

func TestACVPKeyGen(t *testing.T) {
	v := vectors(t)
	if len(v.KeyGen) != 10 {
		t.Fatal("cases", len(v.KeyGen))
	}
	for _, c := range v.KeyGen {
		pub, priv := keyGenInternal(&shake128s, unhex(t, c.SkSeed), unhex(t, c.SkPrf), unhex(t, c.PkSeed))
		if !bytes.Equal(pub, unhex(t, c.Pk)) || !bytes.Equal(priv, unhex(t, c.Sk)) {
			t.Fatal("keyGen", c.TcID)
		}
		seed := unhex(t, c.SkSeed+c.SkPrf+c.PkSeed)
		pub2, priv2, err := NewKeyFromSeed(seed)
		if err != nil || !bytes.Equal(pub2, pub) || !bytes.Equal(priv2, priv) {
			t.Fatal("NewKeyFromSeed", c.TcID, err)
		}
	}
}

func TestACVPVerify(t *testing.T) {
	v := vectors(t)
	if len(v.Verify) != 28 {
		t.Fatal("cases", len(v.Verify))
	}
	passed := 0
	for _, c := range v.Verify {
		pk, msg, sig := unhex(t, c.Pk), unhex(t, c.Message), unhex(t, c.Signature)
		var got bool
		switch c.Interface {
		case "internal":
			got = verifyInternal(&shake128s, pk, msg, sig)
		case "external":
			got = Verify(pk, msg, unhex(t, c.Context), sig)
		default:
			t.Fatal("interface", c.Interface)
		}
		if got != c.TestPassed {
			t.Fatal("verify", c.TcID, got)
		}
		if got {
			passed++
		}
	}
	if passed == 0 || passed == len(v.Verify) {
		t.Fatal("vectors must contain valid and invalid signatures", passed)
	}
}

// TestACVPSigGen signs one deterministic vector per interface; with SYMBOLON_SLHDSA_ACVP=all (make slhdsa-acvp,
// nightly) it signs all 28, about a second each. The quick set keeps mutation runs fast; keyGen and verify run in
// full every time.
func TestACVPSigGen(t *testing.T) {
	v := vectors(t)
	if len(v.SigGen) != 28 {
		t.Fatal("cases", len(v.SigGen))
	}
	quick := os.Getenv("SYMBOLON_SLHDSA_ACVP") != "all"
	seen := map[string]bool{}
	for _, c := range v.SigGen {
		if quick && (!c.Deterministic || seen[c.Interface]) {
			continue
		}
		seen[c.Interface] = true
		sk, msg, want := unhex(t, c.Sk), unhex(t, c.Message), unhex(t, c.Signature)
		addrnd := sk[2*shake128s.n : 3*shake128s.n]
		if !c.Deterministic {
			addrnd = unhex(t, c.AdditionalRandomness)
		}
		var got []byte
		switch c.Interface {
		case "internal":
			got = signInternal(&shake128s, sk, msg, addrnd)
		case "external":
			mp, err := messagePrime(msg, unhex(t, c.Context))
			if err != nil {
				t.Fatal(err)
			}
			got = signInternal(&shake128s, sk, mp, addrnd)
			if c.Deterministic {
				viaAPI, err := Sign(sk, msg, unhex(t, c.Context))
				if err != nil || !bytes.Equal(viaAPI, want) {
					t.Fatal("Sign", c.TcID, err)
				}
			}
		default:
			t.Fatal("interface", c.Interface)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("sigGen", c.TcID)
		}
	}
	if !seen["internal"] || !seen["external"] {
		t.Fatal("both interfaces", seen)
	}
}

// toy is a parameter set far below any security level that keeps the structure of SHAKE-128s (n, w, address layout)
// with tiny trees: d = 2 layers of height 2, FORS with k = 3 trees of height 3. Signing takes microseconds, so the
// tests below can forge every byte.
var toy = params{n: 16, h: 4, d: 2, hp: 2, a: 3, k: 3, m: 4}

func toyKey(t *testing.T) (pub, priv []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 3*toy.n)
	seed[0], seed[toy.n], seed[2*toy.n] = 1, 2, 3
	return keyGenInternal(&toy, seed[:toy.n], seed[toy.n:2*toy.n], seed[2*toy.n:])
}

// TestToyGolden pins the toy key and one toy signature. The generic code is checked against ACVP with SHAKE-128s;
// this golden value lets the fast tests notice a change that the round trip alone would not (one that sign and verify
// share).
func TestToyGolden(t *testing.T) {
	pub, priv := toyKey(t)
	sig := signInternal(&toy, priv, []byte("message"), []byte("0123456789abcdef"))
	if len(sig) != toy.sigSize() || toy.sigSize() != 1392 {
		t.Fatal("toy size", len(sig))
	}
	h := sha256.New()
	h.Write(pub)
	h.Write(priv)
	h.Write(sig)
	const want = "92fae88708c517ea735c57b6559c2d60ce40d3148be5f29528253fdd242b1962"
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Fatal("toy golden", got)
	}
}

func TestToyForgery(t *testing.T) {
	pub, priv := toyKey(t)
	msg := []byte("message")
	sig := signInternal(&toy, priv, msg, priv[2*toy.n:3*toy.n])
	if !verifyInternal(&toy, pub, msg, sig) {
		t.Fatal("valid signature refused")
	}
	for i := range sig {
		for _, bit := range []byte{0x01, 0x80} {
			forged := bytes.Clone(sig)
			forged[i] ^= bit
			if verifyInternal(&toy, pub, msg, forged) {
				t.Fatal("forged signature byte", i, bit)
			}
		}
	}
	for i := range pub {
		forged := bytes.Clone(pub)
		forged[i] ^= 1
		if verifyInternal(&toy, forged, msg, sig) {
			t.Fatal("forged public key byte", i)
		}
	}
	if verifyInternal(&toy, pub, []byte("messagf"), sig) || verifyInternal(&toy, pub, msg[:6], sig) {
		t.Fatal("other message")
	}
	if verifyInternal(&toy, pub, msg, sig[:len(sig)-1]) || verifyInternal(&toy, pub, msg, append(bytes.Clone(sig), 0)) {
		t.Fatal("signature length")
	}
	// A key with a trailing byte would verify if only PK.seed and PK.root were read; one shorter than n would panic.
	if verifyInternal(&toy, pub[:len(pub)-1], msg, sig) || verifyInternal(&toy, append(bytes.Clone(pub), 0), msg, sig) {
		t.Fatal("public key length")
	}
	if verifyInternal(&toy, nil, msg, sig) || verifyInternal(&toy, append(bytes.Clone(pub), 0), msg, sig[:len(sig)-1]) {
		t.Fatal("empty key, or both lengths wrong")
	}
}

// TestToyEveryLeaf signs messages until every leaf index of both layers and every FORS index has been used, so the
// left and right branches of every authentication path step are exercised on both sides.
func TestToyEveryLeaf(t *testing.T) {
	pub, priv := toyKey(t)
	s := newState(&toy, priv[2*toy.n:3*toy.n], priv[:toy.n])
	leaves, trees, fors := map[uint32]bool{}, map[uint64]bool{}, map[uint32]bool{}
	for i := 0; i < 64; i++ {
		msg := []byte{byte(i)}
		r := s.shake(toy.n, priv[toy.n:2*toy.n], priv[2*toy.n:3*toy.n], msg)
		md, tree, leaf := s.digest(r, pub[toy.n:], msg)
		leaves[leaf], trees[tree] = true, true
		for _, idx := range base2b(md, toy.a, toy.k) {
			fors[idx] = true
		}
		sig := signInternal(&toy, priv, msg, priv[2*toy.n:3*toy.n])
		if !verifyInternal(&toy, pub, msg, sig) {
			t.Fatal("round trip", i)
		}
	}
	if len(leaves) != 1<<toy.hp || len(trees) != 1<<(toy.h-toy.hp) || len(fors) != 1<<toy.a {
		t.Fatal("coverage of indices", len(leaves), len(trees), len(fors))
	}
}

func TestBase2b(t *testing.T) {
	got := base2b([]byte{0xab, 0xcd, 0xef}, 12, 2)
	if got[0] != 0xabc || got[1] != 0xdef {
		t.Fatal("12 bits", got)
	}
	got = base2b([]byte{0x12}, 4, 2)
	if got[0] != 1 || got[1] != 2 {
		t.Fatal("4 bits", got)
	}
}

func TestWotsChecksum(t *testing.T) {
	s := newState(&shake128s, make([]byte, 16), nil)
	d := s.wotsDigits(make([]byte, 16))
	// 32 zero digits: checksum 32·15 = 480 = 0x1e0, shifted left by 4 bits: 0x1e00, first three nibbles 1, e, 0.
	if len(d) != 35 || d[32] != 1 || d[33] != 0xe || d[34] != 0 {
		t.Fatal("checksum digits", d[32:])
	}
	d = s.wotsDigits(bytes.Repeat([]byte{0xff}, 16))
	if d[32] != 0 || d[33] != 0 || d[34] != 0 {
		t.Fatal("zero checksum", d[32:])
	}
}

func TestAPI(t *testing.T) {
	if _, _, err := NewKeyFromSeed(make([]byte, SeedSize-1)); !errors.Is(err, ErrSeed) {
		t.Fatal("short seed", err)
	}
	if _, _, err := NewKeyFromSeed(make([]byte, SeedSize+1)); !errors.Is(err, ErrSeed) {
		t.Fatal("long seed", err)
	}
	if _, err := Sign(make([]byte, PrivateKeySize-1), nil, nil); !errors.Is(err, ErrKey) {
		t.Fatal("short key", err)
	}
	if _, err := Sign(make([]byte, PrivateKeySize+1), nil, nil); !errors.Is(err, ErrKey) {
		t.Fatal("long key", err)
	}
	if _, err := Sign(make([]byte, PrivateKeySize), nil, make([]byte, MaxContextSize+1)); !errors.Is(err, ErrContext) {
		t.Fatal("long context", err)
	}
	if _, err := messagePrime(nil, make([]byte, MaxContextSize)); err != nil {
		t.Fatal("context of 255 bytes", err)
	}
	// A signature over the empty M' would verify if the context error were ignored (M' nil).
	_, priv, err := NewKeyFromSeed(make([]byte, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv[2*shake128s.n:]
	empty := signInternal(&shake128s, priv, nil, pub[:shake128s.n])
	if !verifyInternal(&shake128s, pub, nil, empty) || Verify(pub, nil, make([]byte, MaxContextSize+1), empty) {
		t.Fatal("long context verified")
	}
}

// TestSignVerify signs once with SHAKE-128s through the API and checks the context, the message and a forged byte in
// R, in FORS and in every hypertree layer; and that a private key with a foreign PK.root fails its own verification.
func TestSignVerify(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5a}, SeedSize)
	pub, priv, err := NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg, ctx := []byte("SHA256SUMS"), []byte("symbolon-release")
	sig, err := Sign(priv, msg, ctx)
	if err != nil || len(sig) != SignatureSize {
		t.Fatal("sign", err)
	}
	if !Verify(pub, msg, ctx, sig) {
		t.Fatal("valid signature refused")
	}
	if Verify(pub, msg, []byte("symbolon-tuf"), sig) || Verify(pub, msg, nil, sig) {
		t.Fatal("other context")
	}
	if Verify(pub, []byte("SHA256SUMT"), ctx, sig) {
		t.Fatal("other message")
	}
	p := &shake128s
	positions := []int{0, p.n - 1, p.n, p.n + p.forsSize() - 1}
	for j := range p.d {
		positions = append(positions, p.n+p.forsSize()+j*p.xmssSize(), p.n+p.forsSize()+(j+1)*p.xmssSize()-1)
	}
	for _, i := range positions {
		forged := bytes.Clone(sig)
		forged[i] ^= 1
		if Verify(pub, msg, ctx, forged) {
			t.Fatal("forged byte", i)
		}
	}
	bad := bytes.Clone(priv)
	bad[PrivateKeySize-1] ^= 1
	if _, err := Sign(bad, msg, ctx); !errors.Is(err, ErrFault) {
		t.Fatal("foreign PK.root", err)
	}
}
