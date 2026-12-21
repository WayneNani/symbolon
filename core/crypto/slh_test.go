package crypto

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// slhACVP is testdata/acvp/slh-dsa-shake-128s.json.gz: the NIST ACVP vectors of FIPS 205 (vsId 53, as shipped in
// github.com/cloudflare/circl v1.6.4 sign/slhdsa/testdata) for SLH-DSA-SHAKE-128s without prehash. Byte fields are
// hex. This package's variant is the external pure interface with deterministic signing; the other vectors (the
// internal interface, randomized signing) test circl, which runs them itself.
type slhACVP struct {
	KeyGen []struct {
		TcID                          int
		SkSeed, SkPrf, PkSeed, Pk, Sk string
	}
	SigGen []struct {
		TcID                            int
		Interface                       string
		Deterministic                   bool
		Sk, Message, Context, Signature string
	}
	Verify []struct {
		TcID                            int
		Interface                       string
		Pk, Message, Context, Signature string
		TestPassed                      bool
	}
}

var loadSLHACVP = sync.OnceValues(func() (*slhACVP, error) {
	f, err := os.Open(filepath.Join("testdata", "acvp", "slh-dsa-shake-128s.json.gz"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	v := new(slhACVP)
	return v, json.NewDecoder(z).Decode(v)
})

func slhVectors(t *testing.T) *slhACVP {
	t.Helper()
	v, err := loadSLHACVP()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func slhHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSLHACVPKeyGen: SLHKeyFromSeed over SK.seed ‖ SK.prf ‖ PK.seed is slh_keygen_internal (spec/16 PQ-1) for every
// keyGen vector, public and private key byte for byte.
func TestSLHACVPKeyGen(t *testing.T) {
	v := slhVectors(t)
	if len(v.KeyGen) != 10 {
		t.Fatal("cases", len(v.KeyGen))
	}
	for _, c := range v.KeyGen {
		pub, priv, err := SLHKeyFromSeed(slhHex(t, c.SkSeed+c.SkPrf+c.PkSeed))
		if err != nil || !bytes.Equal(pub, slhHex(t, c.Pk)) || !bytes.Equal(priv, slhHex(t, c.Sk)) {
			t.Fatal("keyGen", c.TcID, err)
		}
	}
}

// TestSLHSeedOrder: circl draws SK.seed, SK.prf and PK.seed in this order from the reader that SLHKeyFromSeed hands
// it (circl has no key generation from given seeds). If an update changed the order, the keys would no longer be
// the ones the YubiKeys derived (PQ-1): this test and TestSLHACVPKeyGen break.
func TestSLHSeedOrder(t *testing.T) {
	seed := make([]byte, SLHSeedSize)
	for i := range seed {
		seed[i] = byte(i/slhN + 1) // three different seeds
	}
	pub, priv, err := SLHKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pk, sk, err := slhdsa.GenerateKey(bytes.NewReader(seed), slhdsa.SHAKE_128s)
	if err != nil {
		t.Fatal(err)
	}
	circlPub, _ := pk.MarshalBinary()
	circlPriv, _ := sk.MarshalBinary()
	if !bytes.Equal(pub, circlPub) || !bytes.Equal(priv, circlPriv) {
		t.Fatal("keys differ from circl's encoding")
	}
	if !bytes.Equal(circlPriv[:SLHSeedSize], seed) || !bytes.Equal(pub[:slhN], seed[2*slhN:]) {
		t.Fatalf("seed order: private key %x", circlPriv[:SLHSeedSize])
	}
	// circl reads no more than the three seeds, and fails on fewer.
	if _, err := slhKeyGen(seed[:SLHSeedSize-1]); err == nil {
		t.Fatal("short seed accepted by circl's reader")
	}
}

// TestSLHACVPVerify: VerifySLH decides every verify vector of the external pure interface as NIST does.
func TestSLHACVPVerify(t *testing.T) {
	v := slhVectors(t)
	passed, n := 0, 0
	for _, c := range v.Verify {
		if c.Interface != "external" {
			continue
		}
		n++
		got := VerifySLH(slhHex(t, c.Pk), string(slhHex(t, c.Context)), slhHex(t, c.Message), slhHex(t, c.Signature))
		if got != c.TestPassed {
			t.Fatal("verify", c.TcID, got)
		}
		if got {
			passed++
		}
	}
	if n != 14 || passed == 0 || passed == n {
		t.Fatal("vectors must contain valid and invalid signatures", n, passed)
	}
}

// TestSLHACVPSigGen: SLHSign is deterministic external pure signing (opt_rand = PK.seed, the namespace as context).
// It signs one vector; with SYMBOLON_SLHDSA_ACVP=all (make slhdsa-acvp, nightly) all seven, about a second each.
func TestSLHACVPSigGen(t *testing.T) {
	v := slhVectors(t)
	quick := os.Getenv("SYMBOLON_SLHDSA_ACVP") != "all"
	n := 0
	for _, c := range v.SigGen {
		if c.Interface != "external" || !c.Deterministic {
			continue
		}
		n++
		if quick && n > 1 {
			continue
		}
		sk := Secret(slhHex(t, c.Sk))
		got, err := SLHSign(sk, string(slhHex(t, c.Context)), slhHex(t, c.Message))
		if err != nil || !bytes.Equal(got, slhHex(t, c.Signature)) {
			t.Fatal("sigGen", c.TcID, err)
		}
	}
	if n != 7 {
		t.Fatal("cases", n)
	}
}

// TestSLH checks the wrapper: lengths, the namespace as context, the message, forged bytes, and the verification
// after signing (PQ-8).
func TestSLH(t *testing.T) {
	for _, n := range []int{0, SLHSeedSize - 1, SLHSeedSize + 1} {
		if pub, priv, err := SLHKeyFromSeed(make([]byte, n)); !errors.Is(err, ErrKeySize) || pub != nil || priv != nil {
			t.Fatalf("seed of %d bytes: %v", n, err)
		}
	}
	pub, priv, err := SLHKeyFromSeed(bytes.Repeat([]byte{3}, SLHSeedSize))
	if err != nil || len(pub) != SLHPublicKeySize || len(priv) != SLHPrivateKeySize {
		t.Fatal(err)
	}
	defer priv.Wipe()
	sig, err := SLHSign(priv, "symbolon-tuf", []byte("m"))
	if err != nil || len(sig) != SLHSignatureSize {
		t.Fatal(err)
	}
	if !VerifySLH(pub, "symbolon-tuf", []byte("m"), sig) {
		t.Fatal("valid signature refused")
	}
	if VerifySLH(pub, "symbolon-release", []byte("m"), sig) || VerifySLH(pub, "symbolon-tuf", []byte("n"), sig) {
		t.Fatal("namespace or message ignored")
	}
	for _, p := range [][]byte{nil, pub[1:], append(bytes.Clone(pub), 0)} {
		if VerifySLH(p, "symbolon-tuf", []byte("m"), sig) {
			t.Fatalf("public key of %d bytes accepted", len(p))
		}
	}
	for _, s := range [][]byte{sig[1:], append(bytes.Clone(sig), 0)} {
		if VerifySLH(pub, "symbolon-tuf", []byte("m"), s) {
			t.Fatalf("signature of %d bytes accepted", len(s))
		}
	}
	for _, i := range []int{0, slhN, SLHSignatureSize / 2, SLHSignatureSize - 1} { // R, FORS, hypertree
		s := bytes.Clone(sig)
		s[i] ^= 1
		if VerifySLH(pub, "symbolon-tuf", []byte("m"), s) {
			t.Fatalf("signature with byte %d flipped accepted", i)
		}
	}
	for _, p := range []Secret{priv[1:], append(bytes.Clone(priv), 0)} {
		if sig, err := SLHSign(p, "symbolon-tuf", []byte("m")); !errors.Is(err, ErrKeySize) || sig != nil {
			t.Fatalf("private key of %d bytes: %d bytes, %v", len(p), len(sig), err)
		}
	}
	// A context of more than 255 bytes is refused by signing and verification (FIPS 205).
	long := strings.Repeat("n", 256)
	if sig, err := SLHSign(priv, long, []byte("m")); !errors.Is(err, slhdsa.ErrContext) || sig != nil {
		t.Fatalf("long context signed: %v", err)
	}
	if VerifySLH(pub, long, []byte("m"), sig) {
		t.Fatal("long context verified")
	}
}

// TestSLHFault: a private key whose PK.root does not belong to its seeds yields a signature that fails its own
// verification; SLHSign drops it (spec/16 PQ-8).
func TestSLHFault(t *testing.T) {
	_, priv, err := SLHKeyFromSeed(bytes.Repeat([]byte{5}, SLHSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(priv)
	bad[SLHPrivateKeySize-1] ^= 1
	if sig, err := SLHSign(Secret(bad), "symbolon-tuf", []byte("m")); !errors.Is(err, ErrSLHFault) || sig != nil {
		t.Fatalf("foreign PK.root: %d bytes, %v", len(sig), err)
	}
}

// FuzzVerifySLH: VerifySLH takes a public key and a signature from TUF metadata (PQ-2, PQ-3). It never panics, and
// it accepts nothing but the one valid signature the fuzzer starts from (a forgery would be a break of SLH-DSA).
func FuzzVerifySLH(f *testing.F) {
	pub, priv, err := SLHKeyFromSeed(bytes.Repeat([]byte{7}, SLHSeedSize))
	if err != nil {
		f.Fatal(err)
	}
	msg := []byte("targets")
	sig, err := SLHSign(priv, "symbolon-tuf", msg)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pub, msg, sig)
	f.Add(pub[1:], msg, sig[:100])
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, p, m, s []byte) {
		if !VerifySLH(p, "symbolon-tuf", m, s) {
			return
		}
		if !bytes.Equal(p, pub) || !bytes.Equal(m, msg) || !bytes.Equal(s, sig) {
			t.Fatalf("accepted another signature: pub %x msg %q", p, m)
		}
	})
}
