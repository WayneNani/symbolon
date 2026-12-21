package crypto

// External vectors (spec/test-vectors/external, README there): Wycheproof and NIST ACVP cases run through the
// layers of this package rather than the bare primitives: ParseBundle (BV-2 to BV-4), the A9 seed layout of
// AuthorityKeysFromSeed, the hybrid Verify with non-canonical parts, hpkeOpen, the AES-GCM configuration of CAEAD-GCM,
// EqualMAC over the Encrypt-then-MAC tag and HKDFExpand. The bare primitives are in wycheproof_test.go.

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// loadExternal decodes spec/test-vectors/external/<name> into v.
func loadExternal(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", "external", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

// bundleParts returns the three public keys of a valid bundle.
func bundleParts(t *testing.T) (ed, ml, kem []byte) {
	a, _, _, _ := fixtures(t)
	b := a.Bundle()
	return b.Ed25519PublicKey(), b.MLDSAPublicKey(), b.KEMPublicKey()
}

// parseParts encodes a generation-1 bundle from the given keys and parses it.
func parseParts(ed, ml, kem []byte) (*Bundle, error) {
	return ParseBundle(encodeBundle(Generation, ed, ml, kem))
}

// TestExternalMLKEMKeyCheck runs the ML-KEM-768 encapsulation keys of Wycheproof (modulus overflow, unreduced
// coefficients, wrong lengths, unusual matrices) and of ACVP (encapsulationKeyCheck) through ParseBundle (BV-4).
func TestExternalMLKEMKeyCheck(t *testing.T) {
	ed, ml, kem := bundleParts(t)
	x := kem[KEMPublicKeySize-x25519Size:]
	check := func(name string, ek []byte, valid bool) {
		t.Helper()
		b, err := parseParts(ed, ml, append(bytes.Clone(ek), x...))
		if !valid {
			if !errors.Is(err, ErrPublicKey) {
				t.Errorf("%s: invalid key: %v", name, err)
			}
			return
		}
		if err != nil {
			t.Errorf("%s: valid key rejected: %v", name, err)
			return
		}
		if !bytes.Equal(b.KEMPublicKey()[:len(ek)], ek) {
			t.Errorf("%s: KEM key changed", name)
		}
	}
	var wp struct {
		NumberOfTests int
		TestGroups    []struct {
			Tests []struct {
				wpCase
				EK string `json:"ek"`
			}
		}
	}
	loadExternal(t, "wycheproof/mlkem_768_encaps_ek.json", &wp)
	n, overflow := 0, 0
	for _, g := range wp.TestGroups {
		for _, tc := range g.Tests {
			n++
			if slices.Contains(tc.Flags, "ModulusOverflow") {
				overflow++
			}
			check("wycheproof "+tc.Comment, hx(t, tc.EK), tc.Result == "valid")
		}
	}
	if n != wp.NumberOfTests {
		t.Fatalf("ran %d of %d Wycheproof cases", n, wp.NumberOfTests)
	}
	if overflow == 0 {
		t.Fatal("no ModulusOverflow case")
	}
	var acvp struct {
		Tests []struct {
			TcID       int
			EK         string
			TestPassed bool
		}
	}
	loadExternal(t, "acvp/ml-kem-768-ekcheck.json", &acvp)
	valid := 0
	for _, tc := range acvp.Tests {
		if tc.TestPassed {
			valid++
		}
		check("acvp", hx(t, tc.EK), tc.TestPassed)
	}
	if valid == 0 || valid == len(acvp.Tests) {
		t.Fatalf("ACVP: %d of %d valid", valid, len(acvp.Tests))
	}
}

// TestExternalX25519InBundle runs every X25519 public key of Wycheproof through ParseBundle as the last 32 bytes of
// kem (BV-4). Low-order points (shared secret zero) and non-canonical encodings (bit 255 set or u ≥ 2^255−19) are
// rejected; points on the twist ("acceptable" in Wycheproof) are accepted: X25519 is twist-secure and X-Wing has no
// further check.
func TestExternalX25519InBundle(t *testing.T) {
	ed, ml, kem := bundleParts(t)
	type group struct {
		Tests []struct {
			wpCase
			Public string `json:"public"`
			Shared string `json:"shared"`
		} `json:"tests"`
	}
	f := loadWycheproof[group](t, "x25519_test.json")
	seen := map[string]bool{}
	low, nonCanonical, twist := 0, 0, 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			if seen[tc.Public] {
				continue
			}
			seen[tc.Public] = true
			pub := hx(t, tc.Public)
			k := append(bytes.Clone(kem[:KEMPublicKeySize-x25519Size]), pub...)
			_, err := parseParts(ed, ml, k)
			zero := tc.Shared == hex.EncodeToString(make([]byte, 32))
			switch {
			case zero:
				low++
				wantErr(t, err, ErrPublicKey)
			case slices.Contains(tc.Flags, "NonCanonicalPublic"):
				nonCanonical++
				wantErr(t, err, ErrPublicKey)
			default:
				if slices.Contains(tc.Flags, "Twist") {
					twist++
				}
				if err != nil {
					t.Errorf("tc %d (%v): %v", tc.TcID, tc.Flags, err)
				}
			}
		}
	}
	if low == 0 || nonCanonical == 0 || twist == 0 {
		t.Fatalf("low order %d, non-canonical %d, twist %d", low, nonCanonical, twist)
	}
	t.Logf("%d distinct keys: %d low order and %d non-canonical rejected, %d twist points accepted", len(seen), low,
		nonCanonical, twist)
}

// TestExternalEd25519InBundle runs every distinct Ed25519 public key of Wycheproof through ParseBundle (BV-2): it
// accepts exactly the keys parseEd25519 accepts, and rejects every small-order key.
func TestExternalEd25519InBundle(t *testing.T) {
	_, ml, kem := bundleParts(t)
	type group struct {
		PublicKey struct {
			PK string `json:"pk"`
		} `json:"publicKey"`
		Tests []wpCase `json:"tests"`
	}
	f := loadWycheproof[group](t, "ed25519_test.json")
	seen := map[string]bool{}
	small := 0
	for _, g := range f.TestGroups {
		if seen[g.PublicKey.PK] {
			continue
		}
		seen[g.PublicKey.PK] = true
		pk := hx(t, g.PublicKey.PK)
		_, want := parseEd25519(pk)
		_, err := parseParts(pk, ml, kem)
		if slices.ContainsFunc(g.Tests, func(c wpCase) bool { return slices.Contains(c.Flags, "SmallOrderPublicKey") }) {
			small++
			wantErr(t, err, ErrPublicKey)
		}
		wantErr(t, err, want)
	}
	if small == 0 {
		t.Fatal("no small-order key")
	}
}

// TestExternalMLDSAInBundle runs the ML-DSA-65 public keys of Wycheproof (wrong lengths, the all-zero key) and the
// ACVP sigVer cases through ParseBundle (BV-3) and verifies the ACVP signatures with the key ParseBundle returns.
func TestExternalMLDSAInBundle(t *testing.T) {
	ed, _, kem := bundleParts(t)
	type group struct {
		PublicKey string   `json:"publicKey"`
		Tests     []wpCase `json:"tests"`
	}
	f := loadWycheproof[group](t, "mldsa_65_verify_test.json")
	wrongLength, zero := 0, 0
	for _, g := range f.TestGroups {
		pk := hx(t, g.PublicKey)
		_, err := parseParts(ed, pk, kem)
		switch {
		case len(pk) != MLDSAPublicKeySize:
			wrongLength++
			wantErr(t, err, ErrPublicKey)
		case err != nil:
			t.Errorf("valid ML-DSA-65 key rejected: %v", err)
		case slices.ContainsFunc(g.Tests, func(c wpCase) bool { return slices.Contains(c.Flags, "ZeroPublicKey") }):
			// ZeroPublicKey (t1 = 0): a valid encoding, accepted like any other key the holder chose.
			zero++
		}
	}
	if wrongLength == 0 || zero == 0 {
		t.Fatalf("wrong length %d, zero key %d", wrongLength, zero)
	}
	var acvp struct {
		Tests []struct {
			TcID                            int
			PK, Message, Context, Signature string
			TestPassed                      bool
		}
	}
	loadExternal(t, "acvp/ml-dsa-65-sigver.json", &acvp)
	passed := 0
	for _, tc := range acvp.Tests {
		b, err := parseParts(ed, hx(t, tc.PK), kem)
		if err != nil {
			t.Fatalf("tc %d: %v", tc.TcID, err)
		}
		ok := verifyMLDSA(b.ml, hx(t, tc.Message), hx(t, tc.Signature), string(hx(t, tc.Context)))
		if ok != tc.TestPassed {
			t.Errorf("tc %d: got %v", tc.TcID, ok)
		}
		if ok {
			passed++
		}
	}
	if passed == 0 || passed == len(acvp.Tests) {
		t.Fatalf("ACVP: %d of %d valid", passed, len(acvp.Tests))
	}
}

// TestExternalSeedLayout checks the A9 slots of AuthorityKeysFromSeed against ACVP key generation: ξ at seed[32:64]
// gives the ML-DSA-65 key of ACVP, d ‖ z at seed[64:128] the ML-KEM-768 key of ACVP and Wycheproof.
func TestExternalSeedLayout(t *testing.T) {
	var dsa struct {
		Tests []struct {
			TcID     int
			Seed, PK string
		}
	}
	var kem struct {
		Tests []struct {
			TcID     int
			D, Z, EK string
		}
	}
	var wp struct {
		TestGroups []struct {
			Tests []struct {
				wpCase
				Seed string `json:"seed"`
				EK   string `json:"ek"`
			}
		}
	}
	loadExternal(t, "acvp/ml-dsa-65-keygen.json", &dsa)
	loadExternal(t, "acvp/ml-kem-768-keygen.json", &kem)
	loadExternal(t, "wycheproof/mlkem_768_keygen_seed.json", &wp)
	type keyCase struct{ xi, dz, pk, ek []byte }
	var cases []keyCase
	for i := range max(len(dsa.Tests), len(kem.Tests)) {
		var c keyCase
		if i < len(dsa.Tests) {
			c.xi, c.pk = hx(t, dsa.Tests[i].Seed), hx(t, dsa.Tests[i].PK)
		}
		if i < len(kem.Tests) {
			c.dz, c.ek = append(hx(t, kem.Tests[i].D), hx(t, kem.Tests[i].Z)...), hx(t, kem.Tests[i].EK)
		}
		cases = append(cases, c)
	}
	for _, g := range wp.TestGroups {
		for _, tc := range g.Tests {
			cases = append(cases, keyCase{dz: hx(t, tc.Seed), ek: hx(t, tc.EK)})
		}
	}
	if len(cases) < 30 {
		t.Fatalf("only %d cases", len(cases))
	}
	for i, c := range cases {
		seed := bytes.Repeat([]byte{byte(i)}, AuthoritySeedSize)
		copy(seed[edSeedEnd:mldsaSeedEnd], c.xi)
		copy(seed[mldsaSeedEnd:mlkemSeedEnd], c.dz)
		k, err := AuthorityKeysFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		if c.pk != nil && !bytes.Equal(k.Bundle().MLDSAPublicKey(), c.pk) {
			t.Errorf("case %d: ML-DSA-65 key differs", i)
		}
		if c.ek != nil && !bytes.Equal(k.Bundle().KEMPublicKey()[:len(c.ek)], c.ek) {
			t.Errorf("case %d: ML-KEM-768 key differs", i)
		}
	}
}

// TestExternalHybridNonCanonical feeds the non-canonical encodings Wycheproof uses against Ed25519 (S + L) and
// ML-DSA (hint padding, unsorted hint indices) into the hybrid Verify: an otherwise valid signature with either part
// re-encoded is rejected (SG-2, SG-3).
func TestExternalHybridNonCanonical(t *testing.T) {
	a, _, _, _ := fixtures(t)
	msg := []byte("external vectors")
	// ML-DSA-65 hint section: ω = 55 index bytes, then k = 6 cumulative counts (FIPS 204 HintBitPack).
	const omega, k = 55, 6
	// Signing is hedged, so the hint layout differs per signature. Both ML-DSA cases need a free index byte after
	// the last hint and one polynomial with two hints; sign again until a signature has both (a few tries at most).
	var sig *Signature
	var h, lo int
	for try := 0; sig == nil; try++ {
		if try == 100 {
			t.Fatal("no signature with a usable hint layout in 100 tries")
		}
		c, err := a.Sign("log/account", msg)
		if err != nil {
			t.Fatal(err)
		}
		h = len(c.ml) - omega - k
		if int(c.ml[len(c.ml)-1]) >= omega {
			continue
		}
		for i := range k {
			first := 0
			if i > 0 {
				first = int(c.ml[h+omega+i-1])
			}
			if int(c.ml[h+omega+i])-first >= 2 {
				sig, lo = c, first
				break
			}
		}
	}
	if err := Verify(a.Bundle(), "log/account", msg, sig); err != nil {
		t.Fatal(err)
	}
	// S + L: the same scalar, non-canonical (Wycheproof "SignatureMalleability").
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	s := slices.Clone(sig.ed[32:])
	slices.Reverse(s)
	s = new(big.Int).Add(new(big.Int).SetBytes(s), l).FillBytes(make([]byte, 32))
	slices.Reverse(s)
	edSL := append(slices.Clone(sig.ed[:32]), s...)
	padding := slices.Clone(sig.ml)
	padding[h+omega-1] = 1 // a non-zero byte after the last index (Wycheproof "InvalidHintsEncoding")
	unsorted := slices.Clone(sig.ml)
	unsorted[h+lo], unsorted[h+lo+1] = unsorted[h+lo+1], unsorted[h+lo]
	for name, s := range map[string]*Signature{
		"ed S+L":            {s: sig.s, ed: edSL, ml: sig.ml},
		"ml hint padding":   {s: sig.s, ed: sig.ed, ml: padding},
		"ml unsorted hints": {s: sig.s, ed: sig.ed, ml: unsorted},
	} {
		if err := Verify(a.Bundle(), "log/account", msg, s); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := ParseSignature(s.Bytes()); err != nil {
			t.Errorf("%s: container rejected before Verify: %v", name, err)
		}
	}
}

// TestExternalHPKEOpen runs Wycheproof's HPKE decryption cases of the suite ML-KEM-768, HKDF-SHA256,
// ChaCha20Poly1305 through hpkeOpen. The suite differs from A7 in the KEM only; KDF, AEAD and the single-use key
// schedule are those of X-Wing, so the cases cover the wrapper (info and aad binding, truncated and modified
// ciphertexts, wrong enc lengths, implicit rejection) and its error mapping: every failure is ErrAuth.
func TestExternalHPKEOpen(t *testing.T) {
	var f struct {
		NumberOfTests int
		TestGroups    []struct {
			Tests []struct {
				wpCase
				SkRm string `json:"skRm"`
				Info string `json:"info"`
				AAD  string `json:"aad"`
				Enc  string `json:"enc"`
				CT   string `json:"ct"`
				PT   string `json:"pt"`
			}
		}
	}
	loadExternal(t, "wycheproof/hpke_mlkem768_chacha20poly1305.json", &f)
	n, valid := 0, 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			dk, err := mlkem.NewDecapsulationKey768(hx(t, tc.SkRm))
			if err != nil {
				t.Fatal(err)
			}
			sk, err := hpke.NewMLKEMPrivateKey(dk)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := hpkeOpen(gen1, sk, hx(t, tc.Enc), hx(t, tc.Info), hx(t, tc.AAD), hx(t, tc.CT))
			if tc.Result == "invalid" {
				wantErr(t, err, ErrAuth)
				continue
			}
			// "acceptable" is a 1024-byte info (LongInfo): hpkeOpen has no own limit on info and accepts it.
			if err != nil {
				t.Errorf("tc %d (%s): %v", tc.TcID, tc.Comment, err)
				continue
			}
			valid++
			if !bytes.Equal(pt, hx(t, tc.PT)) {
				t.Errorf("tc %d: plaintext differs", tc.TcID)
			}
		}
	}
	if n != f.NumberOfTests || valid == 0 {
		t.Fatalf("ran %d of %d, %d valid", n, f.NumberOfTests, valid)
	}
}

// TestExternalAESGCM checks the AES-GCM configuration of CAEAD-GCM (newGCM: 256-bit key, 12-byte nonce, 16-byte tag)
// with Wycheproof's group of exactly these sizes.
func TestExternalAESGCM(t *testing.T) {
	var f struct {
		NumberOfTests int
		TestGroups    []struct {
			Tests []struct {
				wpCase
				Key, IV, AAD, Msg, CT, Tag string
			}
		}
	}
	loadExternal(t, "wycheproof/aes_gcm_256_96_128.json", &f)
	n := 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			aead := newGCM(hx(t, tc.Key))
			sealed := append(hx(t, tc.CT), hx(t, tc.Tag)...)
			pt, err := aead.Open(nil, hx(t, tc.IV), sealed, hx(t, tc.AAD))
			if tc.Result == "invalid" {
				if err == nil {
					t.Errorf("tc %d: modified tag accepted", tc.TcID)
				}
				continue
			}
			if err != nil || !bytes.Equal(pt, hx(t, tc.Msg)) {
				t.Errorf("tc %d: %v", tc.TcID, err)
			}
			if !bytes.Equal(aead.Seal(nil, hx(t, tc.IV), hx(t, tc.Msg), hx(t, tc.AAD)), sealed) {
				t.Errorf("tc %d: ciphertext differs", tc.TcID)
			}
		}
	}
	if n != f.NumberOfTests || n == 0 {
		t.Fatalf("ran %d of %d", n, f.NumberOfTests)
	}
	if aead := newGCM(make([]byte, KeySize)); aead.NonceSize() != GCMNonceSize || aead.Overhead() != GCMTagSize {
		t.Fatal("GCM sizes")
	}
}

// TestExternalHMAC checks the Encrypt-then-MAC tag (encThenMAC, EqualMAC) with Wycheproof's HMAC-SHA256 cases. Only
// full 32-byte tags are accepted: a correctly truncated tag ("valid" in Wycheproof's groups with smaller tag sizes)
// is rejected, as is every modified one.
func TestExternalHMAC(t *testing.T) {
	type group struct {
		KeySize int `json:"keySize"`
		TagSize int `json:"tagSize"`
		Tests   []struct {
			wpCase
			Key string `json:"key"`
			Msg string `json:"msg"`
			Tag string `json:"tag"`
		} `json:"tests"`
	}
	var f wpFile[group]
	loadExternal(t, "wycheproof/hmac_sha256_test.json", &f)
	n, full, truncated := 0, 0, 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			key, msg, tag := hx(t, tc.Key), hx(t, tc.Msg), hx(t, tc.Tag)
			// iv ‖ ct is one HMAC input; the split does not matter.
			got := encThenMAC(key, msg[:len(msg)/2], msg[len(msg)/2:])
			err := EqualMAC(got, tag)
			switch {
			case tc.Result == "valid" && g.TagSize == 8*MACSize:
				full++
				if err != nil {
					t.Errorf("tc %d: valid tag rejected", tc.TcID)
				}
			case tc.Result == "valid":
				truncated++
				if !bytes.Equal(got[:len(tag)], tag) {
					t.Errorf("tc %d: truncated tag is not a prefix", tc.TcID)
				}
				wantErr(t, err, ErrAuth)
			default:
				wantErr(t, err, ErrAuth)
			}
			if g.KeySize == 8*KeySize {
				// EncThenMACOpen checks the tag before it decrypts: a wrong tag never reaches AES-CBC.
				_, err := EncThenMACOpen(make([]byte, KeySize), key, msg[:min(len(msg), 16)], msg[min(len(msg), 16):], tag)
				if tc.Result != "valid" || g.TagSize != 8*MACSize {
					wantErr(t, err, ErrAuth)
				}
			}
		}
	}
	if n != f.NumberOfTests || full == 0 || truncated == 0 {
		t.Fatalf("ran %d of %d, full %d, truncated %d", n, f.NumberOfTests, full, truncated)
	}
}

// TestExternalHKDFExpand checks HKDFExpand (the expand step alone, Bitwarden) with Wycheproof's HKDF-SHA256 cases:
// the extract step is computed here, the output must match, and sizes beyond 255·32 are ErrLength.
func TestExternalHKDFExpand(t *testing.T) {
	type group struct {
		Tests []struct {
			wpCase
			IKM  string `json:"ikm"`
			Salt string `json:"salt"`
			Info string `json:"info"`
			Size int    `json:"size"`
			OKM  string `json:"okm"`
		} `json:"tests"`
	}
	f := loadWycheproof[group](t, "hkdf_sha256_test.json")
	n := 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			salt := hx(t, tc.Salt)
			if len(salt) == 0 {
				salt = make([]byte, sha256.Size)
			}
			m := hmac.New(sha256.New, salt)
			m.Write(hx(t, tc.IKM))
			okm, err := HKDFExpand(m.Sum(nil), hx(t, tc.Info), tc.Size)
			if tc.Result == "invalid" {
				wantErr(t, err, ErrLength)
				continue
			}
			if err != nil || hex.EncodeToString(okm) != tc.OKM {
				t.Errorf("tc %d: %v", tc.TcID, err)
			}
		}
	}
	if n != f.NumberOfTests {
		t.Fatalf("ran %d of %d", n, f.NumberOfTests)
	}
}
