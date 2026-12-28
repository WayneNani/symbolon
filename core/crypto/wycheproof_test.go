package crypto

// Wycheproof vectors for the primitives this package wraps. The JSON files in testdata/wycheproof are vendored
// unchanged from https://github.com/C2SP/wycheproof (directory testvectors_v1, commit
// 65ca494727a52944c204441c860b039e6786b99b, for mldsa_87_verify_test.json
// cb2308fa39a7451e03405ef4796d62dc9924d82d, Apache License 2.0):
//
//	ed25519_test.json            strict Ed25519 (parseEd25519 + verifyEd25519)
//	xchacha20_poly1305_test.json XChaCha20-Poly1305 inside CAEAD (xSeal, xOpen)
//	x25519_test.json             X25519 of request links and the extension pairing, and the low-order check
//	hkdf_sha256_test.json        HKDF
//	mldsa_87_verify_test.json    ML-DSA-87 public key parsing (as in ParseBundle) and verification
//
// Expected deviations are listed per test case below.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type wpFile[G any] struct {
	Algorithm     string `json:"algorithm"`
	NumberOfTests int    `json:"numberOfTests"`
	TestGroups    []G    `json:"testGroups"`
}

type wpCase struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Result  string   `json:"result"`
}

func loadWycheproof[G any](t *testing.T, name string) wpFile[G] {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "wycheproof", name))
	if err != nil {
		t.Fatal(err)
	}
	var f wpFile[G]
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func hx(t *testing.T, s string) []byte { return unhex(t, s) }

func TestWycheproofEd25519(t *testing.T) {
	type group struct {
		PublicKey struct {
			PK string `json:"pk"`
		} `json:"publicKey"`
		Tests []struct {
			wpCase
			Msg string `json:"msg"`
			Sig string `json:"sig"`
		} `json:"tests"`
	}
	f := loadWycheproof[group](t, "ed25519_test.json")
	n, smallOrder, mixedAccepted, mixedRejected := 0, 0, 0, 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			ok := false
			pk, err := parseEd25519(hx(t, g.PublicKey.PK))
			if err == nil {
				ok = verifyEd25519(pk, hx(t, tc.Msg), hx(t, tc.Sig))
			}
			switch {
			case slices.Contains(tc.Flags, "SmallOrderPublicKey"):
				// Deviation (A5): Wycheproof marks these "acceptable"; Symbolon rejects small-order keys.
				smallOrder++
				if ok {
					t.Errorf("tc %d: small-order public key accepted", tc.TcID)
				}
			case tc.Result == "valid":
				if !ok {
					t.Errorf("tc %d (%s): valid signature rejected", tc.TcID, tc.Comment)
				}
			case tc.Result == "invalid":
				if ok {
					t.Errorf("tc %d (%s): invalid signature accepted", tc.TcID, tc.Comment)
				}
			default:
				// "acceptable" mixed-order public keys: cofactorless verification accepts or rejects them
				// depending on the signature; A5 only requires small-order rejection. Both outcomes are allowed.
				if ok {
					mixedAccepted++
				} else {
					mixedRejected++
				}
			}
		}
	}
	if n != f.NumberOfTests {
		t.Fatalf("ran %d of %d tests", n, f.NumberOfTests)
	}
	if smallOrder == 0 {
		t.Fatal("no small-order cases found")
	}
	t.Logf("small-order rejected: %d; acceptable mixed-order: %d accepted, %d rejected", smallOrder, mixedAccepted,
		mixedRejected)
}

func TestWycheproofXChaCha20Poly1305(t *testing.T) {
	type group struct {
		IvSize  int `json:"ivSize"`
		KeySize int `json:"keySize"`
		TagSize int `json:"tagSize"`
		Tests   []struct {
			wpCase
			Key string `json:"key"`
			IV  string `json:"iv"`
			AAD string `json:"aad"`
			Msg string `json:"msg"`
			CT  string `json:"ct"`
			Tag string `json:"tag"`
		} `json:"tests"`
	}
	f := loadWycheproof[group](t, "xchacha20_poly1305_test.json")
	n, skipped := 0, 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			if g.IvSize != 8*NonceSize {
				// Not applicable: CAEAD always passes a 24-byte nonce (InvalidNonceSize cases).
				skipped++
				continue
			}
			key, iv, aad := hx(t, tc.Key), hx(t, tc.IV), hx(t, tc.AAD)
			ct := append(hx(t, tc.CT), hx(t, tc.Tag)...)
			pt, err := xOpen(key, iv, aad, ct)
			if tc.Result == "invalid" {
				if err == nil {
					t.Errorf("tc %d: invalid ciphertext accepted", tc.TcID)
				}
				continue
			}
			if err != nil {
				t.Errorf("tc %d: %v", tc.TcID, err)
				continue
			}
			if !bytes.Equal(pt, hx(t, tc.Msg)) {
				t.Errorf("tc %d: plaintext mismatch", tc.TcID)
			}
			if !bytes.Equal(xSeal(key, iv, aad, hx(t, tc.Msg), nil), ct) {
				t.Errorf("tc %d: ciphertext mismatch", tc.TcID)
			}
		}
	}
	if n != f.NumberOfTests {
		t.Fatalf("ran %d of %d tests", n, f.NumberOfTests)
	}
	if skipped == n {
		t.Fatal("everything skipped")
	}
}

func TestWycheproofX25519(t *testing.T) {
	type group struct {
		Curve string `json:"curve"`
		Tests []struct {
			wpCase
			Public  string `json:"public"`
			Private string `json:"private"`
			Shared  string `json:"shared"`
		} `json:"tests"`
	}
	f := loadWycheproof[group](t, "x25519_test.json")
	n, low := 0, 0
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			n++
			priv, err := ecdh.X25519().NewPrivateKey(hx(t, tc.Private))
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			pubBytes := hx(t, tc.Public)
			pub, err := ecdh.X25519().NewPublicKey(pubBytes)
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			shared, err := priv.ECDH(pub)
			zero := bytes.Equal(hx(t, tc.Shared), make([]byte, 32))
			if zero {
				// crypto/ecdh rejects the all-zero output; x25519LowOrder finds such keys up front.
				low++
				if err == nil {
					t.Errorf("tc %d: zero shared secret accepted", tc.TcID)
				}
				if !x25519LowOrder(pubBytes) {
					t.Errorf("tc %d: low-order point not detected", tc.TcID)
				}
				continue
			}
			if err != nil {
				t.Errorf("tc %d: %v", tc.TcID, err)
				continue
			}
			if hex.EncodeToString(shared) != tc.Shared {
				t.Errorf("tc %d: shared secret mismatch", tc.TcID)
			}
			if x25519LowOrder(pubBytes) {
				t.Errorf("tc %d: point wrongly flagged as low order", tc.TcID)
			}
		}
	}
	if n != f.NumberOfTests {
		t.Fatalf("ran %d of %d tests", n, f.NumberOfTests)
	}
	if low == 0 {
		t.Fatal("no low-order cases found")
	}
}

func TestWycheproofHKDF(t *testing.T) {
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
			okm, err := HKDF(hx(t, tc.IKM), hx(t, tc.Salt), hx(t, tc.Info), tc.Size)
			if tc.Result == "invalid" {
				if err == nil {
					t.Errorf("tc %d: invalid size accepted", tc.TcID)
				}
				continue
			}
			if err != nil {
				t.Errorf("tc %d: %v", tc.TcID, err)
				continue
			}
			if hex.EncodeToString(okm) != tc.OKM {
				t.Errorf("tc %d: okm mismatch", tc.TcID)
			}
		}
	}
	if n != f.NumberOfTests {
		t.Fatalf("ran %d of %d tests", n, f.NumberOfTests)
	}
}

func TestWycheproofMLDSA87(t *testing.T) {
	type group struct {
		PublicKey string `json:"publicKey"`
		Tests     []struct {
			wpCase
			Msg string `json:"msg"`
			Sig string `json:"sig"`
			Ctx string `json:"ctx"`
		} `json:"tests"`
	}
	f := loadWycheproof[group](t, "mldsa_87_verify_test.json")
	n := 0
	for _, g := range f.TestGroups {
		pk, keyErr := mldsa.NewPublicKey(mldsa.MLDSA87(), hx(t, g.PublicKey))
		for _, tc := range g.Tests {
			n++
			ok := false
			if keyErr == nil {
				ok = verifyMLDSA(pk, hx(t, tc.Msg), hx(t, tc.Sig), string(hx(t, tc.Ctx)))
			}
			if ok != (tc.Result == "valid") {
				t.Errorf("tc %d (%s): got %v, want %s", tc.TcID, tc.Comment, ok, tc.Result)
			}
		}
	}
	if n != f.NumberOfTests {
		t.Fatalf("ran %d of %d tests", n, f.NumberOfTests)
	}
}
