// Package conformance checks the committed test vectors in spec/test-vectors against the formulas of the
// specification (spec/01, spec/02), recomputed here with the Go standard library only (review note R1-9 of
// 2026-12-21). The generator internal/testvectors and the checks in core/crypto both run core/crypto, so a formula
// that core/crypto gets wrong would be wrong in the vectors too; this package does not import any Symbolon package
// and would notice. CBOR, XChaCha20-Poly1305 and the code alphabet are written here from the RFCs and the spec.
package conformance

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type vector struct {
	Name   string            `json:"name"`
	Input  map[string]string `json:"input"`
	Output map[string]string `json:"output"`
	Valid  bool              `json:"valid"`
}

func load(t *testing.T, name string) []vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []vector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatalf("%s: no vectors", name)
	}
	return f.Vectors
}

func uh(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// label is LABEL(x) = "symbolon/v1/" ‖ x (01 §2).
func label(x string) []byte { return []byte("symbolon/v1/" + x) }

func len16(b []byte) []byte { return binary.BigEndian.AppendUint16(nil, uint16(len(b))) }

// sum returns H(parts…) = SHA-256 of the concatenation.
func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func kdf(t *testing.T, ikm, salt []byte, info []byte, n int) []byte {
	t.Helper()
	k, err := hkdf.Key(sha256.New, ikm, salt, string(info), n)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mac is MAC(K, label, msg) = HMAC-SHA-256(K, LABEL("mac") ‖ len16(label) ‖ label ‖ H(msg)) (01 §2).
func mac(key []byte, lab string, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(cat(label("mac"), len16([]byte(lab)), []byte(lab), sum(msg)))
	return m.Sum(nil)
}

// gen is the generation byte of generation 1 (01 §1.1).
const gen = 1

// caeadKeys derives C ‖ Ke of CAEAD and CAEAD-GCM: HKDF(K, salt = nonce, info = LABEL("caead") ‖ g ‖ len16(label) ‖
// label ‖ H(ad), 64) (01 §3, §4).
func caeadKeys(t *testing.T, key, nonce []byte, lab string, ad []byte) (commit, ke []byte) {
	okm := kdf(t, key, nonce, cat(label("caead"), []byte{gen}, len16([]byte(lab)), []byte(lab), sum(ad)), 64)
	return okm[:32], okm[32:]
}

// caeadOpen opens g ‖ nonce(24) ‖ C ‖ ct ‖ tag (01 §3); ok is false on any failure.
func caeadOpen(t *testing.T, key []byte, lab string, ad, sealed []byte) ([]byte, bool) {
	if len(sealed) < 1+24+32+16 || sealed[0] != gen {
		return nil, false
	}
	nonce, c := sealed[1:25], sealed[25:57]
	commit, ke := caeadKeys(t, key, nonce, lab, ad)
	if !hmac.Equal(commit, c) {
		return nil, false
	}
	return xOpen(ke, nonce, sealed[57:], sum(ad))
}

func TestXChaCha20Poly1305(t *testing.T) {
	// draft-irtf-cfrg-xchacha-03, appendix A.3.1.
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, " +
		"sunscreen would be it.")
	ad := uh(t, "50515253c0c1c2c3c4c5c6c7")
	key := uh(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := uh(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	want := uh(t, "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39"+
		"ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97"+
		"637da9768812f615c68b13b52e"+"c0875924c1c7987947deafd8780acf49")
	if got := xSeal(key, nonce, pt, ad); !bytes.Equal(got, want) {
		t.Fatalf("seal %x", got)
	}
	if got, ok := xOpen(key, nonce, want, ad); !ok || !bytes.Equal(got, pt) {
		t.Fatal("open")
	}
}

// TestCAEAD: caead.json and wrap.json (Wrap = CAEAD with "wrap/" ‖ label, 01 §5).
func TestCAEAD(t *testing.T) {
	type names struct{ key, pt, out, prefix string }
	for file, n := range map[string]names{
		"caead.json": {"key", "pt", "sealed", ""},
		"wrap.json":  {"kek", "key", "wrapped", "wrap/"},
	} {
		for _, v := range load(t, file) {
			t.Run(file+"/"+v.Name, func(t *testing.T) {
				k, ad, lab := uh(t, v.Input[n.key]), uh(t, v.Input["ad"]), n.prefix+v.Input["label"]
				if !v.Valid {
					if _, ok := caeadOpen(t, k, lab, ad, uh(t, v.Input[n.out])); ok {
						t.Fatal("negative vector opens")
					}
					return
				}
				nonce, pt := uh(t, v.Input["nonce"]), uh(t, v.Input[n.pt])
				commit, ke := caeadKeys(t, k, nonce, lab, ad)
				sealed := cat([]byte{gen}, nonce, commit, xSeal(ke, nonce, pt, sum(ad)))
				if !bytes.Equal(sealed, uh(t, v.Output[n.out])) {
					t.Fatalf("sealed %x", sealed)
				}
				if got, ok := caeadOpen(t, k, lab, ad, sealed); !ok || !bytes.Equal(got, pt) {
					t.Fatal("does not open")
				}
				if c := v.Output["commitment"]; c != "" && !bytes.Equal(commit, uh(t, c)) {
					t.Fatal("commitment")
				}
			})
		}
	}
}

// TestCAEADGCM: caead-gcm.json, g ‖ nonce(12) ‖ C ‖ AES-256-GCM(Ke, nonce, pt, H(ad)) (01 §4).
func TestCAEADGCM(t *testing.T) {
	gcm := func(t *testing.T, ke []byte) cipher.AEAD {
		b, err := aes.NewCipher(ke)
		if err != nil {
			t.Fatal(err)
		}
		a, err := cipher.NewGCM(b)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, v := range load(t, "caead-gcm.json") {
		t.Run(v.Name, func(t *testing.T) {
			k, ad, lab := uh(t, v.Input["key"]), uh(t, v.Input["ad"]), v.Input["label"]
			if !v.Valid {
				s := uh(t, v.Input["sealed"])
				if len(s) < 1+12+32+16 || s[0] != gen {
					return
				}
				commit, ke := caeadKeys(t, k, s[1:13], lab, ad)
				if !hmac.Equal(commit, s[13:45]) {
					return
				}
				if _, err := gcm(t, ke).Open(nil, s[1:13], s[45:], sum(ad)); err == nil {
					t.Fatal("negative vector opens")
				}
				return
			}
			nonce := uh(t, v.Input["nonce"])
			commit, ke := caeadKeys(t, k, nonce, lab, ad)
			sealed := cat([]byte{gen}, nonce, commit, gcm(t, ke).Seal(nil, nonce, uh(t, v.Input["pt"]), sum(ad)))
			if !bytes.Equal(sealed, uh(t, v.Output["sealed"])) {
				t.Fatalf("sealed %x", sealed)
			}
		})
	}
}

// TestMAC: mac.json; K_p = HKDF(code, salt = empty, info = LABEL("pairing"), 32) where the code is given.
func TestMAC(t *testing.T) {
	for _, v := range load(t, "mac.json") {
		t.Run(v.Name, func(t *testing.T) {
			key, msg := uh(t, v.Input["key"]), uh(t, v.Input["msg"])
			if code := v.Input["code"]; code != "" && !bytes.Equal(kdf(t, uh(t, code), nil, label("pairing"), 32), key) {
				t.Fatal("K_p")
			}
			got := mac(key, v.Input["label"], msg)
			if v.Valid {
				if !bytes.Equal(got, uh(t, v.Output["tag"])) {
					t.Fatalf("tag %x", got)
				}
				return
			}
			if hmac.Equal(got, uh(t, v.Input["tag"])) {
				t.Fatal("negative vector verifies")
			}
		})
	}
}

// bundleOf returns CBOR{g, sig_ed, sig_ml, kem} of the A9 seed layout (01 §7): Ed25519 seed[0:32], ML-DSA-87
// seed[32:64], ML-KEM-1024 seed[64:128], P-384 seed[128:176], kem = ML-KEM-1024 encapsulation key ‖ uncompressed P-384
// public key.
func bundleOf(t *testing.T, seed []byte) []byte {
	t.Helper()
	ed := ed25519.NewKeyFromSeed(seed[:32]).Public().(ed25519.PublicKey)
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed[32:64])
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed[64:128])
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.P384().NewPrivateKey(seed[128:176])
	if err != nil {
		t.Fatal(err)
	}
	return enc(map[string]any{"g": uint64(gen), "sig_ed": []byte(ed), "sig_ml": ml.PublicKey().Bytes(),
		"kem": cat(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes())})
}

// kid is H(LABEL("kid") ‖ bundle) (01 §7).
func kid(bundle []byte) []byte { return sum(label("kid"), bundle) }

func TestKid(t *testing.T) {
	for _, v := range load(t, "kid.json") {
		if !v.Valid {
			continue // bundle validation (BV-1…BV-5) is checked by core/crypto against the same file
		}
		if !bytes.Equal(kid(uh(t, v.Input["bundle"])), uh(t, v.Output["kid"])) {
			t.Errorf("%s: kid", v.Name)
		}
	}
}

func TestAuthoritySeed(t *testing.T) {
	for _, v := range load(t, "authority-seed.json") {
		okm := kdf(t, uh(t, v.Input["secret"]), uh(t, v.Input["authority_id"]), label("authority-seed"), 176)
		b := bundleOf(t, okm)
		if !bytes.Equal(okm, uh(t, v.Output["okm"])) || !bytes.Equal(b, uh(t, v.Output["bundle"])) ||
			!bytes.Equal(kid(b), uh(t, v.Output["kid"])) {
			t.Errorf("%s: seed, bundle or kid", v.Name)
		}
	}
}

// signed is m = LABEL("sig") ‖ g ‖ len16(label) ‖ label ‖ H(msg) (01 §6).
func signed(lab string, msg []byte) []byte {
	return cat(label("sig"), []byte{gen}, len16([]byte(lab)), []byte(lab), sum(msg))
}

// verify checks a signature container {g, ed, ml} against a bundle: generation 1, both halves (01 §6, SG-4).
func verify(bundle []byte, lab string, msg, sig []byte) bool {
	b, err := fields(bundle, "g", "sig_ed", "sig_ml", "kem")
	if err != nil || b["g"] != uint64(gen) {
		return false
	}
	s, err := fields(sig, "g", "ed", "ml")
	if err != nil || s["g"] != uint64(gen) {
		return false
	}
	edPub, ok1 := b["sig_ed"].([]byte)
	mlPub, ok2 := b["sig_ml"].([]byte)
	edSig, ok3 := s["ed"].([]byte)
	mlSig, ok4 := s["ml"].([]byte)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(edPub) != ed25519.PublicKeySize {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPub)
	if err != nil {
		return false
	}
	m := signed(lab, msg)
	return ed25519.Verify(edPub, m, edSig) && mldsa.Verify(pk, m, mlSig, &mldsa.Options{Context: "symbolon/v1"}) == nil
}

// TestSign: sign.json; the Ed25519 half is deterministic and recomputed from the seed, the hedged ML-DSA half is
// verified.
func TestSign(t *testing.T) {
	for _, v := range load(t, "sign.json") {
		t.Run(v.Name, func(t *testing.T) {
			bundle, lab, msg := uh(t, v.Input["bundle"]), v.Input["label"], uh(t, v.Input["msg"])
			if !v.Valid {
				if verify(bundle, lab, msg, uh(t, v.Input["sig"])) {
					t.Fatal("negative vector verifies")
				}
				return
			}
			seed := uh(t, v.Input["seed"])
			if !bytes.Equal(bundleOf(t, seed), bundle) {
				t.Fatal("bundle of the seed")
			}
			edSig := ed25519.Sign(ed25519.NewKeyFromSeed(seed[:32]), signed(lab, msg))
			if !bytes.Equal(edSig, uh(t, v.Output["sig_ed"])) {
				t.Fatal("sig_ed")
			}
			if !verify(bundle, lab, msg, uh(t, v.Output["sig"])) {
				t.Fatal("signature does not verify")
			}
		})
	}
}

// scOpen opens an envelope CBOR{g, sender, recipient, ctx, enc, ct} (01 §9): HPKE MLKEM1024-P384 / HKDF-SHA256 /
// ChaCha20-Poly1305 with info = LABEL("sc") ‖ g ‖ H(CBOR{ctx, sender, recipient}) and aad = H(ctx), the inner
// signature over {ctx, sender, recipient, payload_hash} with label "sc", sender and recipient the kids.
func scOpen(t *testing.T, seed, envelope, sender, ctx []byte) ([]byte, bool) {
	e, err := fields(envelope, "g", "sender", "recipient", "ctx", "enc", "ct")
	if err != nil || e["g"] != uint64(gen) {
		return nil, false
	}
	es, _ := e["sender"].([]byte)
	er, _ := e["recipient"].([]byte)
	ec, _ := e["ctx"].([]byte)
	ee, _ := e["enc"].([]byte)
	ect, _ := e["ct"].([]byte)
	if !bytes.Equal(er, kid(bundleOf(t, seed))) || !bytes.Equal(es, kid(sender)) || !bytes.Equal(ec, ctx) {
		return nil, false
	}
	dk, _ := mlkem.NewDecapsulationKey1024(seed[64:128])
	x, _ := ecdh.P384().NewPrivateKey(seed[128:176])
	sk, err := hpke.NewHybridPrivateKey(dk, x)
	if err != nil {
		t.Fatal(err)
	}
	info := cat(label("sc"), []byte{gen}, sum(enc(map[string]any{"ctx": ec, "sender": es, "recipient": er})))
	r, err := hpke.NewRecipient(ee, sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		return nil, false
	}
	pt, err := r.Open(sum(ec), ect)
	if err != nil {
		return nil, false
	}
	p, err := fields(pt, "payload", "sig")
	if err != nil {
		return nil, false
	}
	payload, _ := p["payload"].([]byte)
	sig, ok := p["sig"].(map[string]any)
	if !ok {
		return nil, false
	}
	msg := enc(map[string]any{"ctx": ec, "sender": es, "recipient": er, "payload_hash": sum(payload)})
	if !verify(sender, "sc", msg, enc(sig)) {
		return nil, false
	}
	return payload, true
}

func TestSC(t *testing.T) {
	for _, v := range load(t, "sc.json") {
		t.Run(v.Name, func(t *testing.T) {
			payload, ok := scOpen(t, uh(t, v.Input["recipient_seed"]), uh(t, v.Input["envelope"]),
				uh(t, v.Input["expected_sender"]), uh(t, v.Input["expected_ctx"]))
			if v.Valid != ok {
				t.Fatalf("opened = %v, valid = %v", ok, v.Valid)
			}
			if ok && !bytes.Equal(payload, uh(t, v.Output["payload"])) {
				t.Fatal("payload")
			}
		})
	}
}

// bindTag is MAC(K_bind, "authority-bind", {account, genesis, authority, kind, at: {seq, hash}}) (02 §3.4).
func bindTag(t *testing.T, v vector, kb []byte) []byte {
	seq, err := strconv.ParseUint(v.Input["at_seq"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return mac(kb, "authority-bind", enc(map[string]any{"account": uh(t, v.Input["account"]),
		"genesis": uh(t, v.Input["genesis"]), "authority": uh(t, v.Input["authority"]), "kind": "passkey",
		"at": map[string]any{"seq": seq, "hash": uh(t, v.Input["at_hash"])}}))
}

// TestPRF: prf.json (02 §3.2, §3.4; 07 KS-14).
func TestPRF(t *testing.T) {
	salt := func(in []byte) []byte { return sum([]byte("WebAuthn PRF"), []byte{0}, in) }
	for _, v := range load(t, "prf.json") {
		t.Run(v.Name, func(t *testing.T) {
			prf, auth := uh(t, v.Input["prf_out"]), uh(t, v.Input["authority"])
			switch v.Input["op"] {
			case "passkey":
				in := cat(label("prf"), uh(t, v.Input["account"]), auth)
				seed := kdf(t, prf, auth, label("authority-seed"), 176)
				kb := kdf(t, prf, auth, label("authority-bind"), 32)
				for name, got := range map[string][]byte{"prf_input": in, "salt": salt(in), "seed": seed,
					"kid": kid(bundleOf(t, seed)), "k_bind": kb, "bind": bindTag(t, v, kb)} {
					if !bytes.Equal(got, uh(t, v.Output[name])) {
						t.Errorf("%s", name)
					}
				}
			case "bind":
				kb := kdf(t, prf, auth, label("authority-bind"), 32)
				if hmac.Equal(bindTag(t, v, kb), uh(t, v.Input["bind"])) {
					t.Fatal("negative bind verifies")
				}
			case "unlock", "unwrap":
				in := cat(label("unlock"), auth)
				ku := kdf(t, prf, auth, label("security-key-unlock"), 32)
				ad := enc(map[string]any{"authority": auth, "credential": sum(uh(t, v.Input["credential"]))})
				got, ok := caeadOpen(t, ku, "wrap/platform-secret", ad, uh(t, v.Input["wrap"]+v.Output["wrap"]))
				if v.Valid != ok {
					t.Fatalf("unwrap = %v", ok)
				}
				if v.Valid && (!bytes.Equal(got, uh(t, v.Input["platform_secret"])) ||
					!bytes.Equal(in, uh(t, v.Output["unlock_input"])) || !bytes.Equal(salt(in), uh(t, v.Output["salt"])) ||
					!bytes.Equal(ku, uh(t, v.Output["k_unlock"]))) {
					t.Fatal("unlock")
				}
			default:
				t.Fatalf("op %q", v.Input["op"])
			}
		})
	}
}

func TestSafetyNumber(t *testing.T) {
	for _, v := range load(t, "safety-number.json") {
		a, b := uh(t, v.Input["kid_a"]), uh(t, v.Input["kid_b"])
		if bytes.Compare(a, b) > 0 {
			a, b = b, a
		}
		okm := kdf(t, sum(label("safety-number"), a, b), nil, label("safety-number-digits"), 60)
		var groups []string
		for i := range 12 {
			var x uint64
			for _, c := range okm[5*i : 5*i+5] {
				x = x<<8 | uint64(c)
			}
			groups = append(groups, fmt.Sprintf("%05d", x%100000))
		}
		if strings.Join(groups, " ") != v.Output["digits"] {
			t.Errorf("%s: %s", v.Name, strings.Join(groups, " "))
		}
	}
}

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// base32 is the Crockford Base32 text of a 140-bit V, 28 symbols in 7 groups of 4 (01 §10, §11).
func base32(v *big.Int) string {
	var sb strings.Builder
	for j := 27; j >= 0; j-- {
		d := new(big.Int).Rsh(v, uint(5*j))
		sb.WriteByte(crockford[d.And(d, big.NewInt(31)).Int64()])
		if j%4 == 0 && j > 0 {
			sb.WriteByte('-')
		}
	}
	return sb.String()
}

func TestFingerprint(t *testing.T) {
	for _, v := range load(t, "fingerprint.json") {
		x := uh(t, v.Input["x"])
		if got := base32(new(big.Int).Rsh(new(big.Int).SetBytes(x[:18]), 4)); got != v.Output["fingerprint"] {
			t.Errorf("%s: %s", v.Name, got)
		}
	}
}

// codeCheck is the top 10 bits of H(LABEL("code-check") ‖ b) (01 §10).
func codeCheck(b []byte) int64 {
	h := sum(label("code-check"), b)
	return int64(h[0])<<2 | int64(h[1]>>6)
}

// parseCode applies CD-1…CD-4 (01 §10).
func parseCode(s string) ([]byte, bool) {
	s = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(s))
	if len(s) != 28 {
		return nil, false
	}
	v := new(big.Int)
	for _, c := range s {
		i := strings.IndexRune(crockford, c)
		if i < 0 {
			return nil, false
		}
		v.Lsh(v, 5).Or(v, big.NewInt(int64(i)))
	}
	chk := new(big.Int).And(v, big.NewInt(1023)).Int64()
	b := new(big.Int).Rsh(v, 10).FillBytes(make([]byte, 17))
	return b, chk == codeCheck(b)
}

func TestCode(t *testing.T) {
	for _, v := range load(t, "code.json") {
		t.Run(v.Name, func(t *testing.T) {
			switch v.Input["op"] {
			case "format":
				b := uh(t, v.Input["code"])
				val := new(big.Int).Lsh(new(big.Int).SetBytes(b), 10)
				if got := base32(val.Or(val, big.NewInt(codeCheck(b)))); got != v.Output["text"] {
					t.Fatalf("text %s", got)
				}
			case "parse":
				b, ok := parseCode(v.Input["text"])
				if ok != v.Valid {
					t.Fatalf("parsed = %v", ok)
				}
				if ok && !bytes.Equal(b, uh(t, v.Output["code"])) {
					t.Fatal("code")
				}
			default:
				t.Fatalf("op %q", v.Input["op"])
			}
		})
	}
}
