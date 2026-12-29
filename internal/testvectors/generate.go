// Package testvectors generates the JSON test vectors in spec/test-vectors from fixed inputs.
//
// The generator runs as a test, because deterministic output needs testing/cryptotest to fix the randomness of
// CAEAD nonces, hedged ML-DSA signatures and HPKE encapsulation:
//
//	go test ./internal/testvectors -run TestVectorsAreCurrent -update
//
// Without -update the test fails if the committed files differ from the generator output. If a Go release changes
// how the standard library consumes randomness, regenerate the files: the vectors stay valid (open and verify are
// deterministic), only the randomised outputs change.
package testvectors

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// File is one vector file.
type File struct {
	Construction string `json:"construction"`
	Spec         string `json:"spec"`
	Notes        string `json:"notes,omitempty"`
	// Common are inputs that every vector of the file shares.
	Common  map[string]string `json:"common,omitempty"`
	Vectors []Vector          `json:"vectors"`
}

// Vector is one test case. All input and output values are strings: hex for bytes, plain text otherwise.
// Negative vectors (valid = false) name the expected error class in Error and the violated spec rule in Rule.
type Vector struct {
	Name   string            `json:"name"`
	Input  map[string]string `json:"input"`
	Output map[string]string `json:"output,omitempty"`
	Valid  bool              `json:"valid"`
	Error  string            `json:"error,omitempty"`
	Rule   string            `json:"rule,omitempty"`
}

// ErrorNames maps the errors of package crypto to the error classes used in the vectors.
var ErrorNames = map[crypto.Error]string{
	crypto.ErrAuth:           "auth",
	crypto.ErrMalformed:      "malformed",
	crypto.ErrTooLarge:       "too-large",
	crypto.ErrLabel:          "label",
	crypto.ErrKeySize:        "key-size",
	crypto.ErrLength:         "length",
	crypto.ErrPublicKey:      "public-key",
	crypto.ErrSignature:      "signature",
	crypto.ErrWrongRecipient: "wrong-recipient",
	crypto.ErrWrongSender:    "wrong-sender",
	crypto.ErrWrongContext:   "wrong-context",
	crypto.ErrKeyChanged:     "key-changed",
	crypto.ErrCodeFormat:     "code-format",
	crypto.ErrCodeChecksum:   "code-checksum",
	crypto.ErrCTAPProtocol:   "ctap-protocol",
	crypto.ErrGeneration:     "generation",
}

// Generate returns the content of every vector file, keyed by file name. reset(seed) must make the process-wide
// cryptographic randomness deterministic (testing/cryptotest.SetGlobalRandom); it is called once per file.
func Generate(reset func(seed uint64)) (map[string][]byte, error) {
	gens := []struct {
		name string
		gen  func() (*File, error)
	}{
		{"caead.json", genCAEAD},
		{"wrap.json", genWrap},
		{"sign.json", genSign},
		{"sc.json", genSC},
		{"kid.json", genKid},
		{"authority-seed.json", genAuthoritySeed},
		{"code.json", genCode},
		{"safety-number.json", genSafetyNumber},
		{"mac.json", genMAC},
		{"fingerprint.json", genFingerprint},
		{"session-sig.json", genSessionSig},
		{"caead-gcm.json", genCAEADGCM},
		{"share-link.json", genShareLink},
		{"shamir.json", genShamir},
		{"browser-ext.json", genBrowserExt},
		{"webpush.json", genWebPush},
		{"request-link.json", func() (*File, error) { return genRequestLink(reset) }},
		{"ctap.json", genCTAP},
		{"prf.json", genPRF},
		{"idp.json", genIdP},
		{"cbor.json", genCBOR},
		{"hpke.json", genHPKE},
		{"item.json", genItem},
		{"export.json", genExport},
		{"vault-log.json", genVaultLog},
	}
	out := make(map[string][]byte, len(gens))
	for i, g := range gens {
		reset(uint64(i + 1))
		f, err := g.gen()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", g.name, err)
		}
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", g.name, err)
		}
		out[g.name] = append(b, '\n')
	}
	return out, nil
}

// h is a short alias for lowercase hex.
func h(b []byte) string { return hex.EncodeToString(b) }

// seq returns n bytes start, start+1, ….
func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// flip returns a copy of b with the byte at i (negative: from the end) XORed with 0x01.
func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	if i < 0 {
		i += len(c)
	}
	c[i] ^= 0x01
	return c
}

func mustCBOR(v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// negative turns the error of a rejected operation into a negative vector, and fails if the operation succeeded
// or failed with an error outside package crypto. The rule identifier is looked up in rules by name ("" if absent).
func negative(name string, in map[string]string, err error) (Vector, error) {
	if err == nil {
		return Vector{}, fmt.Errorf("negative case %q was accepted", name)
	}
	var ce crypto.Error
	if !errors.As(err, &ce) {
		return Vector{}, fmt.Errorf("negative case %q: unexpected error %w", name, err)
	}
	return Vector{Name: name, Input: in, Valid: false, Error: ErrorNames[ce], Rule: rules[name]}, nil
}

// rules maps negative vector names to the spec rule they violate (01 §3 CA, §6 SG, §7 BV, §9 SC, §10 CD).
var rules = map[string]string{
	// webpush.json
	"webpush: modified tag": "NT-12", "webpush: modified salt": "NT-12", "webpush: wrong auth secret": "NT-12",
	"webpush: idlen other than 65": "NT-4", "webpush: record larger than rs": "NT-4",
	"webpush: truncated below one record": "NT-4", "webpush: sender key not on the curve": "NT-12",
	// caead.json
	"wrong key": "CA-3", "wrong label": "CA-3", "modified ad: chunk index": "CA-3",
	"modified ad: last flag (truncation attack)": "CA-3", "modified nonce": "CA-3", "modified commitment": "CA-3",
	"modified ciphertext": "CA-4", "modified tag": "CA-4", "truncated by one byte": "CA-4", "appended byte": "CA-4",
	"shorter than overhead": "CA-1", "unknown generation": "CA-2", "gcm: unknown generation": "CA-2",
	// sign.json
	"label confusion: account log signature as vault log signature": "SG-2",
	"label confusion: log entry as vault head":                      "SG-2",
	"label prefix": "SG-2", "modified message": "SG-2", "wrong signer bundle": "SG-2",
	"ed25519 part from other signer": "SG-2", "ml-dsa part from other signer": "SG-3",
	"ed25519 part modified": "SG-2", "ed25519 S not canonical": "SG-2", "ml-dsa part modified": "SG-3",
	"ml-dsa part missing": "SG-1", "ed25519 part truncated": "SG-1", "unknown field in container": "SG-1",
	"signature of an unknown generation": "SG-1", "generation field missing": "SG-1",
	// kid.json
	"ed25519 identity (small order)": "BV-2", "ed25519 point of order 2": "BV-2",
	"ed25519 non-canonical encoding": "BV-2", "ed25519 not on curve": "BV-2", "ed25519 key truncated": "BV-1",
	"ml-dsa key truncated": "BV-1", "ml-kem key not reduced": "BV-4",
	"p-384 point not on the curve": "BV-4", "p-384 point in hybrid form": "BV-4", "p-384 point compressed": "BV-1",
	"kem key truncated": "BV-1", "unknown field": "BV-1",
	"non-canonical cbor (map length)": "BV-1",
	"bundle of an unknown generation": "BV-1", "bundle without generation field": "BV-1",
	// sc.json
	"wrong expected sender": "SC-2", "opened by another authority": "SC-2", "ctx names another entry": "SC-3",
	"recipient field rewritten": "SC-4", "sender field rewritten": "SC-4", "modified ctx": "SC-3",
	"modified ctx that the caller expects": "SC-4", "modified enc": "SC-4", "modified ct": "SC-4",
	"forwarded envelope (signature names device-n, sent to device-x)": "SC-5", "missing signature": "SC-4",
	"signed by another key": "SC-5", "truncated envelope": "SC-1", "unknown envelope field": "SC-1",
	"envelope of an unknown generation": "SC-2", "hpke info of another generation": "SC-4",
	// code.json
	"parse typo in data": "CD-4", "parse wrong checksum": "CD-4", "parse letter U": "CD-2",
	"parse other symbol": "CD-2", "parse too short": "CD-2", "parse too long": "CD-2", "parse tab separator": "CD-2",
	// session-sig.json
	"session: label confusion": "SS-2", "session: modified message": "SS-2", "session: wrong key": "SS-2",
	"session: signature modified": "SS-2", "session: S not canonical": "SS-2", "session: signature truncated": "SS-2",
	"session: small-order public key": "SS-1",
	// ctap.json, prf.json
	"ctap: modified tag": "SK-8", "ctap: tag of the other protocol": "SK-8", "ctap: truncated tag": "SK-8",
	"ctap: peer point off the curve": "SK-8", "ctap: ciphertext not a multiple of the block size": "SK-2",
	"ctap: unknown protocol": "SK-5", "bind: wrong account": "AB-2", "bind: wrong genesis": "AB-2",
	"bind: other history (another prev at the same seq)": "AB-2",
	"unlock: wrap under another credential":              "KS-10",
}

// authority derives a named fixed authority (A9) from a 32-byte secret.
func authority(name string) *crypto.AuthorityKeys {
	secret := crypto.Hash([]byte("symbolon test secret " + name))
	k, err := crypto.DeriveAuthorityKeys(secret[:], []byte("authority:"+name))
	if err != nil {
		panic(err)
	}
	return k
}
