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
	Construction string   `json:"construction"`
	Spec         string   `json:"spec"`
	Notes        string   `json:"notes,omitempty"`
	Vectors      []Vector `json:"vectors"`
}

// Vector is one test case. All input and output values are strings: hex for bytes, plain text otherwise.
// Negative vectors (valid = false) name the expected error class in Error.
type Vector struct {
	Name   string            `json:"name"`
	Input  map[string]string `json:"input"`
	Output map[string]string `json:"output,omitempty"`
	Valid  bool              `json:"valid"`
	Error  string            `json:"error,omitempty"`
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
// or failed with an error outside package crypto.
func negative(name string, in map[string]string, err error) (Vector, error) {
	if err == nil {
		return Vector{}, fmt.Errorf("negative case %q was accepted", name)
	}
	var ce crypto.Error
	if !errors.As(err, &ce) {
		return Vector{}, fmt.Errorf("negative case %q: unexpected error %w", name, err)
	}
	return Vector{Name: name, Input: in, Valid: false, Error: ErrorNames[ce]}, nil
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
