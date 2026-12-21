package crypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

// HashSize is the output size of H (SHA-256).
const HashSize = sha256.Size

// Generation is algorithm generation 1 (spec 01 §1.1, GN-1), the generation every account starts in and the only one
// a release build implements: the leading byte g of CAEAD, CAEAD-GCM and Wrap outputs and the field g of
// signatures, bundles, envelopes and log entries. Objects of a generation this build does not implement are refused
// with ErrGeneration (GN-5); there is no fallback. A test build adds the test generation (generation_testgen.go,
// 28 CM-17); Generations lists what a build implements.
const Generation = 1

// GenerationSize is the size of the generation byte g in front of CAEAD and CAEAD-GCM outputs.
const GenerationSize = 1

// CheckGeneration reports whether g is a generation this build implements (GN-5): nil for those of Generations,
// ErrGeneration for every other value.
func CheckGeneration(g uint64) error {
	_, err := suiteOf(g)
	return err
}

// labelPrefix is prepended to every label (A1).
const labelPrefix = "symbolon/v1/"

// MaxLabel is the longest purpose label accepted by CAEADSeal, Wrap and Sign. Labels are short registry names;
// the limit keeps every derived label (including the "wrap/" prefix) far below what len16 can encode.
const MaxLabel = 255

// maxHKDF is the largest HKDF-SHA-256 output (255 blocks of 32 bytes, RFC 5869).
const maxHKDF = 255 * sha256.Size

// Registered labels used inside this package (spec label registry). Purpose labels passed to CAEADSeal, Wrap and
// Sign are chosen by the caller.
const (
	labelCAEAD         = "caead"
	labelSig           = "sig"
	labelSC            = "sc"
	labelKid           = "kid"
	labelAuthoritySeed = "authority-seed"
	labelCodeCheck     = "code-check"
	labelSafetyNumber  = "safety-number"
	labelSafetyDigits  = "safety-number-digits"
	labelMAC           = "mac"
	wrapPrefix         = "wrap/"
)

// Label returns LABEL(x) = "symbolon/v1/" ‖ x (A1).
func Label(x string) []byte {
	return append([]byte(labelPrefix), x...)
}

// Hash returns H(parts[0] ‖ parts[1] ‖ …) with H = SHA-256 (A1).
func Hash(parts ...[]byte) [HashSize]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [HashSize]byte
	h.Sum(out[:0])
	return out
}

// HKDF returns HKDF-SHA-256(ikm, salt, info, length) (RFC 5869). An empty salt means HashLen zero bytes.
// length must be between 1 and 8160.
func HKDF(ikm Secret, salt, info []byte, length int) (Secret, error) {
	if length < 1 {
		return nil, ErrLength
	}
	if length > maxHKDF {
		return nil, ErrLength
	}
	return hkdfKey(ikm, salt, info, length), nil
}

// hkdfKey is HKDF with a length the caller has already validated. The pseudorandom key and the HMAC states exist
// inside Erase only (MH-1); the output is secret and allocated there, so it is erased when it is freed.
func hkdfKey(ikm, salt, info []byte, length int) Secret {
	var okm Secret
	Erase(func() { okm = must(hkdf.Key(sha256.New, ikm, salt, string(info), length)) })
	return okm
}

// checkLabel validates a caller-supplied purpose label: 1 to MaxLabel bytes.
func checkLabel(label string) error {
	if label == "" {
		return ErrLabel
	}
	if len(label) > MaxLabel {
		return ErrLabel
	}
	return nil
}

// appendLen16 appends len16(b) ‖ b (2-byte big-endian length, A1). The caller guarantees len(b) <= 0xffff.
func appendLen16(dst []byte, b string) []byte {
	n := uint16(len(b)) //nolint:gosec // G115: callers pass labels of at most MaxLabel+len("wrap/") bytes
	return append(binary.BigEndian.AppendUint16(dst, n), b...)
}

// randomBytes returns n bytes from the operating system CSPRNG. crypto/rand never returns an error since Go 1.24
// (it crashes the program instead), so must cannot fire.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	must(rand.Read(b))
	return b
}
