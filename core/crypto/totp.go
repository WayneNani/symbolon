package crypto

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP with SHA-1 is what most issuers configure; HMAC-SHA-1 is not broken.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"strconv"
)

// TOTP limits (RFC 6238, spec 04 §1.1 TOTP).
const (
	TOTPMinDigits = 6
	TOTPMaxDigits = 8
	TOTPMaxPeriod = 300
	TOTPMaxSecret = 128
)

// TOTP returns the RFC 6238 one-time password of secret at Unix time t: HOTP(secret, floor(t / period)) with
// HMAC over the given algorithm ("SHA1", "SHA256" or "SHA512"), truncated to digits decimal digits. An empty
// algorithm and zero digits or period mean the defaults SHA1, 6 digits and 30 seconds. Invalid parameters are
// ErrLength (digits, period, secret size) or ErrMalformed (algorithm). The code is display data for the user, or the
// one-time code a device releases to an AI agent the user approved (spec 23 AG-24); it is not used for any check in
// Symbolon.
func TOTP(secret Secret, algorithm string, digits, period, t uint64) (string, error) {
	h, err := totpHash(algorithm)
	if err != nil {
		return "", err
	}
	if digits == 0 {
		digits = TOTPMinDigits
	}
	if digits < TOTPMinDigits {
		return "", ErrLength
	}
	if digits > TOTPMaxDigits {
		return "", ErrLength
	}
	if period == 0 {
		period = 30
	}
	if period > TOTPMaxPeriod {
		return "", ErrLength
	}
	if len(secret) == 0 {
		return "", ErrLength
	}
	if len(secret) > TOTPMaxSecret {
		return "", ErrLength
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], t/period)
	m := hmac.New(h, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	s := strconv.FormatUint(uint64(code%mod), 10)
	for uint64(len(s)) < digits {
		s = "0" + s
	}
	return s, nil
}

// totpHash returns the hash constructor of a TOTP algorithm name.
func totpHash(algorithm string) (func() hash.Hash, error) {
	switch algorithm {
	case "", "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	}
	return nil, ErrMalformed
}
