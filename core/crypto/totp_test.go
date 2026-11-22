package crypto

import (
	"bytes"
	"testing"
)

// TestTOTP checks the RFC 6238 Appendix B test vectors (8 digits, 30 s) and the parameter checks.
func TestTOTP(t *testing.T) {
	seed20 := Secret("12345678901234567890")
	seed32 := Secret("12345678901234567890123456789012")
	seed64 := Secret("1234567890123456789012345678901234567890123456789012345678901234")
	vectors := []struct {
		t    uint64
		alg  string
		key  Secret
		want string
	}{
		{59, "SHA1", seed20, "94287082"},
		{59, "SHA256", seed32, "46119246"},
		{59, "SHA512", seed64, "90693936"},
		{1111111109, "SHA1", seed20, "07081804"},
		{1111111109, "SHA256", seed32, "68084774"},
		{1111111109, "SHA512", seed64, "25091201"},
		{20000000000, "SHA1", seed20, "65353130"},
		{20000000000, "SHA256", seed32, "77737706"},
		{20000000000, "SHA512", seed64, "47863826"},
	}
	for _, v := range vectors {
		got, err := TOTP(v.key, v.alg, 8, 30, v.t)
		if err != nil || got != v.want {
			t.Fatalf("%s at %d: %q, %v", v.alg, v.t, got, err)
		}
	}
	// Defaults: SHA1, 6 digits, 30 s; leading zeros are kept.
	got, err := TOTP(seed20, "", 0, 0, 1111111109)
	if err != nil || got != "081804" {
		t.Fatalf("defaults: %q, %v", got, err)
	}
	got, err = TOTP(seed20, "SHA1", 7, 60, 59)
	if err != nil || len(got) != 7 {
		t.Fatalf("7 digits: %q, %v", got, err)
	}
	bad := []struct {
		name        string
		key         Secret
		alg         string
		digits, prd uint64
		want        error
	}{
		{"algorithm", seed20, "MD5", 6, 30, ErrMalformed},
		{"few digits", seed20, "SHA1", 5, 30, ErrLength},
		{"many digits", seed20, "SHA1", 9, 30, ErrLength},
		{"long period", seed20, "SHA1", 6, TOTPMaxPeriod + 1, ErrLength},
		{"empty secret", nil, "SHA1", 6, 30, ErrLength},
		{"long secret", Secret(bytes.Repeat([]byte{1}, TOTPMaxSecret+1)), "SHA1", 6, 30, ErrLength},
	}
	for _, b := range bad {
		if _, err := TOTP(b.key, b.alg, b.digits, b.prd, 0); err != b.want {
			t.Fatalf("%s: %v", b.name, err)
		}
	}
}
