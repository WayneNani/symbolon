package crypto

import "testing"

// TestPwnedDigest checks the digest against published SHA-1 values (FIPS 180 test vector "abc" and the
// well-known hash of "password" that the range API serves under prefix 5BAA6).
func TestPwnedDigest(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"},         // gitleaks:allow (SHA-1 test vector)
		{"abc", "A9993E364706816ABA3E25717850C26C9CD0D89D"},      // gitleaks:allow (SHA-1 test vector)
		{"password", "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"}, // gitleaks:allow (SHA-1 test vector)
	}
	for _, tc := range tests {
		got := PwnedDigest([]byte(tc.in))
		if got != tc.want {
			t.Errorf("PwnedDigest(%q) = %s, want %s", tc.in, got, tc.want)
		}
		if len(got) != PwnedDigestSize {
			t.Errorf("length %d", len(got))
		}
	}
}
