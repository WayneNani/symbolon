package crypto

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// TestSCRAMSHA256 checks the verifier of RFC 7677's example (password "pencil", its salt, 4096 iterations) against
// an independent computation (Python hashlib) and the bounds.
func TestSCRAMSHA256(t *testing.T) {
	salt := must(base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ=="))
	got, err := SCRAMSHA256("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	want := "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" + // gitleaks:allow (RFC 7677 example)
		"wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="
	if got != want {
		t.Fatalf("got %s", got)
	}
	if v, err := SCRAMSHA256("pencil", make([]byte, MaxSCRAMSalt), MinSCRAMIterations+1); err != nil ||
		!strings.HasPrefix(v, "SCRAM-SHA-256$4097:") {
		t.Fatal(v, err)
	}
	for _, c := range []struct {
		name string
		salt []byte
		iter int
	}{
		{"few iterations", salt, MinSCRAMIterations - 1},
		{"many iterations", salt, MaxSCRAMIterations + 1},
		{"short salt", salt[:MinSCRAMSalt-1], 4096},
		{"long salt", make([]byte, MaxSCRAMSalt+1), 4096},
	} {
		if _, err := SCRAMSHA256("pencil", c.salt, c.iter); !errors.Is(err, ErrLength) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestSCRAMMaxIterations: the largest iteration count is accepted (slow, so only with -short off).
func TestSCRAMMaxIterations(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	if _, err := SCRAMSHA256("x", make([]byte, MinSCRAMSalt), MaxSCRAMIterations); err != nil {
		t.Fatal(err)
	}
}
