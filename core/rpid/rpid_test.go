package rpid_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/rpid"
)

func TestCheck(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := strings.Repeat(label63+".", 3) + strings.Repeat("b", 61) // 3·64 + 61 = 253
	for _, id := range []string{
		rpid.Default, "passkey.example.org", "a.b", "x-1.example.org", "0.example.org", "example.org1",
		"xn--bcher-kva.example", label63 + ".org", name253, "a9.z0", "a-b.c-d",
	} {
		if err := rpid.Check(id); err != nil {
			t.Errorf("Check(%q) = %v, want nil", id, err)
		}
	}
	for _, id := range []string{
		"", "org", "localhost", ".example.org", "example.org.", "example..org", "-a.example.org", "a-.example.org",
		"Example.org", "passkey.EXAMPLE.org", "https://example.org", "example.org:443", "example.org/x",
		"exa_mple.org", "exa mple.org", "1.2.3.4", "example.123", "[::1]", "::1", "ex\x00ample.org", "ex~ample.org",
		"bücher.example", strings.Repeat("a", 64) + ".org", name253 + "c", "a.-", "a./",
	} {
		if err := rpid.Check(id); !errors.Is(err, rpid.ErrInvalid) {
			t.Errorf("Check(%q) = %v, want ErrInvalid", id, err)
		}
	}
	if rpid.ErrInvalid.Error() != string(rpid.ErrInvalid) {
		t.Error("error text")
	}
}

func TestOrigin(t *testing.T) {
	if got := rpid.Origin("passkey.example.org"); got != "https://passkey.example.org" {
		t.Errorf("Origin = %q", got)
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{rpid.Default, "a.b", "1.2.3.4", "-.a", "A.b", "a..b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, id string) {
		if rpid.Check(id) != nil {
			return
		}
		// A valid RP ID is its own lowercase form, has a dot and no character outside the host-name alphabet.
		if strings.ToLower(id) != id {
			t.Fatalf("accepted %q with upper case", id)
		}
		if !strings.Contains(id, ".") {
			t.Fatalf("accepted %q with one label", id)
		}
		if strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" {
			t.Fatalf("accepted %q with another character", id)
		}
	})
}

// TestMatchServer (RI-8): an equal value passes; another valid one names both; an invalid one is not shown.
func TestMatchServer(t *testing.T) {
	if err := rpid.MatchServer("passkey.example.org", "passkey.example.org"); err != nil {
		t.Fatal(err)
	}
	err := rpid.MatchServer("passkey.example.org", rpid.Default)
	if !errors.Is(err, rpid.ErrMismatch) || err.Error() != "rpid: the server uses another RP ID: the server uses "+
		"symbolon.tools, this account passkey.example.org" {
		t.Fatalf("mismatch: %v", err)
	}
	err = rpid.MatchServer(rpid.Default, "evil example\n")
	if !errors.Is(err, rpid.ErrInvalid) || strings.Contains(err.Error(), "evil") {
		t.Fatalf("invalid: %v", err)
	}
}
