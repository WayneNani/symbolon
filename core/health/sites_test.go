package health

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestEmbedded(t *testing.T) { // HE-31, HE-32
	s, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 7 {
		t.Fatalf("%d sites", s.Len())
	}
	sum := sha256.Sum256(sitesData)
	if hex.EncodeToString(sum[:]) != sitesPin {
		t.Fatal("pin does not match sites.txt")
	}
	if !strings.HasPrefix(string(sitesData), "# symbolon-sites 1\n") {
		t.Fatal("header")
	}
	for _, pin := range []string{strings.Repeat("0", 64), strings.Repeat("f", 64)} {
		if _, err := loadSites(sitesData, pin); !errors.Is(err, ErrSites) {
			t.Fatalf("pin mismatch accepted: %v", err)
		}
	}
	if _, err := loadSites([]byte("x\n"), pinOf("x\n")); !errors.Is(err, ErrSites) {
		t.Fatalf("pinned but invalid list accepted: %v", err)
	}
}

func pinOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestLookup(t *testing.T) { // HE-29
	s, err := ParseSites([]byte("example.org passkey\ngithub.com passkey,totp\nshop.example.org totp\n"))
	if err != nil {
		t.Fatal(err)
	}
	both := FlagPasskey | FlagTOTP
	tests := []struct {
		url  string
		want Flags
	}{
		{"https://github.com/login", both},
		{"github.com", both},
		{"https://user:pw@gist.github.com:443/x?y#z", both},
		{"HTTPS://GITHUB.COM./", both},
		{"github.com?x=1", both},
		{"github.com#frag", both},
		{"https://github.com.evil.org/", 0},
		{"https://notgithub.com/", 0},
		{"https://shop.example.org/cart", FlagTOTP},
		{"https://www.shop.example.org/", FlagTOTP},
		{"https://example.org/", FlagPasskey},
		{"", 0},
		{"http://[::1]:8080/", 0},
		{"https://192.168.1.1/", 0},
		{"com", 0},
	}
	for _, tc := range tests {
		if got := s.Lookup(tc.url); got != tc.want {
			t.Errorf("Lookup(%q) = %d, want %d", tc.url, got, tc.want)
		}
	}
}

func TestHostOf(t *testing.T) {
	tests := []struct{ in, want string }{
		{"https://a.example.org/x", "a.example.org"},
		{"a.example.org", "a.example.org"},
		{"a.example.org/x", "a.example.org"},
		{"a.example.org?q", "a.example.org"},
		{"a.example.org#f", "a.example.org"},
		{"u@a.example.org", "a.example.org"},
		{"u@v@a.example.org", "a.example.org"},
		{"a.example.org:8443", "a.example.org"},
		{"A.Example.ORG.", "a.example.org"},
		{"ftp://u:p@h.example.org:21/p", "h.example.org"},
		{"/path/only", ""},
		{"@a.example.org", "a.example.org"},
		{":8443", ""},
		{"?q", ""},
	}
	for _, tc := range tests {
		if got := hostOf(tc.in); got != tc.want {
			t.Errorf("hostOf(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseSites(t *testing.T) { // HE-30
	label63 := strings.Repeat("a", 63)
	// 253 bytes: three 63-byte labels, one 61-byte label, separated by dots.
	domain253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61)
	valid := []string{
		"",
		"# only a comment\n",
		"\n\n# c\nexample.org totp\n",
		"example.org totp",
		"a.example.org passkey\nb.example.org passkey,totp\n",
		"0-9.example.org totp\n",
		label63 + ".org totp\n",
		domain253 + " totp\n",
		"example.c0m totp\n",
		"#\x7e comment with every printable byte !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~\n",
	}
	for _, v := range valid {
		if _, err := ParseSites([]byte(v)); err != nil {
			t.Errorf("valid %q: %v", v, err)
		}
	}
	invalid := []string{
		"example.org totp\r\n",
		"example.org\ttotp\n",
		"# comment \x80\n",
		"# comment \x1f\n",
		"# comment \x7f\n",
		"# a\x01b\n",
		"a+b.org totp\n",
		"example.org\n",
		"example.org  totp\n",
		"example.org totp \n",
		"example.org otp\n",
		"example.org totp,passkey\n",
		"example.org \n",
		"org totp\n",
		"Example.org totp\n",
		"exa_mple.org totp\n",
		"a..org totp\n",
		".example.org totp\n",
		"example.org. totp\n",
		"-a.example.org totp\n",
		"a-.example.org totp\n",
		"example.123 totp\n",
		strings.Repeat("a", 64) + ".org totp\n",
		domain253 + "b totp\n",
		"b.example.org totp\na.example.org totp\n",
		"a.example.org totp\na.example.org passkey\n",
		" example.org totp\n",
	}
	for _, v := range invalid {
		if _, err := ParseSites([]byte(v)); !errors.Is(err, ErrSites) {
			t.Errorf("invalid %q accepted: %v", v, err)
		}
	}
}

// TestSitesLimits: a list above MaxSitesBytes is rejected although every line is valid, one with MaxSites entries
// is accepted and one more entry is rejected (HE-30).
func TestSitesLimits(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxSites; i++ {
		fmt.Fprintf(&b, "a%06d.org totp\n", i)
	}
	full := b.String()
	if len(full) > MaxSitesBytes {
		t.Fatal("test list too large")
	}
	s, err := ParseSites([]byte(full))
	if err != nil || s.Len() != MaxSites {
		t.Fatalf("full list: %v", err)
	}
	if _, err := ParseSites([]byte(full + "b.org totp\n")); !errors.Is(err, ErrSites) {
		t.Fatalf("MaxSites+1 accepted: %v", err)
	}
	pad := MaxSitesBytes - len("example.org totp\n") - len("# \n")
	exact := "example.org totp\n# " + strings.Repeat("x", pad) + "\n"
	if len(exact) != MaxSitesBytes {
		t.Fatal("exact list size")
	}
	if _, err := ParseSites([]byte(exact)); err != nil {
		t.Fatalf("list of exactly MaxSitesBytes: %v", err)
	}
	var big strings.Builder
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	for i := 0; big.Len() <= MaxSitesBytes; i++ {
		fmt.Fprintf(&big, "%s%08d.org totp\n", long, i)
	}
	if _, err := ParseSites([]byte(big.String())); !errors.Is(err, ErrSites) {
		t.Fatalf("list above MaxSitesBytes accepted: %v", err)
	}
	over := []byte(big.String())[:MaxSitesBytes+1]
	if n := testing.AllocsPerRun(5, func() { _, _ = ParseSites(over) }); n != 0 {
		t.Fatalf("oversized list allocates %v times", n)
	}
}
