package shell

import (
	"errors"
	"testing"
)

// TestCheckURL (spec/26 WV-4): only absolute http and https URLs with a host reach the system browser.
func TestCheckURL(t *testing.T) {
	for _, c := range []struct {
		url string
		ok  bool
	}{
		{"https://example.org/login", true},
		{"http://example.org:8080/a?b=c#d", true},
		{"HTTPS://example.org", true}, // the scheme is case-insensitive
		{"mailto:someone@example.org", false},
		{"file:///etc/passwd", false},
		{"javascript:alert(1)", false},
		{"wails://wails/", false},
		{"https:///path-only", false},
		{"https:opaque", false},
		{"/relative", false},
		{"-https://example.org", false},
		{"https://example.org/a b", false},
		{"https://example.org/\x00", false},
		{"https://example.org/\x7f", false},
		{"https://example.org\n--option", false},
		{"https://[::1", false}, // does not parse
		{"", false},
	} {
		err := CheckURL(c.url)
		if (err == nil) != c.ok {
			t.Errorf("%q: %v", c.url, err)
		}
		if err != nil && !errors.Is(err, ErrURL) {
			t.Errorf("%q: %v is not ErrURL", c.url, err)
		}
	}
}
