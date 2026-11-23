package autofill

import (
	"errors"
	"strings"
	"testing"
)

func TestWeb(t *testing.T) {
	label64 := strings.Repeat("a", MaxLabel+1)
	host254 := strings.Repeat("a.", 127) + "a"
	cases := []struct {
		origin string
		ok     bool
		host   string
	}{
		{"https://example.org", true, "example.org"},
		{"https://Example.ORG.", true, "example.org"},
		{"http://login.example.org", true, "login.example.org"},
		{"https://example.org:443", true, "example.org"},
		{"https://example.org:8443", true, "example.org"},
		{"http://192.0.2.10:8080", true, "192.0.2.10"},
		{"https://a-b.example.org", true, "a-b.example.org"},
		{"https://" + strings.Repeat("a", MaxLabel) + ".org", true, strings.Repeat("a", MaxLabel) + ".org"},
		{"https://" + strings.Repeat("a.", 126) + "a", true, strings.Repeat("a.", 126) + "a"},
		{"https://a+b.example", false, ""},
		{"https://a!b.example", false, ""},
		{"https://example.org:18446744073709552059", false, ""},
		{"http://example.org:80", true, "example.org"},
		{"https://exa mple.org", false, ""},
		{"ftp://example.org", false, ""},
		{"androidapp://com.example", false, ""},
		{"example.org", false, ""},
		{"https://user@example.org", false, ""},
		{"https:example.org", false, ""},
		{"https://example.org/", false, ""},
		{"https://example.org/login", false, ""},
		{"https://example.org?a=b", false, ""},
		{"https://example.org?", false, ""},
		{"https://example.org#x", false, ""},
		{"https://", false, ""},
		{"https://.", false, ""},
		{"https://a..b", false, ""},
		{"https://" + label64 + ".org", false, ""},
		{"https://" + host254, false, ""},
		{"https://ex_ample.org", false, ""},
		{"https://bücher.de", false, ""},
		{"https://[::1]", false, ""},
		{"https://example.org:0", false, ""},
		{"https://example.org:080", false, ""},
		{"https://example.org:65536", false, ""},
		{"https://example.org:123456", false, ""},
		{"https://example.org:65535", true, "example.org"},
		{"%zz", false, ""},
	}
	for _, c := range cases {
		tg, err := Web(c.origin)
		if c.ok != (err == nil) {
			t.Fatalf("Web(%q) error %v, want ok %v", c.origin, err, c.ok)
		}
		if err != nil {
			if !errors.Is(err, ErrTarget) {
				t.Fatalf("Web(%q) error %v", c.origin, err)
			}
			if err.Error() != "autofill: invalid target" {
				t.Fatalf("message %q", err.Error())
			}
			continue
		}
		if tg.Host() != c.host {
			t.Fatalf("Web(%q) host %q, want %q", c.origin, tg.Host(), c.host)
		}
		if !tg.IsWeb() {
			t.Fatalf("Web(%q) is not a web target", c.origin)
		}
		if tg.AppID() != "" {
			t.Fatalf("Web(%q) has an app id", c.origin)
		}
	}
}

func TestApp(t *testing.T) {
	cases := []struct {
		id string
		ok bool
	}{
		{"com.example.app", true},
		{"org.Example_1.App2", true},
		{"az.AZ.09._", true},
		{"single", true},
		{strings.Repeat("a", MaxApp), true},
		{strings.Repeat("a", MaxApp+1), false},
		{"", false},
		{"com..example", false},
		{".com", false},
		{"com.", false},
		{"com.exa-mple", false},
		{"com/example", false},
		{"com.exämple", false},
		{"com.example@", false},
		{"com.example[", false},
		{"com.example`", false},
		{"com.example{", false},
	}
	for _, c := range cases {
		tg, err := App(c.id)
		if c.ok != (err == nil) {
			t.Fatalf("App(%q) error %v, want ok %v", c.id, err, c.ok)
		}
		if err != nil {
			continue
		}
		if tg.AppID() != c.id {
			t.Fatalf("App(%q) id %q", c.id, tg.AppID())
		}
		if tg.IsWeb() {
			t.Fatalf("App(%q) is a web target", c.id)
		}
		if tg.Host() != "" {
			t.Fatalf("App(%q) has a host", c.id)
		}
	}
}

func mustWeb(t *testing.T, origin string) Target {
	t.Helper()
	tg, err := Web(origin)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func mustApp(t *testing.T, id string) Target {
	t.Helper()
	tg, err := App(id)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestMatchesWeb(t *testing.T) {
	https := mustWeb(t, "https://example.org")
	http := mustWeb(t, "http://example.org")
	port := mustWeb(t, "https://example.org:8443")
	cases := []struct {
		name string
		t    Target
		url  string
		want bool
	}{
		{"same", https, "https://example.org", true},
		{"path and query", https, "https://example.org/login?next=/", true},
		{"case and dot", https, "HTTPS://EXAMPLE.ORG./", true},
		{"no scheme", https, "example.org/login", true},
		{"http item on https page", https, "http://example.org", true},
		{"https item on http page", http, "https://example.org", false},
		{"http item on http page", http, "http://example.org", true},
		{"other scheme", https, "ftp://example.org", false},
		{"subdomain", https, "https://login.example.org", false},
		{"parent", mustWeb(t, "https://login.example.org"), "https://example.org", false},
		{"suffix trick", https, "https://example.org.evil.example", false},
		{"prefix trick", https, "https://evilexample.org", false},
		{"userinfo host", https, "https://example.org@evil.example", false},
		{"default port", https, "https://example.org:443/", true},
		{"other port", https, "https://example.org:8443/", false},
		{"lower port", https, "https://example.org:100/", false},
		{"http default port", http, "http://example.org:80/", true},
		{"https port on http page", http, "http://example.org:443/", false},
		{"same port", port, "https://example.org:8443", true},
		{"missing port", port, "https://example.org", false},
		{"bad port", https, "https://example.org:99999", false},
		{"bad host", https, "https://exa_mple.org", false},
		{"unparsable", https, "https://example.org:port", false},
		{"empty", https, "", false},
		{"app url", https, "androidapp://example.org", false},
		{"zero target", Target{}, "https://example.org", false},
	}
	for _, c := range cases {
		if got := c.t.Matches(c.url); got != c.want {
			t.Fatalf("%s: Matches(%q) = %v, want %v", c.name, c.url, got, c.want)
		}
	}
}

func TestMatchesApp(t *testing.T) {
	app := mustApp(t, "com.example.app")
	cases := []struct {
		url  string
		want bool
	}{
		{"androidapp://com.example.app", true},
		{"ANDROIDAPP://com.example.app/", true},
		{"androidapp://com.example.app//", false},
		{"xxxxxxxxxxxxxcom.example.app", false},
		{"intent://com.example.app", false},
		{"androidapp://com.example.App", false},
		{"androidapp://com.example.app.evil", false},
		{"androidapp://com.example", false},
		{"androidapp:/", false},
		{"androidap", false},
		{"https://com.example.app", false},
		{"com.example.app", false},
	}
	for _, c := range cases {
		if got := app.Matches(c.url); got != c.want {
			t.Fatalf("Matches(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

func TestMatchesAny(t *testing.T) {
	tg := mustWeb(t, "https://example.org")
	if tg.MatchesAny(nil) {
		t.Fatal("no URLs matched")
	}
	if tg.MatchesAny([]string{"https://other.example", "androidapp://org.example"}) {
		t.Fatal("other URLs matched")
	}
	if !tg.MatchesAny([]string{"https://other.example", "https://example.org/a"}) {
		t.Fatal("the second URL did not match")
	}
}
