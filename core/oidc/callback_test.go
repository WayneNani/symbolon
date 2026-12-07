package oidc

import (
	"errors"
	"strings"
	"testing"
)

const (
	testRedirect = "https://symbolon.example.org/idp-callback"
	testState    = "c3RhdGUtb2YtdGhpcy1sb2dpbi1hdC10aGUtaWRw"
)

func TestCheckRedirect(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{testRedirect, true},
		{"https://h.example.org:8443/a/b", true},
		{"https://h.example.org/a", true},
		{"https://" + strings.Repeat("h", MaxText-len("https:///x")) + "/x", true},
		{"https://" + strings.Repeat("h", MaxText-len("https:///x")+1) + "/x", false},
		{"https://symbolon.example.org", false},
		{"https://symbolon.example.org/", false},
		{"http://symbolon.example.org/idp-callback", false},
		{"space.symbolon.android:/idp-callback", false},
		{"https://symbolon.example.org/idp-callback?x=1", false},
		{"https://symbolon.example.org/idp-callback#x", false},
		{"https://u@symbolon.example.org/idp-callback", false},
		{"https:///idp-callback", false},
		{"https://symbolon.example.org/idp callback", false},
	} {
		if err := CheckRedirect(c.in); (err == nil) != c.ok {
			t.Errorf("%q: %v", c.in, err)
		}
		if err := CheckRedirect(c.in); err != nil && !errors.Is(err, ErrPolicy) {
			t.Errorf("%q: %v", c.in, err)
		}
	}
}

func TestParseCallback(t *testing.T) {
	base := testRedirect + "?"
	code, err := ParseCallback(testRedirect, base+"code=abc%2Fd&state="+testState+"&iss=x", testState)
	if err != nil || code != "abc/d" {
		t.Fatal(code, err)
	}
	// The IdP's error with this login's state ends the login.
	if _, err := ParseCallback(testRedirect, base+"error=access_denied&state="+testState, testState); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	long := base + "state=" + testState + "&code="
	long += strings.Repeat("c", MaxCallback-len(long))
	if _, err := ParseCallback(testRedirect, long, testState); err != nil {
		t.Fatal("callback of MaxCallback bytes:", err)
	}
	for _, c := range []struct{ name, in string }{
		{"too long", long + "c"},
		{"not ASCII", base + "code=ä&state=" + testState},
		{"control character", base + "code=a\n&state=" + testState},
		{"another host", "https://evil.example.org/idp-callback?code=a&state=" + testState},
		{"another path", testRedirect + "x?code=a&state=" + testState},
		{"a prefix of the path", "https://symbolon.example.org/idp-callbac?code=a&state=" + testState},
		{"another scheme", "http://symbolon.example.org/idp-callback?code=a&state=" + testState},
		{"no query", testRedirect},
		{"a path after the redirect", testRedirect + "/x?code=a&state=" + testState},
		{"a fragment", base + "code=a&state=" + testState + "#f"},
		{"a bad escape", base + "code=%zz&state=" + testState},
		{"a semicolon", base + "code=a;b&state=" + testState},
		{"no state", base + "code=a"},
		{"another state", base + "code=a&state=" + testState + "x"},
		{"an empty state", base + "code=a&state="},
		{"two states", base + "code=a&state=" + testState + "&state=" + testState},
		{"an error without state", base + "error=access_denied"},
		{"an error with another state", base + "error=access_denied&state=x"},
		{"no code", base + "state=" + testState},
		{"an empty code", base + "code=&state=" + testState},
		{"two codes", base + "code=a&code=b&state=" + testState},
		// Each check alone: the rest of these would pass.
		{"another host, parameters first", "https://evil.example.org/idp-callback?x=1&code=a&state=" + testState},
		{"a fragment in another parameter", base + "code=a&state=" + testState + "&x=#f"},
		{"a bad escape in another parameter", base + "x=%zz&code=a&state=" + testState},
	} {
		if _, err := ParseCallback(testRedirect, c.in, testState); !errors.Is(err, ErrCallback) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestParseCallbackEmptyState: a login without a state matches no callback, not even one without state.
func TestParseCallbackEmptyState(t *testing.T) {
	for _, in := range []string{testRedirect + "?code=a", testRedirect + "?code=a&state="} {
		if _, err := ParseCallback(testRedirect, in, ""); !errors.Is(err, ErrCallback) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func FuzzParseCallback(f *testing.F) {
	f.Add(testRedirect + "?code=a&state=" + testState)
	f.Add(testRedirect + "?error=x&state=" + testState)
	f.Add(testRedirect + "?code=%41&state=" + testState + "#")
	f.Fuzz(func(t *testing.T, in string) {
		code, err := ParseCallback(testRedirect, in, testState)
		if err != nil {
			return
		}
		if code == "" {
			t.Fatal("empty code accepted")
		}
		if !strings.HasPrefix(in, testRedirect+"?") {
			t.Fatalf("accepted another target: %q", in)
		}
	})
}
