package tokens

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The response parsers never panic, refuse with ErrResponse only and return only values inside their ranges.

func FuzzParseForgejoToken(f *testing.F) {
	for _, s := range []string{
		`{"id":1,"sha1":"0123456789abcdef0123456789abcdef01234567"}`,
		`{"id":1,"name":"x","sha1":"0123456789abcdef0123456789abcdef01234567","token_last_eight":"01234567","scopes":["all"]}`,
		`{"id":0,"sha1":""}`, `{"id":"1"}`, `[]`, `null`, `{"id":1,"sha1":"ABCDEF"}`, ``, `{`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sha, err := parseForgejoToken(b)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !only(sha, lowerHex, 40) {
			t.Fatalf("sha1 %q", sha)
		}
		if len(sha) != 40 {
			t.Fatalf("sha1 %q", sha)
		}
	})
}

func FuzzParseForgejoList(f *testing.F) {
	for _, s := range []string{
		`[]`, `[{"id":1,"name":"symbolon-broker-0123456789abcdef-1"}]`, `[{"id":1,"name":"x","sha1":"","scopes":null}]`,
		`[{"id":0,"name":"x"}]`, `[{"id":1}]`, `[null]`, `{}`, `[1,2]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		entries, err := parseForgejoList(b)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(entries) > forgejoPage {
			t.Fatalf("%d entries", len(entries))
		}
		for _, e := range entries {
			if e.id <= 0 {
				t.Fatalf("id %d", e.id)
			}
		}
	})
}

func FuzzParseForgejoName(f *testing.F) {
	for _, s := range []string{
		"symbolon-broker-0123456789abcdef-1765533600", "symbolon-broker-0123456789abcdef-0",
		"symbolon-broker-0123456789abcdef-01", "symbolon-broker-0123456789abcdef--1", "personal", "",
		"symbolon-broker-0123456789abcdef-9223372036854775808",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		exp, ok := parseForgejoName(name)
		if !ok {
			return
		}
		if exp < 0 {
			t.Fatalf("expiry %d", exp)
		}
		// The grammar is exact: the name is rebuilt from its parts.
		random := strings.TrimPrefix(name, forgejoPrefix)[:16]
		if forgejoName(random, exp) != name {
			t.Fatalf("%q is not canonical", name)
		}
	})
}

func FuzzParseGitHubToken(f *testing.F) {
	for _, s := range []string{
		githubAnswer(now.Add(time.Hour)), `{"token":"ghs_a","expires_at":"2026-12-12T11:00:00Z"}`,
		`{"token":"","expires_at":"2026-12-12T11:00:00Z"}`, `{"token":"ghs_a","expires_at":"2026-12-12T09:00:00Z"}`,
		`{"token":1}`, `[]`, `null`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		token, exp, err := parseGitHubToken(b, now)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !visible(token, githubMaxToken) {
			t.Fatalf("token %q", token)
		}
		if !exp.After(now) {
			t.Fatalf("expires %v", exp)
		}
	})
}

func FuzzParseOAuth2Token(f *testing.F) {
	for _, s := range []string{
		`{"access_token":"a","token_type":"Bearer","expires_in":300}`,
		`{"access_token":"a","token_type":"bearer","expires_in":300,"refresh_token":"r","scope":"x y"}`,
		`{"access_token":"a","token_type":"bearer","expires_in":0}`, `{"access_token":"a","token_type":"mac","expires_in":1}`,
		`{"access_token":"a","token_type":"bearer","expires_in":"1"}`, `{"access_token":"a","token_type":"bearer"}`,
		`{}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		token, n, err := parseOAuth2Token(b)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !visible(token, oauthMaxToken) {
			t.Fatalf("token %q", token)
		}
		if n <= 0 {
			t.Fatalf("expires_in %s", strconv.FormatInt(n, 10))
		}
	})
}
