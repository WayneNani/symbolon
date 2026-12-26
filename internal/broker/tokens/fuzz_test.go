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
		exp, ok := parseNamed(name, brokerPrefix)
		if !ok {
			return
		}
		if exp < 0 {
			t.Fatalf("expiry %d", exp)
		}
		// The grammar is exact: the name is rebuilt from its parts.
		random := strings.TrimPrefix(name, brokerPrefix)[:16]
		if brokerName(random, exp) != name {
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
		for _, refresh := range []string{"", "r"} {
			a, err := parseOAuth2Token(b, refresh)
			if err != nil {
				if !errors.Is(err, ErrResponse) {
					t.Fatalf("error %v", err)
				}
				continue
			}
			if !visible(a.token, oauthMaxToken) {
				t.Fatalf("token %q", a.token)
			}
			if a.expiresIn <= 0 {
				t.Fatalf("expires_in %s", strconv.FormatInt(a.expiresIn, 10))
			}
			if a.rotated && refresh == "" {
				t.Fatal("rotated without a refresh token grant")
			}
		}
	})
}

func FuzzParseProxmoxTicket(f *testing.F) {
	for _, s := range []string{
		`{"data":{"ticket":"PVE:u@pve:6757F5A0::c2ln","CSRFPreventionToken":"6757F5A0:Y3Ny","username":"u@pve"}}`,
		`{"data":{"ticket":"PVE:!tfa!x","CSRFPreventionToken":"c","NeedTFA":1}}`, `{"data":{"ticket":"PVE:a;b"}}`,
		`{"data":null}`, `{"data":[]}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := parseProxmoxTicket(b)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !cookieValue(s.ticket, proxmoxMaxTicket) || !strings.HasPrefix(s.ticket, "PVE:") {
			t.Fatalf("ticket %q", s.ticket)
		}
		if !visible(s.csrf, proxmoxMaxCSRF) {
			t.Fatalf("csrf %q", s.csrf)
		}
	})
}

func FuzzParseProxmoxToken(f *testing.F) {
	for _, s := range []string{
		`{"data":{"full-tokenid":"u@pve!sb-1","value":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","info":{}}}`,
		`{"data":{"full-tokenid":"u@pve!x","value":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}`,
		`{"data":{"full-tokenid":"u@pve!sb-1","value":"x"}}`, `{"data":{}}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := parseProxmoxToken(b, "u@pve!sb-1")
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !uuid(v) {
			t.Fatalf("value %q", v)
		}
	})
}

func FuzzParseProxmoxList(f *testing.F) {
	for _, s := range []string{
		`{"data":[]}`, `{"data":[{"tokenid":"sb-0000000000000000-1","expire":1,"privsep":0}]}`, `{"data":[{}]}`,
		`{"data":null}`, `{"data":[1]}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ids, err := parseProxmoxList(b)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(ids) > proxmoxMaxTokens {
			t.Fatalf("%d ids", len(ids))
		}
	})
}

func FuzzParseCloudflareToken(f *testing.F) {
	end := time.Unix(1765533660, 0).UTC()
	name := "symbolon-broker-0123456789abcdef-1765533660"
	for _, s := range []string{
		`{"success":true,"result":{"id":"` + strings.Repeat("ab", 16) + `","name":"` + name +
			`","expires_on":"2025-12-12T10:01:00Z","value":"` + strings.Repeat("Tk_", 14) + `"}}`,
		`{"success":true,"result":{"id":"x"}}`, `{"success":false}`, `{"success":true,"result":null}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, id, err := parseCloudflareToken(b, name, end)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !b64token(v) || !CloudflareID(id) {
			t.Fatalf("value %q id %q", v, id)
		}
	})
}

func FuzzParseCloudflareList(f *testing.F) {
	for _, s := range []string{
		`{"success":true,"result":[]}`, `{"success":true,"result":[{"id":"` + strings.Repeat("ab", 16) + `","name":"x"}]}`,
		`{"success":true,"result":[{}]}`, `{"success":true,"result":{}}`, `{"success":false}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		list, err := parseCloudflareList(b)
		if err != nil {
			if !errors.Is(err, ErrResponse) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(list) > cloudflarePage {
			t.Fatalf("%d entries", len(list))
		}
		for _, e := range list {
			if !CloudflareID(e.id) {
				t.Fatalf("id %q", e.id)
			}
		}
	})
}
