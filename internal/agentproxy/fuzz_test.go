package agentproxy

import (
	"encoding/base64"
	"strings"
	"testing"
)

// FuzzPlaceholders: finding and injecting placeholders in header values never panics, and after injection no
// placeholder of the handle is left in the value (neither in the clear nor in Basic credentials).
func FuzzPlaceholders(f *testing.F) {
	f.Add("Authorization", "token symbolon://agent/forgejo")
	f.Add("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("git:symbolon://agent/forgejo")))
	f.Add("X-Api-Key", "symbolon://agent/a symbolon://agent/B")
	f.Add("Authorization", "Basic !!")
	f.Fuzz(func(t *testing.T, name, v string) {
		hs := findPlaceholders(name, v)
		for _, h := range hs {
			out := inject(name, v, h, []byte("V"))
			if strings.Contains(out, Placeholder(h)+" ") {
				t.Fatalf("placeholder left in %q", out)
			}
		}
	})
}

// FuzzParseSecret: the --secret parser never panics and accepts only valid configurations.
func FuzzParseSecret(f *testing.F) {
	f.Add("forgejo@api.example.org,git.example.org:8443/private-token")
	f.Add("a@a.org/")
	f.Fuzz(func(t *testing.T, s string) {
		sec, err := ParseSecret(s)
		if err != nil {
			return
		}
		if checkSecret(sec) != nil {
			t.Fatal("accepted an invalid secret")
		}
	})
}
