package agentproxy

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"slices"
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

// FuzzRedactor: whatever the values and however the text is split into writes, the output is that of the definition
// (PX-8): no byte of any occurrence of a value is left, everything else is.
func FuzzRedactor(f *testing.F) {
	f.Add("Bearer s3cr3t, x|s3cr3t", "you sent Bearer s3cr3t", uint8(3))
	f.Add("abcab|abc|cab", "abcabcabcab", uint8(1))
	f.Add("aa|aaa", "aaaaaaa", uint8(2))
	f.Fuzz(func(t *testing.T, list, text string, size uint8) {
		var vals, repl [][]byte
		for v := range strings.SplitSeq(list, "|") {
			if v != "" {
				vals, repl = append(vals, []byte(v)), append(repl, []byte{0})
			}
		}
		slices.SortStableFunc(vals, func(a, b []byte) int { return cmp.Compare(len(b), len(a)) })
		covered := make([]bool, len(text))
		for i := range len(text) {
			for _, v := range vals {
				if strings.HasPrefix(text[i:], string(v)) {
					for k := range v {
						covered[i+k] = true
					}
				}
			}
		}
		var want []byte
		for i := range len(text) {
			if !covered[i] && text[i] != 0 {
				want = append(want, text[i])
			}
		}
		var out bytes.Buffer
		r := newRedactor(&out, vals, repl)
		for c := range slices.Chunk([]byte(text), int(size)+1) {
			if _, err := r.Write(c); err != nil {
				t.Fatal(err)
			}
			if len(r.tail) > max(r.max-1, 0) {
				t.Fatalf("keeps %d bytes back", len(r.tail))
			}
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if got := bytes.ReplaceAll(out.Bytes(), []byte{0}, nil); !bytes.Equal(got, want) {
			t.Fatalf("values %q text %q: %q, want %q", vals, text, got, want)
		}
		if got := redactString(text, vals, repl); got != out.String() {
			t.Fatalf("in one piece %q, streamed %q", got, out.String())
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
