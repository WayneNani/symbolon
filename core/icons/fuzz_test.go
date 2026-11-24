package icons

import (
	"image"
	"strings"
	"testing"
)

// FuzzHost: Host never panics, and every host it returns is a valid icon host of at most MaxHost bytes.
func FuzzHost(f *testing.F) {
	for _, s := range []string{"https://www.example.org/x?y#z", "MÜNCHEN.de", "https://例え.テスト", "https://[::1]/",
		"http://u:p@a.b:1/", "androidapp://x", "https://\xff.com", "xn--tda.de"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, ok := Host(s)
		if !ok {
			return
		}
		if !ValidHost(h) || len(h) > MaxHost || strings.ContainsAny(h, "/:?#@") {
			t.Fatalf("Host(%q) = %q", s, h)
		}
	})
}

// FuzzDecodeRequest: no panic; an accepted request re-encodes to the same bytes.
func FuzzDecodeRequest(f *testing.F) {
	b, _ := EncodeRequest([]string{"a.example.org", "b.example.org"})
	f.Add(b)
	f.Add(make([]byte, RequestSize))
	f.Fuzz(func(t *testing.T, b []byte) {
		hs, err := DecodeRequest(b)
		if err != nil {
			return
		}
		re, err := EncodeRequest(hs)
		if err != nil || string(re) != string(b) {
			t.Fatal("accepted request does not re-encode")
		}
	})
}

// FuzzDecodeResponse: no panic; every accepted icon was asked for and is the canonical encoding of itself.
func FuzzDecodeResponse(f *testing.F) {
	png := Encode(image.NewNRGBA(image.Rect(0, 0, Size, Size)))
	f.Add(EncodeResponse([]Icon{{Host: "a.example.org", PNG: png}}))
	f.Add(EncodeResponse(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := DecodeResponse(b, []string{"a.example.org", "b.example.org"})
		if err != nil {
			return
		}
		for h, p := range got {
			if h != "a.example.org" && h != "b.example.org" {
				t.Fatal(h)
			}
			if c, err := Canonical(p); err != nil || string(c) != string(p) {
				t.Fatal("not canonical")
			}
		}
	})
}

// FuzzCanonical: no panic; an accepted image is a Size × Size PNG that is its own canonical form.
func FuzzCanonical(f *testing.F) {
	f.Add(Encode(image.NewNRGBA(image.Rect(0, 0, Size, Size))))
	f.Add(Encode(image.NewGray(image.Rect(0, 0, Size, Size))))
	f.Add([]byte("\x89PNG\r\n\x1a\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Canonical(b)
		if err != nil {
			return
		}
		if len(c) > MaxPNG {
			t.Fatal(len(c))
		}
		if c2, err := Canonical(c); err != nil || string(c2) != string(c) {
			t.Fatal("not idempotent")
		}
	})
}
