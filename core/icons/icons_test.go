package icons

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func TestHost(t *testing.T) {
	long := "https://" + strings.Repeat("a", MaxURL)
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"https://www.example.org/login?next=/x#top", "www.example.org", true},
		{"http://user:secret@shop.example.org:8443/p", "shop.example.org", true},
		{"example.org", "example.org", true},
		{"Example.ORG.", "example.org", true},
		{"https://MÜNCHEN.de/x", "xn--mnchen-3ya.de", true},
		{"https://bücher.de", "xn--bcher-kva.de", true},
		{"https://例え.テスト", "xn--r8jz45g.xn--zckzah", true},
		{"https://ドメイン名例.com", "xn--eckwd4c7cu47r2wf.com", true},
		{"https://straße.de", "xn--strae-oqa.de", true},
		{"https://ü.de", "xn--tda.de", true},
		{"https://aébéc.de", "xn--abc-bmab.de", true},
		{"https://ü.de", "xn--tda.de", true}, // NFC composes u + combining diaeresis
		{"https://xn--mnchen-3ya.de", "xn--mnchen-3ya.de", true},
		{"androidapp://com.example.app", "", false},
		{"ssh://git@example.org", "", false},
		{"ftp://example.org", "", false},
		{"https://exa mple.com", "", false},
		{"https://\xff.com/", "", false},
		{"https://1.2.3.4/", "", false},
		{"https://0x7f.1", "", false},
		{"https://[::1]:8443/", "", false},
		{"https://localhost/", "", false},
		{"https://nas.local", "", false},
		{"https://grafana.home.arpa", "", false},
		{"https://wiki.corp", "", false},
		{"https://x.onion", "", false},
		{"https://a..example.org", "", false},
		{long, "", false},
	}
	for _, c := range cases {
		got, ok := Host(c.in)
		if got != c.want && c.ok {
			t.Errorf("Host(%q) = %q, want %q", c.in, got, c.want)
		}
		if ok != c.ok {
			t.Errorf("Host(%q) ok = %v, want %v", c.in, ok, c.ok)
		}
	}
	// A URL of exactly MaxURL bytes is parsed.
	exact := "https://" + strings.Repeat("a", 50) + ".org/" + strings.Repeat("p", MaxURL-63)
	if h, ok := Host(exact); !ok || h != strings.Repeat("a", 50)+".org" || len(exact) != MaxURL {
		t.Fatalf("exact %q %v %d", h, ok, len(exact))
	}
}

func TestValidHost(t *testing.T) {
	l63 := strings.Repeat("a", 63)
	cases := []struct {
		h  string
		ok bool
	}{
		{"example.org", true},
		{"a-b.c-d.org", true},
		{"x.xn--zckzah", true},
		{l63 + ".org", true},
		{strings.Repeat("a.", 125) + "org", true}, // 253 bytes
		{strings.Repeat("a.", 125) + "orgx", false},
		{"org", false},
		{"", false},
		{".org", false},
		{strings.Repeat("a", 64) + ".org", false},
		{"ex_ample.org", false},
		{"Example.org", false},
		{"-ab.org", false},
		{"ab-.org", false},
		{"example.xn--", false},
		{"example.or1", false},
		{"example.1", false},
		{"example.x-n", false},
		{"example.local", false},
		{"example.test", false},
		{"example.example", false},
		{"example.invalid", false},
		{"example.internal", false},
		{"example.lan", false},
		{"example.alt", false},
	}
	for _, c := range cases {
		if got := ValidHost(c.h); got != c.ok {
			t.Errorf("ValidHost(%q) = %v", c.h, got)
		}
	}
}

func TestPunycode(t *testing.T) {
	// RFC 3492 §7.1 (A) Arabic (Egyptian) and (L) a label long enough to adapt the bias several times.
	arabic := "ليهمابتكلموشعربي؟"
	if got := punycode([]rune(arabic)); got != "egbpdaj6bu4bxfgehfvwxn" {
		t.Fatal(got)
	}
	// (B) Chinese (simplified).
	if got := punycode([]rune("他们为什么不说中文")); got != "ihqwcrb4cv8a8dqg056pqjye" {
		t.Fatal(got)
	}
	// (L) 3<nen>B<gumi><kinpachi><sensei>: mixed basic and non-basic.
	if got := punycode([]rune("3年B組金八先生")); got != "3B-ww4c5e180e575a65lsy2b" {
		t.Fatal(got)
	}
}

func TestDigitAndHeader(t *testing.T) {
	if digit(0) != 'a' || digit(25) != 'z' || digit(26) != '0' || digit(35) != '9' {
		t.Fatal("digit")
	}
	for n, want := range map[int]int{0: 1, 23: 1, 24: 2, 255: 2, 256: 3, 65535: 3, 65536: 5} {
		if got := headerLen(n); got != want {
			t.Errorf("headerLen(%d) = %d", n, got)
		}
	}
}

func mustErr(t *testing.T, name string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: %v, want %v", name, err, want)
	}
}

func encReq(t *testing.T, r request) []byte {
	t.Helper()
	b, ok := padTo(func(pad []byte) []byte { r.Pad = pad; return mustMarshal(r) }, RequestSize)
	if !ok {
		t.Fatal("unreachable")
	}
	return b
}

func hostsN(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("h%04d.example.org", i))
	}
	return out
}

func TestRequest(t *testing.T) {
	b, err := EncodeRequest([]string{"b.example.org", "a.example.org", "b.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != RequestSize {
		t.Fatal(len(b))
	}
	hs, err := DecodeRequest(b)
	if err != nil || !slices.Equal(hs, []string{"a.example.org", "b.example.org"}) {
		t.Fatal(hs, err)
	}
	// The largest request: 32 hosts of 253 bytes.
	var big []string
	for i := range MaxHosts {
		l := strings.Repeat("x", 62)
		h := fmt.Sprintf("%02d", i) + l[2:] + "." + l + "." + l + "." + l + ".z"
		if len(h) != MaxHost || !ValidHost(h) {
			t.Fatal(len(h), h)
		}
		big = append(big, h)
	}
	b, err = EncodeRequest(big)
	if err != nil || len(b) != RequestSize {
		t.Fatal(err, len(b))
	}
	if hs, err := DecodeRequest(b); err != nil || len(hs) != MaxHosts {
		t.Fatal(err)
	}

	_, err = EncodeRequest(nil)
	mustErr(t, "none", err, ErrRequest)
	_, err = EncodeRequest(hostsN(MaxHosts + 1))
	mustErr(t, "too many", err, ErrRequest)
	_, err = EncodeRequest([]string{"nas.local"})
	mustErr(t, "internal", err, ErrRequest)

	bad := map[string][]byte{
		"short":      b[:RequestSize-1],
		"long":       append(slices.Clone(b), 0),
		"cbor":       make([]byte, RequestSize),
		"version":    encReq(t, request{V: 2, Hosts: []string{"a.example.org"}}),
		"unsorted":   encReq(t, request{V: 1, Hosts: []string{"b.example.org", "a.example.org"}}),
		"duplicate":  encReq(t, request{V: 1, Hosts: []string{"a.example.org", "a.example.org"}}),
		"empty":      encReq(t, request{V: 1, Hosts: []string{}}),
		"too many":   encReq(t, request{V: 1, Hosts: sortedHosts(MaxHosts + 1)}),
		"bad host":   encReq(t, request{V: 1, Hosts: []string{"10.0.0.1"}}),
		"unknown":    padded(t, map[string]any{"v": 1, "hosts": []string{"a.example.org"}, "pad": []byte{}, "x": 1}),
		"no padding": padded(t, map[string]any{"v": 1, "hosts": []string{"a.example.org"}}),
	}
	for name, body := range bad {
		_, err := DecodeRequest(body)
		mustErr(t, name, err, ErrRequest)
	}
}

func sortedHosts(n int) []string {
	hs := hostsN(n)
	slices.Sort(hs)
	return hs
}

// padded encodes a map and appends zero bytes to RequestSize (trailing data the decoder rejects) or, for a map
// with a "pad" key, pads through that key.
func padded(t *testing.T, m map[string]any) []byte {
	t.Helper()
	if _, ok := m["pad"]; ok {
		b, ok := padTo(func(pad []byte) []byte { m["pad"] = pad; return mustMarshal(m) }, RequestSize)
		if !ok {
			t.Fatal("unreachable")
		}
		return b
	}
	b := mustMarshal(m)
	return append(b, make([]byte, RequestSize-len(b))...)
}

func icon(t *testing.T, c color.Color) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, Size, Size))
	for i := range Size {
		img.Set(i, i, c)
	}
	return Encode(img)
}

func TestResponse(t *testing.T) {
	red := icon(t, color.NRGBA{R: 255, A: 255})
	blue := icon(t, color.NRGBA{B: 255, A: 128})
	b := EncodeResponse([]Icon{{Host: "b.example.org", PNG: blue}, {Host: "a.example.org", PNG: red}})
	if len(b)%ResponseBlock != 0 {
		t.Fatal(len(b))
	}
	got, err := DecodeResponse(b, []string{"a.example.org", "b.example.org", "c.example.org"})
	if err != nil || len(got) != 2 || !bytes.Equal(got["a.example.org"], red) || !bytes.Equal(got["b.example.org"], blue) {
		t.Fatal(err, len(got))
	}
	empty := EncodeResponse(nil)
	if len(empty) != ResponseBlock {
		t.Fatal(len(empty))
	}
	if got, err := DecodeResponse(empty, []string{"a.example.org"}); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}

	encResp := func(r response) []byte {
		b, ok := padTo(func(pad []byte) []byte { r.Pad = pad; return mustMarshal(r) }, ResponseBlock)
		if !ok {
			t.Fatal("unreachable")
		}
		return b
	}
	asked := []string{"a.example.org", "b.example.org"}
	big := make([]byte, MaxResponse+ResponseBlock)
	bad := map[string][]byte{
		"too large":   big,
		"not padded":  b[:len(b)-1],
		"cbor":        make([]byte, ResponseBlock),
		"version":     encResp(response{V: 2, Icons: []Icon{}}),
		"unsorted":    encResp(response{V: 1, Icons: []Icon{{"b.example.org", blue}, {"a.example.org", red}}}),
		"duplicate":   encResp(response{V: 1, Icons: []Icon{{"a.example.org", red}, {"a.example.org", red}}}),
		"empty host":  encResp(response{V: 1, Icons: []Icon{{"", red}}}),
		"not asked":   encResp(response{V: 1, Icons: []Icon{{"c.example.org", red}}}),
		"bad image":   encResp(response{V: 1, Icons: []Icon{{"a.example.org", []byte("<svg/>")}}}),
		"exact limit": append(encResp(response{V: 1, Icons: []Icon{}}), make([]byte, MaxResponse-ResponseBlock)...),
	}
	for name, body := range bad {
		_, err := DecodeResponse(body, asked)
		mustErr(t, name, err, ErrResponse)
	}
}

// TestResponseSkipsUnreachableTarget builds a response whose unpadded encoding is 257 bytes short of a block: no
// pad length reaches that block (255 bytes take a 2-byte header, 256 a 3-byte one), so the next block is used.
func TestResponseSkipsUnreachableTarget(t *testing.T) {
	enc := func(n int) []byte {
		return mustMarshal(response{V: 1, Icons: []Icon{{Host: "a.example.org", PNG: make([]byte, n)}}, Pad: []byte{}})
	}
	n := 0
	for len(enc(n)) != ResponseBlock-257 {
		n++
	}
	b := EncodeResponse([]Icon{{Host: "a.example.org", PNG: make([]byte, n)}})
	if len(b) != 2*ResponseBlock {
		t.Fatal(len(b))
	}
}

func TestCanonical(t *testing.T) {
	red := icon(t, color.NRGBA{R: 255, A: 255})
	got, err := Canonical(red)
	if err != nil || !bytes.Equal(got, red) {
		t.Fatal(err)
	}
	// A paletted 64 × 64 PNG with a text chunk is re-encoded: the chunk is gone, the pixels stay.
	pal := image.NewPaletted(image.Rect(0, 0, Size, Size), color.Palette{color.Black, color.White})
	pal.SetColorIndex(3, 4, 1)
	var buf bytes.Buffer
	if err := png.Encode(&buf, pal); err != nil {
		t.Fatal(err)
	}
	withText := insertChunk(buf.Bytes(), "tEXt", []byte("Comment\x00<script>"))
	got, err = Canonical(withText)
	if err != nil || bytes.Contains(got, []byte("script")) {
		t.Fatal(err)
	}
	img, _ := png.Decode(bytes.NewReader(got))
	if r, _, _, _ := img.At(3, 4).RGBA(); r != 0xffff {
		t.Fatal("pixel lost")
	}

	small := image.NewNRGBA(image.Rect(0, 0, Size, Size/2))
	buf.Reset()
	_ = png.Encode(&buf, small)
	wrongHeight := slices.Clone(buf.Bytes())
	narrow := image.NewNRGBA(image.Rect(0, 0, Size/2, Size))
	buf.Reset()
	_ = png.Encode(&buf, narrow)
	bad := map[string][]byte{
		"too large":    append(slices.Clone(red), make([]byte, MaxPNG)...),
		"svg":          []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`),
		"header":       append(slices.Clone(pngSignature), 0, 0, 0, 13),
		"width":        buf.Bytes(),
		"height":       wrongHeight,
		"truncated":    red[:len(red)-20],
		"exact signal": pngSignature,
	}
	for name, b := range bad {
		_, err := Canonical(b)
		mustErr(t, name, err, ErrImage)
	}
	// MaxPNG bytes pass the size check (and fail later as no PNG).
	_, err = Canonical(make([]byte, MaxPNG))
	mustErr(t, "max", err, ErrImage)
}

// insertChunk inserts a chunk after IHDR (8 + 25 bytes); the CRC is not checked by the decoder for ancillary chunks
// before IDAT? It is, so compute it.
func insertChunk(p []byte, typ string, data []byte) []byte {
	var c bytes.Buffer
	l := len(data)
	c.Write([]byte{byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)})
	c.WriteString(typ)
	c.Write(data)
	crc := crc32IEEE(append([]byte(typ), data...))
	c.Write([]byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)})
	out := slices.Clone(p[:33])
	out = append(out, c.Bytes()...)
	return append(out, p[33:]...)
}

func crc32IEEE(b []byte) uint32 {
	crc := ^uint32(0)
	for _, x := range b {
		crc ^= uint32(x)
		for range 8 {
			if crc&1 == 1 {
				crc = crc>>1 ^ 0xedb88320
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

func TestParseOrigin(t *testing.T) {
	good := map[string]string{
		"https://icons.example.org":      "https://icons.example.org",
		"https://Icons.Example.org/":     "https://icons.example.org",
		"https://icons.example.org:443":  "https://icons.example.org",
		"https://127.0.0.1:8443":         "https://127.0.0.1:8443",
		"https://icons.home.arpa":        "https://icons.home.arpa",
		"https://[::1]:9000":             "https://[::1]:9000",
		"https://icons.example.org:4430": "https://icons.example.org:4430",
	}
	for in, want := range good {
		got, err := ParseOrigin(in)
		if err != nil || got != want {
			t.Errorf("ParseOrigin(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"http://icons.example.org", "https://icons.example.org/v1", "https://u@icons.example.org",
		"https://icons.example.org?", "https://icons.example.org#", "https://icons.example.org:", "https://",
		"https:icons", "https://[::1", "icons.example.org", "", "https://" + strings.Repeat("a", MaxOrigin),
	} {
		if _, err := ParseOrigin(in); !errors.Is(err, ErrOrigin) {
			t.Errorf("ParseOrigin(%q) = %v", in, err)
		}
	}
}

func testKey(b byte) crypto.Secret { return crypto.Secret(bytes.Repeat([]byte{b}, crypto.KeySize)) }

func TestCache(t *testing.T) {
	holder := items.ID{1}
	key := testKey(7)
	if _, err := OpenCache(key[:5], holder, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	c, err := OpenCache(key, holder, nil)
	if err != nil || c.Service() != "" {
		t.Fatal(err)
	}
	hosts := []string{"b.example.org", "a.example.org", "a.example.org"}
	if c.Due(hosts, 1) != nil {
		t.Fatal("due while off")
	}
	mustErr(t, "origin", c.SetService("http://icons.example.org"), ErrOrigin)
	if err := c.SetService("https://Icons.example.org/"); err != nil || c.Service() != "https://icons.example.org" {
		t.Fatal(err)
	}
	if due := c.Due(hosts, 1); !slices.Equal(due, []string{"a.example.org", "b.example.org"}) {
		t.Fatal(due)
	}
	red := icon(t, color.NRGBA{R: 255, A: 255})
	c.Put("a.example.org", red, 100)
	c.Put("b.example.org", nil, 100)
	if p, ok := c.PNG("a.example.org"); !ok || !bytes.Equal(p, red) {
		t.Fatal("icon")
	}
	if _, ok := c.PNG("b.example.org"); ok {
		t.Fatal("none has no icon")
	}
	if _, ok := c.PNG("c.example.org"); ok {
		t.Fatal("unknown")
	}
	// Freshness: "no icon" for NoneTTL, an icon for IconTTL.
	if due := c.Due(hosts, 100+NoneTTL-1); len(due) != 0 {
		t.Fatal(due)
	}
	if due := c.Due(hosts, 100+NoneTTL); !slices.Equal(due, []string{"b.example.org"}) {
		t.Fatal(due)
	}
	if due := c.Due(hosts, 100+IconTTL); len(due) != 2 {
		t.Fatal(due)
	}
	// Same service again keeps the cache; another one empties it.
	_ = c.SetService("https://icons.example.org")
	if _, ok := c.PNG("a.example.org"); !ok {
		t.Fatal("kept")
	}
	// Seal keeps only the hosts asked for, sorted, and reopens.
	if c3 := mustOpen(t, key, holder, c.Seal(map[string]bool{"a.example.org": true, "b.example.org": true})); len(c3.entries) != 2 {
		t.Fatal(c3.entries)
	}
	stored := c.Seal(map[string]bool{"a.example.org": true})
	c2, _ := OpenCache(key, holder, stored)
	if c2.Service() != "https://icons.example.org" || len(c2.entries) != 1 {
		t.Fatal(c2.entries)
	}
	if p, ok := c2.PNG("a.example.org"); !ok || !bytes.Equal(p, red) {
		t.Fatal("reopened")
	}
	// Another holder, another key, garbage: discarded (off, empty).
	for name, s := range map[string]*Cache{
		"holder":  mustOpen(t, key, items.ID{2}, stored),
		"key":     mustOpen(t, testKey(8), holder, stored),
		"garbage": mustOpen(t, key, holder, []byte{0xa0}),
	} {
		if s.Service() != "" || len(s.entries) != 0 {
			t.Fatal(name)
		}
	}
	_ = c.SetService("https://other.example.org")
	if _, ok := c.PNG("a.example.org"); ok {
		t.Fatal("other service keeps icons")
	}
	c.Put("a.example.org", red, 1)
	_ = c.SetService("")
	if c.Service() != "" || len(c.entries) != 0 {
		t.Fatal("off")
	}
	// A full cache takes no new host but updates a known one.
	_ = c.SetService("https://icons.example.org")
	for _, h := range hostsN(MaxCacheEntries) {
		c.Put(h, nil, 1)
	}
	c.Put("new.example.org", nil, 1)
	if len(c.entries) != MaxCacheEntries {
		t.Fatal(len(c.entries))
	}
	first := hostsN(1)[0]
	c.Put(first, red, 2)
	if _, ok := c.PNG(first); !ok {
		t.Fatal("update in a full cache")
	}
}

func mustOpen(t *testing.T, key crypto.Secret, holder items.ID, stored []byte) *Cache {
	t.Helper()
	c, err := OpenCache(key, holder, stored)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sealDoc(t *testing.T, key crypto.Secret, holder items.ID, doc any) []byte {
	t.Helper()
	ct, err := crypto.CAEADSeal(key, labelState, ad(holder), mustMarshal(doc))
	if err != nil {
		t.Fatal(err)
	}
	return mustMarshal(sealedIcons{V: cacheVersion, Sealed: ct})
}

func TestCacheValidation(t *testing.T) {
	holder := items.ID{3}
	key := testKey(9)
	red := icon(t, color.NRGBA{R: 255, A: 255})
	svc := "https://icons.example.org"
	ok := iconsDoc{V: 1, Service: svc, Entries: []entry{{"a.example.org", red, 1}, {"b.example.org", []byte{}, 1}}}
	if c := mustOpen(t, key, holder, sealDoc(t, key, holder, ok)); c.Service() != svc || len(c.entries) != 2 {
		t.Fatal("valid doc")
	}
	many := iconsDoc{V: 1, Service: svc, Entries: []entry{}}
	for _, h := range sortedHosts(MaxCacheEntries + 1) {
		many.Entries = append(many.Entries, entry{h, []byte{}, 1})
	}
	full := many
	full.Entries = full.Entries[:MaxCacheEntries]
	if c := mustOpen(t, key, holder, sealDoc(t, key, holder, full)); len(c.entries) != MaxCacheEntries {
		t.Fatal("full doc")
	}
	off := iconsDoc{V: 1, Service: "", Entries: []entry{{"a.example.org", red, 1}}}
	if c := mustOpen(t, key, holder, sealDoc(t, key, holder, off)); c.Service() != "" || len(c.entries) != 1 {
		t.Fatal("off doc")
	}
	bad := map[string][]byte{
		"too large":    make([]byte, MaxCacheFile+1),
		"version file": mustMarshal(sealedIcons{V: 2, Sealed: []byte{1}}),
		"content cbor": sealDoc(t, key, holder, map[string]any{"v": 1}),
		"version doc":  sealDoc(t, key, holder, iconsDoc{V: 2, Entries: []entry{}}),
		"service":      sealDoc(t, key, holder, iconsDoc{V: 1, Service: "http://x.example.org", Entries: []entry{}}),
		"service form": sealDoc(t, key, holder, iconsDoc{V: 1, Service: "https://X.example.org", Entries: []entry{}}),
		"many":         sealDoc(t, key, holder, many),
		"order": sealDoc(t, key, holder, iconsDoc{V: 1, Service: svc,
			Entries: []entry{{"b.example.org", []byte{}, 1}, {"a.example.org", []byte{}, 1}}}),
		"host": sealDoc(t, key, holder, iconsDoc{V: 1, Service: svc, Entries: []entry{{"nas.local", []byte{}, 1}}}),
		"png": sealDoc(t, key, holder, iconsDoc{V: 1, Service: svc,
			Entries: []entry{{"a.example.org", make([]byte, MaxPNG+1), 1}}}),
	}
	for name, stored := range bad {
		if c := mustOpen(t, key, holder, stored); c.Service() != "" || len(c.entries) != 0 {
			t.Fatal(name)
		}
	}
	// MaxPNG bytes are accepted (the cache does not re-decode what it sealed itself).
	edge := iconsDoc{V: 1, Service: svc, Entries: []entry{{"a.example.org", make([]byte, MaxPNG), 1}}}
	if c := mustOpen(t, key, holder, sealDoc(t, key, holder, edge)); len(c.entries) != 1 {
		t.Fatal("edge")
	}
	// The stored form is canonical CBOR.
	var f sealedIcons
	if err := cbor.Unmarshal(sealDoc(t, key, holder, ok), &f); err != nil {
		t.Fatal(err)
	}
}
