package sharelink

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

const now = 1_800_000_000

var testContent = Content{Title: "WLAN", Fields: []Field{
	{Name: "SSID", Value: "web-01"},
	{Name: "Passwort", Value: "correct horse battery staple", Concealed: true},
}}

func opts(password string) Options {
	return Options{Password: password, Created: now, Expires: now + 7*86400, MaxViews: 1}
}

func create(t *testing.T, c Content, o Options) *Share {
	t.Helper()
	s, err := Create(c, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

func opener(t *testing.T, l Link, password string) *Opener {
	t.Helper()
	o, err := NewOpener(l, password)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestCreateOpenRoundTrip(t *testing.T) {
	for _, password := range []string{"", "Zweiter Kanal 7"} {
		s := create(t, testContent, opts(password))
		if s.Link.Password != (password != "") {
			t.Fatal("password mode")
		}
		if len(s.Link.Key) != KeySize {
			t.Fatal("key size")
		}
		parsed, err := ParseFragment(s.Link.Fragment())
		if err != nil {
			t.Fatal(err)
		}
		if parsed.ID != s.Link.ID || !bytes.Equal(parsed.Key, s.Link.Key) || parsed.Password != s.Link.Password {
			t.Fatal("fragment round trip")
		}
		o := opener(t, parsed, password)
		if Verifier(o.Access()) != s.Verifier {
			t.Fatal("verifier does not match the recipient's access secret")
		}
		c, m, err := o.Open(s.Meta, s.Blob)
		if err != nil {
			t.Fatal(err)
		}
		if c.Title != testContent.Title || len(c.Fields) != 2 || c.Fields[1] != testContent.Fields[1] {
			t.Fatalf("content = %+v", c)
		}
		if m.MaxViews != 1 || m.Expires != now+7*86400 || m.Created != now || m.Password != s.Link.Password {
			t.Fatalf("meta = %+v", m)
		}
		if (len(s.Blob)-MinBlob)%PadBlock != 0 {
			t.Fatalf("blob length %d not padded", len(s.Blob))
		}
	}
}

func TestLinkURL(t *testing.T) {
	l := Link{Key: bytes.Repeat([]byte{0xff}, KeySize), Password: true}
	l.ID[0] = 0xfe
	u := l.URL("https://vault.example.org")
	if !strings.HasPrefix(u, "https://vault.example.org/share/#Av4") || len(u) != len("https://vault.example.org/share/#")+FragmentLen {
		t.Fatal(u)
	}
}

func TestParseFragmentRejects(t *testing.T) {
	good := Link{Key: bytes.Repeat([]byte{1}, KeySize)}.Fragment()
	raw, _ := base64.RawURLEncoding.DecodeString(good)
	withMode := func(m byte) string {
		b := bytes.Clone(raw)
		b[0] = m
		return base64.RawURLEncoding.EncodeToString(b)
	}
	tests := map[string]string{
		"empty":             "",
		"short":             good[:FragmentLen-1],
		"long":              good + "A",
		"invalid character": "!" + good[1:],
		"standard alphabet": "+" + good[1:],
		"padding":           good[:FragmentLen-1] + "=",
		"trailing bits set": good[:FragmentLen-1] + "B",
		// Go's decoder skips '\r' and '\n' even in strict mode (OI-175).
		"line breaks":                        good[:FragmentLen-4] + "\r\n" + good[FragmentLen-4:FragmentLen-2],
		"carriage returns":                   good[:FragmentLen-8] + "\r\r\r\r" + good[FragmentLen-8:FragmentLen-4],
		"line breaks decoding without error": "AQ" + strings.Repeat("A", FragmentLen-4) + "\r\n",
		"line break appended":                good + "\n",
		"mode 0":                             withMode(0),
		"mode 5":                             withMode(5),
	}
	for name, s := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseFragment(s)
			wantErr(t, err, ErrLink)
		})
	}
	for _, m := range []byte{ModePlain, ModePassword, ModeEmail, ModeEmailPassword} {
		l, err := ParseFragment(withMode(m))
		if err != nil || l.Password != (m%2 == 0) || l.Email != (m > ModePassword) {
			t.Fatal(m, err)
		}
		if l.Fragment() != withMode(m) {
			t.Fatal("round trip", m)
		}
	}
}

func metaBytes(t *testing.T, m Meta) []byte {
	t.Helper()
	b, err := cbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func validMeta() Meta {
	return Meta{V: 1, ID: bytes.Repeat([]byte{7}, IDSize), Created: now, Expires: now + 1, MaxViews: 1}
}

func TestParseMeta(t *testing.T) {
	type extra struct {
		Meta
		Iterations uint64 `cbor:"iterations"`
	}
	type missing struct {
		V        uint64 `cbor:"v"`
		ID       []byte `cbor:"id"`
		Created  uint64 `cbor:"created"`
		Expires  uint64 `cbor:"expires"`
		MaxViews uint64 `cbor:"max_views"`
	}
	mod := func(f func(*Meta)) []byte {
		m := validMeta()
		f(&m)
		return metaBytes(t, m)
	}
	ok := map[string][]byte{
		"minimal":          metaBytes(t, validMeta()),
		"max views":        mod(func(m *Meta) { m.MaxViews = MaxViews }),
		"max lifetime":     mod(func(m *Meta) { m.Expires = now + MaxLifetime }),
		"password":         mod(func(m *Meta) { m.Password = true }),
		"created at epoch": mod(func(m *Meta) { m.Created, m.Expires = 0, 1 }),
	}
	for name, b := range ok {
		if _, err := ParseMeta(b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	bad := map[string][]byte{
		"too large":         make([]byte, MaxMeta+1),
		"not cbor":          {0xff},
		"version 2":         mod(func(m *Meta) { m.V = 2 }),
		"version 0":         mod(func(m *Meta) { m.V = 0 }),
		"short id":          mod(func(m *Meta) { m.ID = m.ID[:15] }),
		"zero views":        mod(func(m *Meta) { m.MaxViews = 0 }),
		"too many views":    mod(func(m *Meta) { m.MaxViews = MaxViews + 1 }),
		"expires = created": mod(func(m *Meta) { m.Expires = now }),
		"expires < created": mod(func(m *Meta) { m.Expires = now - 1 }),
		"lifetime too long": mod(func(m *Meta) { m.Expires = now + MaxLifetime + 1 }),
		"unknown key (KDF parameter, BW07)": func() []byte {
			b, _ := cbor.Marshal(extra{Meta: validMeta(), Iterations: 1})
			return b
		}(),
		"missing key": func() []byte {
			m := validMeta()
			b, _ := cbor.Marshal(missing{V: 1, ID: m.ID, Created: m.Created, Expires: m.Expires, MaxViews: 1})
			return b
		}(),
	}
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMeta(b)
			wantErr(t, err, ErrMeta)
		})
	}
	// A meta of exactly MaxMeta bytes reaches the decoder (and fails there only for its content).
	_, err := ParseMeta(make([]byte, MaxMeta))
	wantErr(t, err, ErrMeta)
}

// TestParseMetaLimitBeforeDecoding: an oversized meta is rejected without allocating (the size check runs before
// the decoder), while a meta of exactly MaxMeta bytes reaches the decoder.
func TestParseMetaLimitBeforeDecoding(t *testing.T) {
	over, limit := make([]byte, MaxMeta+1), make([]byte, MaxMeta)
	limit[0] = 0xa6 // a map header, so that the decoder starts to work
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseMeta(over) }); n != 0 {
		t.Fatalf("oversized meta allocated %v times", n)
	}
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseMeta(limit) }); n == 0 {
		t.Fatal("meta of MaxMeta bytes did not reach the decoder")
	}
}

// TestContentExactLimit: a content whose padded encoding is exactly MaxContent bytes is accepted.
func TestContentExactLimit(t *testing.T) {
	fields := []Field{{Value: strings.Repeat("a", MaxValue)}, {Value: strings.Repeat("b", MaxValue)},
		{Value: strings.Repeat("c", MaxValue)}, {}}
	for n := MaxValue; n > 0; n -= 64 {
		fields[3].Value = strings.Repeat("d", n)
		b, err := encodeContent(Content{Fields: fields})
		if err != nil {
			continue
		}
		if len(b) != MaxContent {
			t.Fatalf("largest accepted encoding has %d bytes", len(b))
		}
		return
	}
	t.Fatal("no content of exactly MaxContent bytes found")
}

func TestContentLimits(t *testing.T) {
	fields := func(n int) []Field {
		out := make([]Field, n)
		for i := range out {
			out[i] = Field{Name: "n", Value: "v"}
		}
		return out
	}
	ok := map[string]Content{
		"max title":  {Title: strings.Repeat("t", MaxTitle), Fields: fields(1)},
		"max fields": {Fields: fields(MaxFields)},
		"max name":   {Fields: []Field{{Name: strings.Repeat("n", MaxName)}}},
		"max value":  {Fields: []Field{{Value: strings.Repeat("v", MaxValue)}}},
		"empty text": {Fields: []Field{{}}},
	}
	for name, c := range ok {
		b, err := encodeContent(c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := decodeContent(b)
		if err != nil || got.Title != c.Title || len(got.Fields) != len(c.Fields) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	big := make([]Field, 5)
	for i := range big {
		big[i] = Field{Value: strings.Repeat("v", MaxValue)}
	}
	bad := map[string]Content{
		"title too long":   {Title: strings.Repeat("t", MaxTitle+1), Fields: fields(1)},
		"no fields":        {Title: "t"},
		"too many fields":  {Fields: fields(MaxFields + 1)},
		"name too long":    {Fields: []Field{{Name: strings.Repeat("n", MaxName+1)}}},
		"value too long":   {Fields: []Field{{Value: strings.Repeat("v", MaxValue+1)}}},
		"title not NFC":    {Title: "Grüße", Fields: fields(1)},
		"name not NFC":     {Fields: []Field{{Name: "Grüße"}}},
		"value not NFC":    {Fields: []Field{{Value: "Grüße"}}},
		"invalid UTF-8":    {Fields: []Field{{Value: string([]byte{0xff})}}},
		"second field bad": {Fields: []Field{{Name: "ok", Value: "ok"}, {Value: strings.Repeat("v", MaxValue+1)}}},
		"total too large":  {Fields: big},
	}
	for name, c := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := encodeContent(c)
			wantErr(t, err, ErrContent)
			_, err = Create(c, opts(""))
			wantErr(t, err, ErrContent)
		})
	}
}

// TestPadding checks that every content length is padded to a multiple of PadBlock, including the lengths that
// need a two-byte or three-byte pad header (the exact multiple is out of reach with a one-byte header).
func TestPadding(t *testing.T) {
	for n := 0; n < 600; n++ {
		b, err := encodeContent(Content{Title: strings.Repeat("x", n%(MaxTitle+1)),
			Fields: []Field{{Value: strings.Repeat("y", n)}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(b)%PadBlock != 0 {
			t.Fatalf("n = %d: length %d", n, len(b))
		}
	}
	tests := []struct{ k, want int }{{0, 1}, {23, 1}, {24, 2}, {255, 2}, {256, 3}}
	for _, tc := range tests {
		if got := byteStringHeader(tc.k); got != tc.want {
			t.Fatalf("header(%d) = %d", tc.k, got)
		}
	}
	// n = 232: exactly 24 more bytes are missing, but 24 pad bytes take a two-byte header; the next multiple
	// needs a three-byte header.
	for _, tc := range []struct{ n, k int }{{232, 278}, {233, 23}, {256, 0}, {200, 55}} {
		if k := padLen(tc.n); k != tc.k {
			t.Fatalf("padLen(%d) = %d, want %d", tc.n, k, tc.k)
		}
	}
}

// sealContent seals an arbitrary content encoding under the keys of a share without password, so that the content checks after a
// successful decryption can be reached.
func sealContent(t *testing.T, s *Share, body []byte) []byte {
	t.Helper()
	k, err := deriveKeys(s.Link, "")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := crypto.CAEADGCMSeal(k.enc, "share", s.Meta, body)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestOpenRejectsContent(t *testing.T) {
	s := create(t, testContent, opts(""))
	o := opener(t, s.Link, "")
	type unknown struct {
		contentWire
		Extra bool `cbor:"extra"`
	}
	enc := func(v any) []byte {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := contentWire{V: 1, Title: "t", Fields: []Field{{Name: "n"}}, Pad: []byte{}}
	with := func(f func(*contentWire)) []byte {
		w := good
		f(&w)
		return enc(w)
	}
	tests := map[string][]byte{
		"not cbor":    {0xff},
		"version 2":   with(func(w *contentWire) { w.V = 2 }),
		"no fields":   with(func(w *contentWire) { w.Fields = nil }),
		"pad nonzero": with(func(w *contentWire) { w.Pad = []byte{0, 1} }),
		"unknown key": enc(unknown{contentWire: good, Extra: true}),
		// Complete and valid except for a non-shortest integer: the decoder fills every field before the
		// canonical-form check fails, so only that check rejects it.
		"non-canonical": bytes.Replace(enc(good), []byte{0x61, 'v', 0x01}, []byte{0x61, 'v', 0x18, 0x01}, 1),
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			_, _, err := o.Open(s.Meta, sealContent(t, s, body))
			wantErr(t, err, ErrContent)
		})
	}
	if _, _, err := o.Open(s.Meta, sealContent(t, s, with(func(w *contentWire) { w.Pad = []byte{0, 0} }))); err != nil {
		t.Fatal("zero pad of any length is accepted", err)
	}
}

func TestOpenRejectsServerChanges(t *testing.T) {
	s := create(t, testContent, opts(""))
	other := create(t, testContent, opts(""))
	o := opener(t, s.Link, "")
	reencode := func(f func(*Meta)) []byte {
		m, err := ParseMeta(s.Meta)
		if err != nil {
			t.Fatal(err)
		}
		f(&m)
		return metaBytes(t, m)
	}
	flipped := bytes.Clone(s.Blob)
	flipped[len(flipped)/2] ^= 1
	tests := []struct {
		name       string
		meta, blob []byte
		err        error
	}{
		{"meta of another link (replay)", other.Meta, other.Blob, ErrMeta},
		{"blob of another link under own meta", s.Meta, other.Blob, ErrIntegrity},
		{"password flag flipped", reencode(func(m *Meta) { m.Password = true }), s.Blob, ErrMeta},
		{"expiry extended", reencode(func(m *Meta) { m.Expires++ }), s.Blob, ErrIntegrity},
		{"view limit raised", reencode(func(m *Meta) { m.MaxViews = 100 }), s.Blob, ErrIntegrity},
		{"blob modified", s.Meta, flipped, ErrIntegrity},
		{"blob truncated", s.Meta, s.Blob[:MinBlob-1], ErrIntegrity},
		{"meta garbage", []byte{0x01}, s.Blob, ErrMeta},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := o.Open(tc.meta, tc.blob)
			wantErr(t, err, tc.err)
		})
	}
}

// TestOpenRejectsOversizedBlob builds an authentic ciphertext one byte larger than MaxBlob: Open refuses it before
// decrypting (ErrIntegrity), while the content decoder would have reported ErrContent.
func TestOpenRejectsOversizedBlob(t *testing.T) {
	s := create(t, testContent, opts(""))
	o := opener(t, s.Link, "")
	_, _, err := o.Open(s.Meta, sealContent(t, s, make([]byte, MaxContent+1)))
	wantErr(t, err, ErrIntegrity)
	_, _, err = o.Open(s.Meta, sealContent(t, s, make([]byte, MaxContent)))
	wantErr(t, err, ErrContent)
}

func TestPasswords(t *testing.T) {
	s := create(t, testContent, opts("Grüße aus web-01"))
	// The recipient types the precomposed form: NFC makes both the same password (SL-6).
	o := opener(t, s.Link, "Grüße aus web-01")
	if _, _, err := o.Open(s.Meta, s.Blob); err != nil {
		t.Fatal(err)
	}
	wrong := opener(t, s.Link, "Grüße aus web-02")
	if Verifier(wrong.Access()) == s.Verifier {
		t.Fatal("wrong password yields the same access secret")
	}
	_, _, err := wrong.Open(s.Meta, s.Blob)
	wantErr(t, err, ErrIntegrity)

	plain := create(t, testContent, opts(""))
	bad := []struct {
		name     string
		l        Link
		password string
	}{
		{"password link without password", s.Link, ""},
		{"password for a link without one", plain.Link, "x"},
		{"invalid UTF-8", s.Link, string([]byte{0xff})},
		{"too long", s.Link, strings.Repeat("p", MaxPassword+1)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewOpener(tc.l, tc.password)
			wantErr(t, err, ErrPassword)
		})
	}
	_, err = Create(testContent, opts(string([]byte{0xff})))
	wantErr(t, err, ErrPassword)
	if _, err := NewOpener(s.Link, strings.Repeat("p", MaxPassword)); err != nil {
		t.Fatal("password of MaxPassword bytes", err)
	}
}

func TestPasswordBindsLinkKey(t *testing.T) {
	// The same id and password under another link key give an unrelated access secret (SL-7: the server, which
	// knows id and V but not K_link, cannot test password guesses).
	s := create(t, testContent, opts("pw"))
	l := s.Link
	l.Key = bytes.Repeat([]byte{9}, KeySize)
	if Verifier(opener(t, l, "pw").Access()) == s.Verifier {
		t.Fatal("verifier independent of the link key")
	}
}

func TestCreateRejectsOptions(t *testing.T) {
	for name, o := range map[string]Options{
		"zero views":     {Created: now, Expires: now + 1},
		"expired":        {Created: now, Expires: now, MaxViews: 1},
		"too long lived": {Created: now, Expires: now + MaxLifetime + 1, MaxViews: 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Create(testContent, o)
			wantErr(t, err, ErrMeta)
		})
	}
}

func TestAccessIsACopy(t *testing.T) {
	s := create(t, testContent, opts(""))
	o := opener(t, s.Link, "")
	a := o.Access()
	a[0] ^= 1
	if Verifier(o.Access()) != s.Verifier {
		t.Fatal("Access exposes internal state")
	}
	want := crypto.Hash([]byte("symbolon/v1/share-access"), o.Access())
	if Verifier(o.Access()) != want {
		t.Fatal("verifier construction")
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if r := recover(); r != invariantPanic {
			t.Fatalf("recover = %v", r)
		}
	}()
	must(0, errors.New("x"))
}

func TestErrorString(t *testing.T) {
	if ErrLink.Error() != "sharelink: invalid link" {
		t.Fatal(ErrLink.Error())
	}
}

func marshalMeta(m Meta) ([]byte, error) { return cbor.Marshal(m) }
