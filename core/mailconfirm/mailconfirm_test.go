package mailconfirm

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func TestCheckAddress(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	label63 := long(MaxLabel)
	// a domain of 252 bytes: three 63-byte labels and one of 60 (63*3+3+60), the longest after "a@"
	domain252 := label63 + "." + label63 + "." + label63 + "." + long(60)
	cases := []struct {
		name, addr string
		ok         bool
	}{
		{"simple", "a@b.cd", true},
		{"atext and dots", "x.y!#$%&'*+-/=?^_`{|}~@example.org", true},
		{"upper case and digits", "Web01@Mail.Example.ORG", true},
		{"letter boundaries", "AZaz09@AZ.az", true},
		{"hyphen inside label", "a@web-01.example.org", true},
		{"digits in labels", "a@1.2.example3", true},
		{"too short", "a@b.c", false},
		{"too long", long(64) + "@" + long(63) + "." + long(63) + "." + long(63) + ".com", false},
		{"exactly max", long(MaxAddress-1-len("b.cd")) + "@b.cd", false}, // local part too long, length itself ok
		{"no at", "abcdef.org", false},
		{"two ats", "a@b@example.org", false},
		{"empty local", "@example.org", false},
		{"local too long", long(MaxLocal+1) + "@b.cd", false},
		{"local max", long(MaxLocal) + "@b.cd", true},
		{"leading dot", ".a@example.org", false},
		{"trailing dot", "a.@example.org", false},
		{"double dot", "a..b@example.org", false},
		{"space", "a b@example.org", false},
		{"quote", "\"a\"@example.org", false},
		{"control", "a\r\n@example.org", false},
		{"utf-8", "jürgen@example.org", false},
		{"bracket", "a[@example.org", false},
		{"colon", "a:@example.org", false},
		{"one label", "abc@localhost", false},
		{"empty label", "a@example..org", false},
		{"trailing dot domain", "a@example.org.", false},
		{"label too long", "a@" + long(MaxLabel+1) + ".org", false},
		{"label max", "a@" + label63 + ".org", true},
		{"leading hyphen", "a@-x.org", false},
		{"trailing hyphen", "a@x-.org", false},
		{"underscore in domain", "a@x_y.org", false},
		{"address literal", "a@[192.0.2.1]", false},
		{"numeric tld", "a@192.0.2.1", false},
		{"domain too long", "a@" + domain252 + "a", false},
		{"domain max", "a@" + domain252, true},
		{"low characters", "a@b.c\x00", false},
		{"brace in domain", "a@b.c{", false},
		{"backquote in domain", "a@b.c`", false},
	}
	for _, c := range cases {
		err := CheckAddress(c.addr)
		if (err == nil) != c.ok {
			t.Errorf("%s: CheckAddress(%q) = %v, want ok=%v", c.name, c.addr, err, c.ok)
		}
		if err != nil && !errors.Is(err, ErrAddress) {
			t.Errorf("%s: error %v is not ErrAddress", c.name, err)
		}
	}
}

func TestNormalizeAddress(t *testing.T) {
	got, err := NormalizeAddress("Jo.Doe@Mail.Example.ORG")
	if err != nil || got != "Jo.Doe@mail.example.org" {
		t.Fatalf("NormalizeAddress = %q, %v", got, err)
	}
	if _, err := NormalizeAddress("nope"); !errors.Is(err, ErrAddress) {
		t.Fatalf("invalid address: %v", err)
	}
}

func key(b byte) crypto.Secret { return bytes.Repeat([]byte{b}, KeySize) }

func TestSealOpen(t *testing.T) {
	id := [IDSize]byte{1, 2, 3}
	for _, addr := range []string{"a@b.cd", strings.Repeat("x", 64) + "@" + strings.Repeat("y", 63) + "." +
		strings.Repeat("z", 63) + "." + strings.Repeat("w", 57) + ".org"} {
		for _, kind := range []byte{KindShare, KindRequest} {
			e, err := Seal(key(7), kind, id, addr)
			if err != nil {
				t.Fatal(err)
			}
			if len(e) != SealedSize {
				t.Fatalf("sealed size %d", len(e))
			}
			got, err := Open(key(7), kind, id, e)
			if err != nil || got != addr {
				t.Fatalf("Open = %q, %v", got, err)
			}
		}
	}
	e, err := Seal(key(7), KindShare, id, "a@b.cd")
	if err != nil {
		t.Fatal(err)
	}
	other := [IDSize]byte{9}
	bad := []struct {
		name   string
		key    crypto.Secret
		kind   byte
		id     [IDSize]byte
		sealed []byte
		want   error
	}{
		{"wrong key", key(8), KindShare, id, e, ErrSealed},
		{"wrong kind", key(7), KindRequest, id, e, ErrSealed},
		{"wrong id", key(7), KindShare, other, e, ErrSealed},
		{"unknown kind", key(7), 3, id, e, ErrKind},
		{"zero kind", key(7), 0, id, e, ErrKind},
		{"short", key(7), KindShare, id, e[:SealedSize-1], ErrSealed},
		{"long", key(7), KindShare, id, append(bytes.Clone(e), 0), ErrSealed},
		{"flipped", key(7), KindShare, id, flip(e, 70), ErrSealed},
		{"short key", key(7)[:31], KindShare, id, e, ErrSealed},
	}
	for _, c := range bad {
		if _, err := Open(c.key, c.kind, c.id, c.sealed); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

// sealRaw seals an arbitrary plaintext as the server could if it knew K_mail (Open must still be strict).
func sealRaw(t *testing.T, pt []byte) []byte {
	t.Helper()
	a, err := ad(KindShare, [IDSize]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	e, err := crypto.CAEADGCMSeal(key(7), labelSeal, a, pt)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestOpenStrict(t *testing.T) {
	id := [IDSize]byte{1, 2, 3}
	plain := func(n byte, body string) []byte {
		pt := make([]byte, PlainSize)
		pt[0] = n
		copy(pt[1:], body)
		return pt
	}
	padded := plain(6, "a@b.cd")
	padded[200] = 1
	cases := []struct {
		name string
		pt   []byte
		want error
	}{
		{"length below minimum", plain(5, "a@b.cd"), ErrSealed},
		{"length below minimum, zero padded", plain(5, "a@b.c"), ErrSealed},
		{"length zero", plain(0, ""), ErrSealed},
		{"length above maximum", plain(255, strings.Repeat("a", 255)), ErrSealed},
		{"padding not zero", padded, ErrSealed},
		{"header injection", plain(16, "a@b.cd\r\nBcc: x@y"), ErrAddress},
		{"length six ok", plain(6, "a@b.cd"), nil},
		{"length 254 bytes", plain(254, strings.Repeat("a", 64)+"@"+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 57)+".org"), nil},
	}
	for _, c := range cases {
		_, err := Open(key(7), KindShare, id, sealRaw(t, c.pt))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// plaintexts of the wrong size, otherwise well-formed: only the size check refuses them
	for _, size := range []int{PlainSize - 1, PlainSize + 44} {
		pt := make([]byte, size)
		pt[0] = 6
		copy(pt[1:], "a@b.cd")
		if _, err := Open(key(7), KindShare, id, sealRaw(t, pt)); !errors.Is(err, ErrSealed) {
			t.Errorf("plaintext of %d bytes: %v", size, err)
		}
	}
}

func TestSealErrors(t *testing.T) {
	id := [IDSize]byte{}
	if _, err := Seal(key(7), 3, id, "a@b.cd"); !errors.Is(err, ErrKind) {
		t.Errorf("kind: %v", err)
	}
	if _, err := Seal(key(7), KindShare, id, "nope"); !errors.Is(err, ErrAddress) {
		t.Errorf("address: %v", err)
	}
	if _, err := Seal(key(7)[:16], KindShare, id, "a@b.cd"); !errors.Is(err, ErrSealed) {
		t.Errorf("key: %v", err)
	}
}

// reader returns the given 32-bit words, then fails.
type reader struct{ words [][]byte }

func (r *reader) Read(p []byte) (int, error) {
	if len(r.words) == 0 {
		return 0, errors.New("empty")
	}
	n := copy(p, r.words[0])
	r.words = r.words[1:]
	return n, nil
}

func TestNewCode(t *testing.T) {
	cases := []struct {
		words [][]byte
		want  string
	}{
		{[][]byte{{0, 0, 0, 0}}, "000000"},
		{[][]byte{{0, 0, 0, 42}}, "000042"},
		{[][]byte{{0x00, 0x0f, 0x42, 0x3f}}, "999999"},
		// 4294000000 = 0xfff1_3d80 is the first rejected value; 4293999999 is accepted
		{[][]byte{{0xff, 0xf1, 0x3d, 0x80}, {0, 0, 0, 7}}, "000007"},
		{[][]byte{{0xff, 0xff, 0xff, 0xff}, {0, 0, 0, 8}}, "000008"},
		{[][]byte{{0xff, 0xf1, 0x3d, 0x7f}}, "999999"},
	}
	for _, c := range cases {
		if got := newCode(&reader{words: c.words}); got != c.want {
			t.Errorf("newCode(%x) = %q, want %q", c.words, got, c.want)
		}
	}
	func() {
		defer func() {
			if recover() != invariantPanic {
				t.Error("a failing reader must panic with the invariant")
			}
		}()
		newCode(&reader{})
	}()
	seen := map[string]bool{}
	for range 50 {
		c := NewCode()
		if err := CheckCode(c); err != nil {
			t.Fatalf("NewCode = %q: %v", c, err)
		}
		seen[c] = true
	}
	if len(seen) < 45 {
		t.Fatalf("only %d distinct codes in 50", len(seen))
	}
}

func TestCheckCode(t *testing.T) {
	for _, c := range []struct {
		s  string
		ok bool
	}{{"012345", true}, {"999999", true}, {"12345", false}, {"1234567", false}, {"12345a", false},
		{"12345/", false}, {"12345:", false}, {"١٢٣٤٥٦", false}, {"", false}} {
		if err := CheckCode(c.s); (err == nil) != c.ok {
			t.Errorf("CheckCode(%q) = %v", c.s, err)
		}
	}
}

func TestCodeHash(t *testing.T) {
	id := [IDSize]byte{1}
	a, b := CodeHash(id, "123456"), CodeHash(id, "123457")
	if a == b {
		t.Fatal("different codes hash alike")
	}
	if a != CodeHash(id, "123456") {
		t.Fatal("not deterministic")
	}
	if a == CodeHash([IDSize]byte{2}, "123456") {
		t.Fatal("the id must enter the hash")
	}
	want := crypto.Hash(crypto.Label("mail-code"), id[:], []byte("123456"))
	if a != want {
		t.Fatal("hash differs from the spec")
	}
}

func TestErrorString(t *testing.T) {
	if ErrCode.Error() != string(ErrCode) {
		t.Fatal("Error")
	}
}
