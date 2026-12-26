package linkkey

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/mailconfirm"
)

func base(mode int) Base {
	return Base{ID: [IDSize]byte{0xfe}, Key: bytes.Repeat([]byte{3}, KeySize), Password: mode%2 == 0, Email: mode > ModePassword}
}

func TestNew(t *testing.T) {
	seen := map[[IDSize]byte]bool{}
	for _, c := range []struct{ password, email, address string }{{"", "", ""}, {"pw", "Jo@Mail.Example.ORG", "Jo@mail.example.org"}} {
		b, address, err := New(c.password, c.email)
		if err != nil || address != c.address || b.Password != (c.password != "") || b.Email != (c.email != "") {
			t.Fatalf("%+v %q %v", b, address, err)
		}
		if len(b.Key) != KeySize || bytes.Equal(b.Key, make([]byte, KeySize)) || b.ID == ([IDSize]byte{}) || seen[b.ID] {
			t.Fatal("id or key not random")
		}
		seen[b.ID] = true
	}
	if _, _, err := New("", "not an address"); !errors.Is(err, mailconfirm.ErrAddress) {
		t.Fatal(err)
	}
}

// TestFragment: both lengths and all modes survive the round trip; every other string is refused (SL-5, RL-5).
func TestFragment(t *testing.T) {
	for _, tail := range [][]byte{{}, bytes.Repeat([]byte{7}, 32)} {
		for mode := ModePlain; mode <= ModeEmailPassword; mode++ {
			b := base(mode)
			f := b.Fragment(tail)
			raw, err := base64.RawURLEncoding.DecodeString(f)
			if err != nil || !bytes.Equal(raw, bytes.Join([][]byte{{byte(mode)}, b.ID[:], b.Key, tail}, nil)) {
				t.Fatalf("mode %d: %x %v", mode, raw, err)
			}
			got, rest, ok := Parse(f, len(tail))
			if !ok || got.ID != b.ID || !bytes.Equal(got.Key, b.Key) || got.Password != b.Password || got.Email != b.Email ||
				!bytes.Equal(rest, tail) {
				t.Fatalf("mode %d: %+v %x %v", mode, got, rest, ok)
			}
		}
		good := base(ModePlain).Fragment(tail)
		n := len(good)
		raw, _ := base64.RawURLEncoding.DecodeString(good)
		withMode := func(m byte) string {
			return base64.RawURLEncoding.EncodeToString(append([]byte{m}, raw[1:]...))
		}
		for name, s := range map[string]string{
			"empty": "", "short": good[:n-1], "long": good + "A", "padding": good[:n-1] + "=",
			"invalid character": "!" + good[1:], "standard alphabet": "+" + good[1:],
			// Go's decoder skips '\r' and '\n' even in strict mode (OI-175).
			"line breaks":         good[:n-4] + "\r\n" + good[n-4:n-2],
			"carriage returns":    good[:n-8] + "\r\r\r\r" + good[n-8:n-4],
			"line break appended": good + "\n",
			"mode 0":              withMode(0), "mode 5": withMode(5),
		} {
			if b, rest, ok := Parse(s, len(tail)); ok || b.Key != nil || rest != nil {
				t.Errorf("%s accepted", name)
			}
		}
	}
	// 49 bytes leave four unused bits in the last character ('w': none of them set, 'x': one).
	f, last := strings.CutSuffix(base(ModePlain).Fragment(nil), "w")
	if _, _, ok := Parse(f+"x", 0); !last || ok {
		t.Fatal("trailing bits accepted", last)
	}
}

// TestDerive compares the schedule with one built from the primitives (08 §3, 18 §4, MC-2).
func TestDerive(t *testing.T) {
	for _, kind := range []Kind{Share, Request} {
		for mode := ModePlain; mode <= ModeEmailPassword; mode++ {
			b, password, ikm := base(mode), "", bytes.Clone(base(mode).Key)
			if b.Password {
				password = "Cafe\u0301"
				p, err := crypto.PBKDF2([]byte("Caf\u00e9"), append([]byte("symbolon/v1/"+string(kind)+"-password"), b.ID[:]...), 600_000, 32)
				if err != nil {
					t.Fatal(err)
				}
				ikm = append(ikm, p...)
			}
			want, err := crypto.HKDF(ikm, b.ID[:], append([]byte("symbolon/v1/"+string(kind)+"-key"), byte(mode)), 96)
			if err != nil {
				t.Fatal(err)
			}
			k, ok := kind.Derive(b, password)
			if !ok || !bytes.Equal(bytes.Join([][]byte{k.Enc, k.Access, k.Mail}, nil), want) {
				t.Fatalf("%s mode %d", kind, mode)
			}
			if kind.Verifier(k.Access) != crypto.Hash([]byte("symbolon/v1/"+string(kind)+"-access"), k.Access) {
				t.Fatal("verifier")
			}
		}
	}
}

func TestPassword(t *testing.T) {
	long := strings.Repeat("p", MaxPassword)
	for _, c := range []struct {
		mode     int
		password string
		ok       bool
	}{
		{ModePlain, "x", false}, {ModePassword, "", false}, {ModePassword, "\xff", false}, {ModePassword, long + "p", false},
		{ModePassword, long, true},
	} {
		if k, ok := Share.Derive(base(c.mode), c.password); ok != c.ok || (k.Enc != nil) != c.ok {
			t.Errorf("mode %d, %d bytes: %v", c.mode, len(c.password), ok)
		}
	}
}

func TestPad(t *testing.T) {
	// n = 232: exactly 24 more bytes are missing, but 24 pad bytes take a two-byte header; the next multiple needs a
	// three-byte header.
	for _, tc := range []struct{ n, k int }{{232, 278}, {233, 23}, {256, 0}, {200, 55}} {
		if p := Pad(tc.n); len(p) != tc.k || !IsPad(p) {
			t.Fatalf("Pad(%d) = %d bytes, want %d", tc.n, len(p), tc.k)
		}
	}
	for k, want := range map[int]int{0: 1, 23: 1, 24: 2, 255: 2, 256: 3} {
		if got := byteStringHeader(k); got != want {
			t.Fatalf("header(%d) = %d", k, got)
		}
	}
	if IsPad([]byte{0, 0, 1}) {
		t.Fatal("pad with a set byte accepted")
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
