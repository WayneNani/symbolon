package text

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func TestCheckNFC(t *testing.T) { // EN-4
	for name, tc := range map[string]struct {
		s  string
		ok bool
	}{
		"empty":               {"", true},
		"ascii":               {"web-01.example.org", true},
		"precomposed":         {"Grüße", true},
		"hangul-syllable":     {"가", true},
		"cjk":                 {"漢字", true},
		"emoji":               {"\U0001F511", true},
		"decomposed":          {"Grüße", false},
		"decomposed-hangul":   {"가", false},
		"singleton-angstrom":  {"Å", false},
		"reordered-marks":     {"ạ́", false},
		"invalid-utf8":        {string([]byte{0xff}), false},
		"truncated-utf8":      {string([]byte{0xc3}), false},
		"surrogate-encoding":  {string([]byte{0xed, 0xa0, 0x80}), false},
		"valid-then-invalid":  {"ok" + string([]byte{0x80}), false},
		"nfc-but-not-nfkc-ok": {"ﬁ", true},
		"long-nfc":            {strings.Repeat("é", 10000), true},
	} {
		err := CheckNFC(tc.s)
		if tc.ok != (err == nil) {
			t.Errorf("%s: CheckNFC = %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrNotNFC) {
			t.Errorf("%s: wrong error type %v", name, err)
		}
	}
	if ErrNotNFC.Error() != string(ErrNotNFC) {
		t.Fatal("Error()")
	}
}

func FuzzCheckNFC(f *testing.F) {
	for _, s := range []string{"", "abc", "Grüße", "Å", string([]byte{0xff, 0xfe})} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		err := CheckNFC(s)
		want := utf8.ValidString(s) && norm.NFC.String(s) == s
		if want != (err == nil) {
			t.Fatalf("CheckNFC(%q) = %v, want ok=%v", s, err, want)
		}
		if err == nil {
			return
		}
		if n := norm.NFC.String(s); utf8.ValidString(s) && CheckNFC(n) != nil {
			t.Fatal("normalised text rejected")
		}
	})
}

func TestNFC(t *testing.T) { // EN-4, writers
	for name, tc := range map[string]struct {
		in, want string
		ok       bool
	}{
		"empty":       {"", "", true},
		"ascii":       {"pass word ", "pass word ", true},
		"decomposed":  {"Grüße", "Grüße", true},
		"precomposed": {"Grüße", "Grüße", true},
		"invalid":     {string([]byte{0xff}), "", false},
	} {
		got, err := NFC(tc.in)
		if tc.ok != (err == nil) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrNotNFC) {
			t.Fatalf("%s: wrong error %v", name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: NFC = %q, want %q", name, got, tc.want)
		}
		if err == nil && CheckNFC(got) != nil {
			t.Fatalf("%s: result not NFC", name)
		}
	}
}
