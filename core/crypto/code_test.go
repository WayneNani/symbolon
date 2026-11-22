package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestCodeRoundTrip(t *testing.T) {
	for range 50 {
		c := GenerateCode()
		if c[0]&codeTopMask != 0 {
			t.Fatal("top bits set")
		}
		s, err := FormatCode(c)
		if err != nil {
			t.Fatal(err)
		}
		if len(s) != CodeTextLen+6 {
			t.Fatalf("len(%q) = %d", s, len(s))
		}
		got, err := ParseCode(s)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, c) {
			t.Fatal("round trip mismatch")
		}
	}
}

func TestFormatCode(t *testing.T) {
	zero := make([]byte, CodeSize)
	max := bytes.Repeat([]byte{0xff}, CodeSize)
	max[0] = 0x03
	tests := []struct {
		name string
		code []byte
		err  error
	}{
		{"zero", zero, nil},
		{"max", max, nil},
		{"short", zero[:16], ErrKeySize},
		{"long", append(bytes.Clone(zero), 0), ErrKeySize},
		{"top bit set", append([]byte{0x80}, zero[1:]...), ErrKeySize},
		{"lowest top bit set", append([]byte{0x04}, zero[1:]...), ErrKeySize},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := FormatCode(tc.code)
			wantErr(t, err, tc.err)
			if err != nil {
				return
			}
			parts := strings.Split(s, "-")
			if len(parts) != 7 {
				t.Fatalf("groups: %q", s)
			}
			for _, p := range parts {
				if len(p) != 4 {
					t.Fatalf("group %q", p)
				}
			}
		})
	}
}

func TestParseCode(t *testing.T) {
	code := unhex(t, "0123456789abcdef0123456789abcdef01")
	code[0] &= 0x03
	text, err := FormatCode(code)
	if err != nil {
		t.Fatal(err)
	}
	bare := strings.ReplaceAll(text, "-", "")
	// Replace one character by a different valid one: the checksum catches it.
	typo := []byte(bare)
	if typo[5] == 'Z' {
		typo[5] = 'Y'
	} else {
		typo[5] = 'Z'
	}
	// Change only the checksum characters.
	badCheck := []byte(bare)
	if badCheck[27] == '0' {
		badCheck[27] = '1'
	} else {
		badCheck[27] = '0'
	}
	tests := []struct {
		name string
		in   string
		err  error
	}{
		{"formatted", text, nil},
		{"bare", bare, nil},
		{"lowercase", strings.ToLower(text), nil},
		{"spaces", strings.ReplaceAll(text, "-", " "), nil},
		{"mixed separators", " " + strings.ReplaceAll(text, "-", " - ") + " ", nil},
		{"typo", string(typo), ErrCodeChecksum},
		{"bad checksum", string(badCheck), ErrCodeChecksum},
		{"too short", bare[:27], ErrCodeFormat},
		{"too long", bare + "0", ErrCodeFormat},
		{"empty", "", ErrCodeFormat},
		{"invalid letter U", "U" + bare[1:], ErrCodeFormat},
		{"invalid symbol", bare[:10] + "*" + bare[11:], ErrCodeFormat},
		{"tab", bare[:10] + "\t" + bare[10:], ErrCodeFormat},
		{"underscore", bare[:10] + "_" + bare[10:], ErrCodeFormat},
		{"non-ascii", bare[:10] + "é" + bare[10:], ErrCodeFormat},
		{"input too long", strings.Repeat("-", 40) + bare, ErrCodeFormat},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseCode(tc.in)
			wantErr(t, err, tc.err)
			if err != nil {
				return
			}
			if !bytes.Equal(got, code) {
				t.Fatalf("code = %x", []byte(got))
			}
		})
	}
}

func TestParseCodeAliases(t *testing.T) {
	// O→0 and I/L→1: a code whose text contains 0 and 1 parses with the aliases.
	for range 200 {
		c := GenerateCode()
		s, err := FormatCode(c)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.ContainsAny(s, "01") {
			continue
		}
		for _, alias := range []*strings.Replacer{
			strings.NewReplacer("0", "O", "1", "I"),
			strings.NewReplacer("0", "o", "1", "l"),
			strings.NewReplacer("1", "L"),
			strings.NewReplacer("1", "i"),
		} {
			got, err := ParseCode(alias.Replace(s))
			if err != nil {
				t.Fatalf("%q: %v", alias.Replace(s), err)
			}
			if !bytes.Equal(got, c) {
				t.Fatal("alias changed the code")
			}
		}
		return
	}
	t.Fatal("no code with 0 or 1 found")
}

func TestCodeKnownAnswer(t *testing.T) {
	// All-zero code: 130 zero bits, then the checksum of 17 zero bytes.
	zero := make([]byte, CodeSize)
	s, err := FormatCode(zero)
	if err != nil {
		t.Fatal(err)
	}
	h := Hash(Label("code-check"), zero)
	check := int(h[0])<<2 | int(h[1]>>6)
	want := "0000-0000-0000-0000-0000-0000-" + "00" + string(crockford[check>>5]) + string(crockford[check&31])
	if s != want {
		t.Fatalf("got %s want %s", s, want)
	}
}
