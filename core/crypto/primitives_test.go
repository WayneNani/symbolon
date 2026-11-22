package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLabel(t *testing.T) {
	if got := string(Label("caead")); got != "symbolon/v1/caead" {
		t.Fatalf("Label = %q", got)
	}
}

func TestHash(t *testing.T) {
	want := sha256.Sum256([]byte("abcdef"))
	if got := Hash([]byte("ab"), nil, []byte("cdef")); got != want {
		t.Fatalf("Hash = %x", got)
	}
}

func TestHKDF(t *testing.T) {
	// RFC 5869 test case 1.
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := unhex(t, "000102030405060708090a0b0c")
	info := unhex(t, "f0f1f2f3f4f5f6f7f8f9")
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	tests := []struct {
		name   string
		length int
		err    error
	}{
		{"rfc5869", 42, nil},
		{"max", maxHKDF, nil},
		{"zero", 0, ErrLength},
		{"negative", -1, ErrLength},
		{"too long", maxHKDF + 1, ErrLength},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			okm, err := HKDF(ikm, salt, info, tc.length)
			wantErr(t, err, tc.err)
			if err != nil {
				return
			}
			if len(okm) != tc.length {
				t.Fatalf("len = %d", len(okm))
			}
			if tc.length == 42 {
				if hex.EncodeToString(okm) != want {
					t.Fatalf("okm = %x", []byte(okm))
				}
			}
		})
	}
}

func TestCheckLabel(t *testing.T) {
	tests := []struct {
		label string
		err   error
	}{
		{"item", nil},
		{strings.Repeat("x", MaxLabel), nil},
		{"", ErrLabel},
		{strings.Repeat("x", MaxLabel+1), ErrLabel},
	}
	for _, tc := range tests {
		wantErr(t, checkLabel(tc.label), tc.err)
	}
}

func TestAppendLen16(t *testing.T) {
	got := appendLen16([]byte{9}, strings.Repeat("a", 0x102))
	if !bytes.Equal(got[:3], []byte{9, 0x01, 0x02}) {
		t.Fatalf("prefix = %x", got[:3])
	}
	if len(got) != 3+0x102 {
		t.Fatalf("len = %d", len(got))
	}
}

func TestMust(t *testing.T) {
	if got := must(7, nil); got != 7 {
		t.Fatalf("must = %d", got)
	}
	if v := catchPanic(func() { must(0, errors.New("boom")) }); v != invariantPanic {
		t.Fatalf("panic = %v", v)
	}
}

func TestErrorString(t *testing.T) {
	if ErrAuth.Error() != "crypto: authentication failed" {
		t.Fatal(ErrAuth.Error())
	}
}

func TestSecretIsRedacted(t *testing.T) {
	s := Secret("hunter2-very-secret")
	type holder struct {
		S Secret
	}
	outs := []string{
		s.String(), s.GoString(),
		fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x %X %d", s, s, s, s, s, s, s, s),
		fmt.Sprintf("%v %+v %#v", holder{s}, &holder{s}, holder{s}),
	}
	for _, o := range outs {
		if strings.Contains(o, "hunter2") {
			t.Fatalf("secret leaked: %s", o)
		}
		if strings.Contains(o, hex.EncodeToString([]byte("hunter2"))) {
			t.Fatalf("secret leaked as hex: %s", o)
		}
		if !strings.Contains(o, Redacted) {
			t.Fatalf("no redaction marker: %s", o)
		}
	}
	s.Wipe()
	if !bytes.Equal(s, make([]byte, len(s))) {
		t.Fatal("Wipe did not clear")
	}
}

func TestCloneIsIndependent(t *testing.T) {
	a := []byte{1, 2}
	c := clone(a)
	a[0] = 9
	if c[0] != 1 {
		t.Fatal("clone shares memory")
	}
}

func TestRandomBytes(t *testing.T) {
	a, b := randomBytes(32), randomBytes(32)
	if bytes.Equal(a, b) {
		t.Fatal("randomBytes repeated")
	}
}
