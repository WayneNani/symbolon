package items

import (
	"bytes"
	"errors"
	"testing"
)

func TestPadSizeClasses(t *testing.T) { // IT-2
	for _, tc := range []struct{ in, want int }{
		{0, 256}, {255, 256}, {256, 1024}, {1023, 1024}, {1024, 4096}, {4095, 4096}, {4096, 16384},
		{16383, 16384}, {16384, 32768}, {32767, 32768}, {100000, 114688}, {MaxPlain, MaxPadded},
	} {
		x := bytes.Repeat([]byte{0x80}, tc.in) // data ending in 0x80 and zeros must survive
		p, err := Pad(x)
		if err != nil {
			t.Fatalf("Pad(%d): %v", tc.in, err)
		}
		if len(p) != tc.want {
			t.Fatalf("Pad(%d) = %d bytes, want %d", tc.in, len(p), tc.want)
		}
		u, err := Unpad(p)
		if err != nil || !bytes.Equal(u, x) {
			t.Fatalf("Unpad(Pad(%d)) = %d bytes, %v", tc.in, len(u), err)
		}
	}
	z := []byte{1, 0, 0}
	p, _ := Pad(z)
	if u, _ := Unpad(p); !bytes.Equal(u, z) {
		t.Fatal("trailing zeros of the data were stripped")
	}
}

func TestPadNegative(t *testing.T) { // IT-2
	if _, err := Pad(make([]byte, MaxPlain+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized plain: %v", err)
	}
	marker := func(n, at int) []byte { b := make([]byte, n); b[at] = 0x80; return b }
	other := make([]byte, 256)
	other[10] = 0x01
	for name, p := range map[string][]byte{
		"IT-2/not-a-class":      marker(300, 0),
		"IT-2/too-large":        marker(MaxPadded+padStep, 0),
		"IT-2/all-zero":         make([]byte, 256),
		"IT-2/no-marker":        other,
		"IT-2/empty":            {},
		"IT-2/marker-not-last":  append(marker(255, 0)[:255], 0x01),
		"IT-2/odd-multiple-16k": marker(padStep+256, 0),
		"IT-2/non-multiple-big": marker(3*padStep+1, 0),
	} {
		if _, err := Unpad(p); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClassPredicates(t *testing.T) {
	for n, want := range map[int]bool{
		0: false, 256: true, 512: false, 1024: true, 4096: true, 16384: true, 16385: false, 32768: true,
		MaxPadded: true, MaxPadded + padStep: false,
	} {
		if isItemClass(n) != want {
			t.Errorf("isItemClass(%d) != %v", n, want)
		}
	}
	for n, want := range map[int]bool{
		2048: false, 4096: true, 5000: false, 8192: true, MaxPadded: true, 2 * MaxPadded: false,
	} {
		if isAttachmentClass(n) != want {
			t.Errorf("isAttachmentClass(%d) != %v", n, want)
		}
	}
	for n, want := range map[int]int{1: 4096, 4096: 4096, 4097: 8192, MaxPadded: MaxPadded} {
		if got := attachmentClass(n); got != want {
			t.Errorf("attachmentClass(%d) = %d, want %d", n, got, want)
		}
	}
}
