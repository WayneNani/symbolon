package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// refMul is a textbook GF(2^8) multiplication with branches, used only to check gfMul.
func refMul(a, b byte) byte {
	var p byte
	for b != 0 {
		if b&1 == 1 {
			p ^= a
		}
		carry := a&0x80 != 0
		a <<= 1
		if carry {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func TestGFArithmetic(t *testing.T) {
	for a := range 256 {
		for b := range 256 {
			if got, want := gfMul(byte(a), byte(b)), refMul(byte(a), byte(b)); got != want {
				t.Fatalf("gfMul(%#x, %#x) = %#x, want %#x", a, b, got, want)
			}
		}
	}
	if gfInv(0) != 0 {
		t.Fatal("gfInv(0) != 0")
	}
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("gfInv(%#x) is not the inverse", a)
		}
	}
}

// subsets calls f with every k-subset of 0…n-1.
func subsets(n, k int, f func([]int)) {
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			f(cur)
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
}

func TestSplitCombine(t *testing.T) {
	secret := Secret(bytes.Repeat([]byte{0x5a, 0xc3, 0x00, 0xff}, 8))
	for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 5}, {4, 7}, {5, 5}} {
		k, n := kn[0], kn[1]
		shares, err := SplitSecret(secret, k, n)
		if err != nil {
			t.Fatal(err)
		}
		if len(shares) != n {
			t.Fatalf("%d shares, want %d", len(shares), n)
		}
		for i, s := range shares {
			if s.X != byte(i+1) {
				t.Fatalf("share %d has index %d", i, s.X)
			}
		}
		subsets(n, k, func(idx []int) {
			var parts []Share
			for _, i := range idx {
				parts = append(parts, shares[i])
			}
			got, err := CombineShares(parts)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatalf("k=%d n=%d subset %v: wrong secret", k, n, idx)
			}
		})
		// k-1 shares interpolate to something else (with overwhelming probability for random coefficients)
		if k > 2 {
			got, err := CombineShares(shares[:k-1])
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(got, secret) {
				t.Fatalf("k=%d: k-1 shares gave the secret", k)
			}
		}
	}
	// a maximal split
	shares, err := SplitSecret(Secret{1}, MaxShamirShares, MaxShamirShares)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CombineShares(shares)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, Secret{1}) {
		t.Fatal("255 of 255 failed")
	}
}

// TestShamirPerfectSecrecy checks EA-10 exhaustively for one byte and k = 2: every value of one share is
// compatible with every secret (exactly one coefficient maps each secret to it).
func TestShamirPerfectSecrecy(t *testing.T) {
	for _, x := range []int{1, 2, 3, 7, 16} {
		for y := range 4 {
			for s := range 256 {
				n := 0
				for c := range 256 {
					sh := split(Secret{byte(s)}, 2, x, []byte{byte(c)})
					if sh[x-1].Y[0] == byte(y) {
						n++
					}
				}
				if n != 1 {
					t.Fatalf("x=%d y=%d s=%d: %d coefficients", x, y, s, n)
				}
			}
		}
	}
}

func TestSplitSecretErrors(t *testing.T) {
	cases := []struct {
		name   string
		secret Secret
		k, n   int
		want   error
	}{
		{"empty secret", nil, 2, 3, ErrKeySize},
		{"secret too long", make(Secret, MaxShamirSecret+1), 2, 3, ErrKeySize},
		{"k = 1", Secret{1}, 1, 3, ErrMalformed},
		{"n < k", Secret{1}, 3, 2, ErrMalformed},
		{"n too large", Secret{1}, 2, MaxShamirShares + 1, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := SplitSecret(c.secret, c.k, c.n); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	// boundaries that are accepted
	for _, c := range []struct {
		secret Secret
		k, n   int
	}{{make(Secret, MaxShamirSecret), 2, 2}, {Secret{1}, 2, MaxShamirShares}} {
		if _, err := SplitSecret(c.secret, c.k, c.n); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCombineSharesErrors(t *testing.T) {
	y := func(n int) Secret { return make(Secret, n) }
	many := make([]Share, MaxShamirShares+1)
	for i := range many {
		many[i] = Share{X: byte(i), Y: y(1)}
	}
	cases := []struct {
		name   string
		shares []Share
		want   error
	}{
		{"none", nil, ErrMalformed},
		{"one", []Share{{1, y(1)}}, ErrMalformed},
		{"too many", many, ErrMalformed},
		{"empty", []Share{{1, y(0)}, {2, y(0)}}, ErrKeySize},
		{"too long", []Share{{1, y(MaxShamirSecret + 1)}, {2, y(MaxShamirSecret + 1)}}, ErrKeySize},
		{"unequal", []Share{{1, y(2)}, {2, y(1)}}, ErrMalformed},
		{"longer", []Share{{1, y(1)}, {2, y(2)}}, ErrMalformed},
		{"index zero", []Share{{1, y(1)}, {0, y(1)}}, ErrMalformed},
		{"duplicate", []Share{{3, y(1)}, {3, y(1)}}, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := CombineShares(c.shares); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	if _, err := CombineShares([]Share{{1, y(MaxShamirSecret)}, {2, y(MaxShamirSecret)}}); err != nil {
		t.Fatal(err)
	}
}
