package testvectors

import (
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// gf is an independent table-based GF(2^8) (generator 0x03, polynomial 0x11b), so that the generator cross-checks
// the constant-time arithmetic of package crypto.
type gf struct{ exp, log [256]byte }

func newGF() *gf {
	var g gf
	x := byte(1)
	for i := range 255 {
		g.exp[i] = x
		g.log[x] = byte(i)
		// x *= 3: x ^ (x << 1), reduced
		hi := x & 0x80
		y := x << 1
		if hi != 0 {
			y ^= 0x1b
		}
		x ^= y
	}
	return &g
}

func (g *gf) mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return g.exp[(int(g.log[a])+int(g.log[b]))%255]
}

// shares evaluates the polynomials of 12 EA-9 with coefficients c[j*(k-1)+i-1] at x = 1…n.
func (g *gf) shares(secret []byte, k, n int, c []byte) [][]byte {
	out := make([][]byte, n)
	for i := range n {
		x := byte(i + 1)
		y := make([]byte, len(secret))
		for j := range secret {
			v, p := secret[j], byte(1)
			for d := 1; d < k; d++ {
				p = g.mul(p, x)
				v ^= g.mul(c[j*(k-1)+d-1], p)
			}
			y[j] = v
		}
		out[i] = y
	}
	return out
}

func genShamir() (*File, error) {
	f := &File{Construction: "shamir", Spec: "12 §3 (EA-9, EA-10)",
		Notes: "GF(2^8) with x^8+x^4+x^3+x+1; byte j of the secret is the constant term of a polynomial whose " +
			"coefficient of x^i is coeffs[j*(k-1)+i-1]; share x (1…n) holds every polynomial at x. op = split " +
			"(the shares for the given coefficients) or combine (shares named by index list 'use' give the secret)."}
	g := newGF()
	cases := []struct {
		name   string
		secret []byte
		k, n   int
	}{
		{"2 of 3, 32 bytes", seq(0x10, 32), 2, 3},
		{"3 of 5, 32 bytes", seq(0xa0, 32), 3, 5},
		{"2 of 2, 1 byte", []byte{0xff}, 2, 2},
		{"16 of 16, 32 bytes", seq(0x00, 32), 16, 16},
	}
	for ci, c := range cases {
		coeffs := seq(byte(0x31+ci*7), (c.k-1)*len(c.secret))
		sh := g.shares(c.secret, c.k, c.n, coeffs)
		out := map[string]string{}
		var hexes []string
		for i, y := range sh {
			out[fmt.Sprintf("share_%d", i+1)] = h(y)
			hexes = append(hexes, h(y))
		}
		f.Vectors = append(f.Vectors, Vector{Name: "split " + c.name, Valid: true, Output: out,
			Input: map[string]string{"op": "split", "secret": h(c.secret), "k": fmt.Sprint(c.k), "n": fmt.Sprint(c.n),
				"coeffs": h(coeffs)}})
		// combine from the last k shares (and, for k < n, the first k)
		subsets := [][]int{}
		last := make([]int, 0, c.k)
		for i := c.n - c.k; i < c.n; i++ {
			last = append(last, i)
		}
		subsets = append(subsets, last)
		if c.k < c.n {
			first := make([]int, 0, c.k)
			for i := range c.k {
				first = append(first, i)
			}
			subsets = append(subsets, first)
		}
		for _, sub := range subsets {
			in := map[string]string{"op": "combine"}
			var use []string
			parts := make([]crypto.Share, 0, len(sub))
			for _, i := range sub {
				use = append(use, fmt.Sprint(i+1))
				in[fmt.Sprintf("share_%d", i+1)] = hexes[i]
				parts = append(parts, crypto.Share{X: byte(i + 1), Y: sh[i]}) //nolint:gosec // G115: at most 255 shares
			}
			in["use"] = strings.Join(use, ",")
			got, err := crypto.CombineShares(parts)
			if err != nil {
				return nil, err
			}
			if h(got) != h(c.secret) {
				return nil, fmt.Errorf("shamir %s: crypto.CombineShares disagrees with the generator", c.name)
			}
			f.Vectors = append(f.Vectors, Vector{Name: "combine " + c.name + " from " + in["use"], Valid: true,
				Input: in, Output: map[string]string{"secret": h(c.secret)}})
		}
	}
	bad := []struct {
		name string
		in   map[string]string
	}{
		{"combine one share", map[string]string{"op": "combine", "use": "1", "share_1": h(seq(1, 32))}},
		{"combine duplicate index", map[string]string{"op": "combine", "use": "1,1", "share_1": h(seq(1, 32))}},
		{"combine index zero", map[string]string{"op": "combine", "use": "0,1", "share_0": h(seq(1, 32)), "share_1": h(seq(2, 32))}},
		{"combine unequal lengths", map[string]string{"op": "combine", "use": "1,2", "share_1": h(seq(1, 32)), "share_2": h(seq(2, 31))}},
	}
	for _, b := range bad {
		var parts []crypto.Share
		for _, u := range strings.Split(b.in["use"], ",") {
			var x int
			_, _ = fmt.Sscan(u, &x)
			parts = append(parts, crypto.Share{X: byte(x), Y: hexMust(b.in["share_"+u])}) //nolint:gosec // G115: indices of the committed vectors are 1…255
		}
		_, err := crypto.CombineShares(parts)
		v, nerr := negative(b.name, b.in, err)
		if nerr != nil {
			return nil, nerr
		}
		v.Rule = "EA-10"
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}
