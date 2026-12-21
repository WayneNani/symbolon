package crypto

// Shamir secret sharing over GF(2^8) (spec 12 §3, EA-9, EA-10).
//
// The field is GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1. Every byte of the secret is the constant
// term of its own random polynomial of degree k − 1; the share with index x holds the value of every polynomial at
// x. The arithmetic uses no table lookups and no branches that depend on secret bytes.

// Shamir limits.
const (
	// MinShamirThreshold is the smallest threshold: one share alone must never reveal the secret (review H3).
	MinShamirThreshold = 2
	// MaxShamirShares is the largest number of shares (indices 1…255).
	MaxShamirShares = 255
	// MaxShamirSecret is the largest secret Split accepts.
	MaxShamirSecret = 64
)

// Share is one Shamir share: its index (1…255) and one byte per byte of the secret.
type Share struct {
	X byte
	Y Secret
}

// gfMul multiplies a and b in GF(2^8) in constant time.
func gfMul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= -(b & 1) & a
		hi := -(a >> 7)
		a = a<<1 ^ 0x1b&hi
		b >>= 1
	}
	return p
}

// gfInv returns a^254, the inverse of a non-zero a (0 for 0), in constant time.
func gfInv(a byte) byte {
	r := byte(1)
	s := a
	for range 7 {
		s = gfMul(s, s)
		r = gfMul(r, s)
	}
	return r
}

// SplitSecret splits secret into n shares with indices 1…n, any k of which reconstruct it (EA-9). The polynomial
// coefficients come from the operating-system CSPRNG.
func SplitSecret(secret Secret, k, n int) ([]Share, error) {
	if err := checkSplit(secret, k, n); err != nil {
		return nil, err
	}
	var shares []Share
	// MH-1: the coefficients are as secret as the secret; they and the shares are allocated inside Erase.
	Erase(func() { shares = split(secret, k, n, randomBytes((k-1)*len(secret))) })
	return shares, nil
}

// checkSplit validates the arguments of SplitSecret.
func checkSplit(secret Secret, k, n int) error {
	if len(secret) == 0 {
		return ErrKeySize
	}
	if len(secret) > MaxShamirSecret {
		return ErrKeySize
	}
	if k < MinShamirThreshold {
		return ErrMalformed
	}
	if n < k {
		return ErrMalformed
	}
	if n > MaxShamirShares {
		return ErrMalformed
	}
	return nil
}

// split evaluates, for every byte j of the secret, the polynomial secret[j] + c_1 x + … + c_{k−1} x^{k−1} with
// c_i = coeffs[j*(k−1) + i − 1] at x = 1…n (Horner's rule).
func split(secret Secret, k, n int, coeffs []byte) []Share {
	shares := make([]Share, n)
	for i := range shares {
		x := byte(i + 1)
		y := make(Secret, len(secret))
		for j := range secret {
			c := coeffs[j*(k-1) : (j+1)*(k-1)]
			var v byte
			for d := len(c) - 1; d >= 0; d-- {
				v = gfMul(v, x) ^ c[d]
			}
			y[j] = gfMul(v, x) ^ secret[j] //nolint:gosec // G602: y and secret have the same length
		}
		shares[i] = Share{X: x, Y: y}
	}
	return shares
}

// CombineShares reconstructs the secret from shares by Lagrange interpolation at 0 (EA-10). It needs at least
// MinShamirThreshold shares with distinct, non-zero indices (so at most MaxShamirShares) and equal lengths; it uses every share it is given,
// so the caller passes exactly the threshold. Shamir has no integrity: a wrong share yields a wrong secret, which
// the caller detects by a commitment (spec 12 EA-24).
func CombineShares(shares []Share) (Secret, error) {
	if err := checkShares(shares); err != nil {
		return nil, err
	}
	var out Secret
	Erase(func() { out = combine(shares) }) // MH-1
	return out, nil
}

// combine is the interpolation of CombineShares for checked shares.
func combine(shares []Share) Secret {
	out := make(Secret, len(shares[0].Y))
	for i, si := range shares {
		// basis polynomial at 0: prod_{m≠i} x_m / (x_m − x_i); subtraction is XOR in GF(2^8)
		num, den := byte(1), byte(1)
		for m, sm := range shares {
			if m == i {
				continue
			}
			num = gfMul(num, sm.X)
			den = gfMul(den, sm.X^si.X)
		}
		l := gfMul(num, gfInv(den))
		for j := range out {
			out[j] ^= gfMul(l, si.Y[j])
		}
	}
	return out
}

// checkShares validates the input of CombineShares.
func checkShares(shares []Share) error {
	if len(shares) < MinShamirThreshold {
		return ErrMalformed
	}
	// More than MaxShamirShares shares always repeat an index or use 0 (pigeonhole), which the loop rejects.
	size := len(shares[0].Y)
	if size == 0 {
		return ErrKeySize
	}
	if size > MaxShamirSecret {
		return ErrKeySize
	}
	var seen [256]bool
	for _, s := range shares {
		if len(s.Y) != size {
			return ErrMalformed
		}
		if s.X == 0 {
			return ErrMalformed
		}
		if seen[s.X] {
			return ErrMalformed
		}
		seen[s.X] = true
	}
	return nil
}
