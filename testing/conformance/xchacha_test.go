package conformance

// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, RFC 8439) written from the RFCs for the CAEAD vectors, because the
// standard library has no exported ChaCha20-Poly1305. Slow and simple: Poly1305 uses math/big.

import (
	"crypto/subtle"
	"encoding/binary"
	"math/big"
	"math/bits"
)

func quarter(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func rounds(s *[16]uint32) {
	for range 10 {
		quarter(s, 0, 4, 8, 12)
		quarter(s, 1, 5, 9, 13)
		quarter(s, 2, 6, 10, 14)
		quarter(s, 3, 7, 11, 15)
		quarter(s, 0, 5, 10, 15)
		quarter(s, 1, 6, 11, 12)
		quarter(s, 2, 7, 8, 13)
		quarter(s, 3, 4, 9, 14)
	}
}

// initial returns the ChaCha20 state for a 32-byte key and the 16 bytes after the constants (counter and nonce, or
// the HChaCha20 input).
func initial(key, tail []byte) [16]uint32 {
	s := [16]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}
	for i := range 8 {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range 4 {
		s[12+i] = binary.LittleEndian.Uint32(tail[4*i:])
	}
	return s
}

// block returns the ChaCha20 block of key, counter and a 12-byte nonce (RFC 8439 §2.3).
func block(key []byte, counter uint32, nonce []byte) []byte {
	tail := binary.LittleEndian.AppendUint32(nil, counter)
	s := initial(key, append(tail, nonce...))
	w := s
	rounds(&w)
	out := make([]byte, 64)
	for i := range 16 {
		binary.LittleEndian.PutUint32(out[4*i:], w[i]+s[i])
	}
	return out
}

// hchacha returns HChaCha20(key, nonce16) (draft-irtf-cfrg-xchacha §2.2).
func hchacha(key, nonce []byte) []byte {
	s := initial(key, nonce)
	rounds(&s)
	out := make([]byte, 0, 32)
	for _, i := range []int{0, 1, 2, 3, 12, 13, 14, 15} {
		out = binary.LittleEndian.AppendUint32(out, s[i])
	}
	return out
}

func xorStream(key, nonce []byte, counter uint32, in []byte) []byte {
	out := make([]byte, len(in))
	for i := 0; i < len(in); i += 64 {
		ks := block(key, counter, nonce)
		counter++
		for j := i; j < len(in) && j < i+64; j++ {
			out[j] = in[j] ^ ks[j-i]
		}
	}
	return out
}

func le(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

// poly1305 returns the tag of msg under a 32-byte one-time key (RFC 8439 §2.5).
func poly1305(key, msg []byte) []byte {
	clamp := le([]byte{0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f})
	r := new(big.Int).And(le(key[:16]), clamp)
	s := le(key[16:32])
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		end := min(i+16, len(msg))
		n := le(append(append([]byte{}, msg[i:end]...), 1))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	b := acc.Bytes() // big endian
	out := make([]byte, 16)
	for i := 0; i < 16 && i < len(b); i++ {
		out[i] = b[len(b)-1-i]
	}
	return out
}

func pad16(b []byte) []byte { return append(b, make([]byte, (16-len(b)%16)%16)...) }

func macData(ad, ct []byte) []byte {
	m := pad16(append([]byte{}, ad...))
	m = pad16(append(m, ct...))
	m = binary.LittleEndian.AppendUint64(m, uint64(len(ad)))
	return binary.LittleEndian.AppendUint64(m, uint64(len(ct)))
}

// xSeal returns XChaCha20-Poly1305 ciphertext ‖ tag.
func xSeal(key, nonce24, pt, ad []byte) []byte {
	sub := hchacha(key, nonce24[:16])
	n := append(make([]byte, 4), nonce24[16:24]...)
	ct := xorStream(sub, n, 1, pt)
	return append(ct, poly1305(block(sub, 0, n)[:32], macData(ad, ct))...)
}

// xOpen reverses xSeal; ok is false if the tag does not verify.
func xOpen(key, nonce24, sealed, ad []byte) ([]byte, bool) {
	if len(sealed) < 16 {
		return nil, false
	}
	sub := hchacha(key, nonce24[:16])
	n := append(make([]byte, 4), nonce24[16:24]...)
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	if subtle.ConstantTimeCompare(poly1305(block(sub, 0, n)[:32], macData(ad, ct)), tag) != 1 {
		return nil, false
	}
	return xorStream(sub, n, 1, ct), true
}
