// Argon2 (RFC 9106) for the key derivation of imported files (spec/11 IE-7): KeePass KDBX 4 (Argon2d, Argon2id),
// Bitwarden (Argon2id) and PuTTY PPK 3 (Argon2id, Argon2i, Argon2d). golang.org/x/crypto/argon2 exports Argon2i and
// Argon2id only and takes no secret and no associated data, so this file carries its generic implementation,
// extended by the mode and the optional inputs and rewritten with single-condition decisions (docs/engineering.md).
// The test vectors of golang.org/x/crypto/argon2 and of RFC 9106 §5 are checked in argon2_test.go, and Argon2i and
// Argon2id are compared with golang.org/x/crypto/argon2 for random inputs.
//
// Derived from golang.org/x/crypto/argon2, which carries this notice:
//
// Copyright 2009 The Go Authors.
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
//   - Redistributions of source code must retain the above copyright notice, this list of conditions and the
//     following disclaimer.
//   - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
//     following disclaimer in the documentation and/or other materials provided with the distribution.
//   - Neither the name of Google LLC nor the names of its contributors may be used to endorse or promote products
//     derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
// GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package crypto

import (
	"encoding/binary"
	"sync"

	"golang.org/x/crypto/blake2b"
)

// Argon2Variant selects Argon2d, Argon2i or Argon2id (the type value y of RFC 9106).
type Argon2Variant uint32

// Argon2 variants.
const (
	Argon2d  Argon2Variant = 0
	Argon2i  Argon2Variant = 1
	Argon2id Argon2Variant = 2
)

// Argon2Version is the only supported version (0x13, RFC 9106).
const Argon2Version = 0x13

// Hard limits of Argon2 parameters taken from files (IE-7). No confirmation raises them.
const (
	MaxArgon2Memory      = 2 << 20 // KiB (2 GiB)
	MaxArgon2Iterations  = 1024
	MaxArgon2Parallelism = 64
	MinArgon2Salt        = 8
	MaxArgon2Salt        = 1024
	// MaxArgon2Input bounds the password, the secret and the associated data.
	MaxArgon2Input = 1024
	// MinArgon2Key and MaxArgon2Key bound the output length.
	MinArgon2Key = 4
	MaxArgon2Key = 1024
)

// Errors of the import key derivations.
const (
	// ErrKDFParams reports key derivation parameters that are malformed or unsupported (variant, version, a value
	// below the minimum of the algorithm).
	ErrKDFParams Error = "crypto: invalid key derivation parameters"
	// ErrKDFLimit reports key derivation parameters above a hard limit (IE-7).
	ErrKDFLimit Error = "crypto: key derivation parameters exceed a limit"
)

// Argon2Params are the parameters of one Argon2 derivation. Memory is in KiB.
type Argon2Params struct {
	Variant     Argon2Variant
	Memory      uint32
	Iterations  uint32
	Parallelism uint32
	Salt        []byte
	Secret      []byte
	AD          []byte
}

// Check validates the parameters against RFC 9106 and the hard limits (IE-7) without deriving anything.
func (p *Argon2Params) Check() error {
	if p.Variant > Argon2id {
		return ErrKDFParams
	}
	if p.Iterations < 1 {
		return ErrKDFParams
	}
	if p.Iterations > MaxArgon2Iterations {
		return ErrKDFLimit
	}
	if p.Parallelism < 1 {
		return ErrKDFParams
	}
	if p.Parallelism > MaxArgon2Parallelism {
		return ErrKDFLimit
	}
	if uint64(p.Memory) < 8*uint64(p.Parallelism) {
		return ErrKDFParams
	}
	if p.Memory > MaxArgon2Memory {
		return ErrKDFLimit
	}
	if len(p.Salt) < MinArgon2Salt {
		return ErrKDFParams
	}
	if len(p.Salt) > MaxArgon2Salt {
		return ErrKDFLimit
	}
	if len(p.Secret) > MaxArgon2Input {
		return ErrKDFLimit
	}
	if len(p.AD) > MaxArgon2Input {
		return ErrKDFLimit
	}
	return nil
}

// Argon2 derives keyLen bytes from password with the parameters p (RFC 9106, version 0x13). The parameters are
// checked before any memory is allocated.
func Argon2(p Argon2Params, password []byte, keyLen int) (Secret, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	if len(password) > MaxArgon2Input {
		return nil, ErrKDFLimit
	}
	if keyLen < MinArgon2Key {
		return nil, ErrLength
	}
	if keyLen > MaxArgon2Key {
		return nil, ErrLength
	}
	return argon2Key(&p, password, uint32(keyLen)), nil
}

const (
	argonBlockLength = 128 // 64-bit words of a 1 KiB block
	argonSyncPoints  = 4
)

type argonBlock [argonBlockLength]uint64

func argon2Key(p *Argon2Params, password []byte, keyLen uint32) Secret {
	threads := p.Parallelism
	h0 := argonInitHash(p, password, keyLen)
	memory := p.Memory / (argonSyncPoints * threads) * (argonSyncPoints * threads) // ≥ 8·p by Check
	b := argonInitBlocks(&h0, memory, threads)
	argonProcessBlocks(b, p.Iterations, memory, threads, p.Variant)
	return argonExtractKey(b, memory, threads, keyLen)
}

// argonInitHash computes H0 (RFC 9106 §3.2 step 1).
func argonInitHash(p *Argon2Params, password []byte, keyLen uint32) [blake2b.Size + 8]byte {
	var h0 [blake2b.Size + 8]byte
	b2 := must(blake2b.New512(nil))
	var params [24]byte
	binary.LittleEndian.PutUint32(params[0:4], p.Parallelism)
	binary.LittleEndian.PutUint32(params[4:8], keyLen)
	binary.LittleEndian.PutUint32(params[8:12], p.Memory)
	binary.LittleEndian.PutUint32(params[12:16], p.Iterations)
	binary.LittleEndian.PutUint32(params[16:20], Argon2Version)
	binary.LittleEndian.PutUint32(params[20:24], uint32(p.Variant))
	b2.Write(params[:])
	for _, v := range [][]byte{password, p.Salt, p.Secret, p.AD} {
		b2.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(v)))) //nolint:gosec // G115: ≤ MaxArgon2Input
		b2.Write(v)
	}
	b2.Sum(h0[:0])
	return h0
}

// argonInitBlocks fills the first two blocks of every lane (RFC 9106 §3.2 steps 3, 4).
func argonInitBlocks(h0 *[blake2b.Size + 8]byte, memory, threads uint32) []argonBlock {
	var block0 [1024]byte
	b := make([]argonBlock, memory)
	for lane := range threads {
		j := lane * (memory / threads)
		binary.LittleEndian.PutUint32(h0[blake2b.Size+4:], lane)
		for i := range uint32(2) {
			binary.LittleEndian.PutUint32(h0[blake2b.Size:], i)
			argonHash(block0[:], h0[:])
			for k := range b[j+i] {
				b[j+i][k] = binary.LittleEndian.Uint64(block0[k*8:])
			}
		}
	}
	return b
}

// argonIndependent reports whether a segment uses data-independent addressing: Argon2i always, Argon2id in the
// first half of the first pass.
func argonIndependent(mode Argon2Variant, n, slice uint32) bool {
	if mode == Argon2i {
		return true
	}
	if mode != Argon2id {
		return false
	}
	if n != 0 {
		return false
	}
	return slice < argonSyncPoints/2
}

// argonSegment fills one segment of one lane (RFC 9106 §3.4).
func argonSegment(b []argonBlock, n, slice, lane, time, memory, threads uint32, mode Argon2Variant) {
	var addresses, in, zero argonBlock
	independent := argonIndependent(mode, n, slice)
	in[0], in[1], in[2], in[3], in[4], in[5] = uint64(n), uint64(lane), uint64(slice), uint64(memory), uint64(time),
		uint64(mode)
	lanes := memory / threads
	segments := lanes / argonSyncPoints
	index := uint32(0)
	if n+slice == 0 {
		index = 2 // the first two blocks are already filled
		argonFirstAddresses(independent, &addresses, &in, &zero)
	}
	offset := lane*lanes + slice*segments + index
	for index < segments {
		prev := offset - 1
		if index+slice == 0 {
			prev += lanes // last block of the lane
		}
		var random uint64
		if independent {
			if index%argonBlockLength == 0 {
				argonAddresses(&addresses, &in, &zero)
			}
			random = addresses[index%argonBlockLength]
		} else {
			random = b[prev][0]
		}
		ref := argonIndexAlpha(random, lanes, segments, threads, n, slice, lane, index)
		argonProcessBlock(&b[offset], &b[prev], &b[ref], true)
		index, offset = index+1, offset+1
	}
}

// argonFirstAddresses computes the first block of addresses of the first segment, whose computed blocks start at
// index 2.
func argonFirstAddresses(independent bool, addresses, in, zero *argonBlock) {
	if independent {
		argonAddresses(addresses, in, zero)
	}
}

// argonAddresses computes the next block of pseudo-random addresses (RFC 9106 §3.4.1.2).
func argonAddresses(addresses, in, zero *argonBlock) {
	in[6]++
	argonProcessBlock(addresses, in, zero, false)
	argonProcessBlock(addresses, addresses, zero, false)
}

func argonProcessBlocks(b []argonBlock, time, memory, threads uint32, mode Argon2Variant) {
	for n := range time {
		for slice := range uint32(argonSyncPoints) {
			var wg sync.WaitGroup
			for lane := range threads {
				wg.Go(func() { argonSegment(b, n, slice, lane, time, memory, threads, mode) })
			}
			wg.Wait()
		}
	}
}

func argonExtractKey(b []argonBlock, memory, threads, keyLen uint32) Secret {
	lanes := memory / threads
	for lane := range threads - 1 {
		for i, v := range b[(lane*lanes)+lanes-1] {
			b[memory-1][i] ^= v
		}
	}
	var block [1024]byte
	for i, v := range b[memory-1] {
		binary.LittleEndian.PutUint64(block[i*8:], v)
	}
	key := make(Secret, keyLen)
	argonHash(key, block[:])
	return key
}

// argonIndexAlpha maps a pseudo-random value to the reference block (RFC 9106 §3.4.1.2).
func argonIndexAlpha(rand uint64, lanes, segments, threads, n, slice, lane, index uint32) uint32 {
	refLane := uint32(rand>>32) % threads
	if n+slice == 0 {
		refLane = lane
	}
	same := lane == refLane
	m, s := 3*segments, ((slice+1)%argonSyncPoints)*segments
	if n == 0 {
		m, s = slice*segments, 0
	}
	if same {
		m += index
	}
	dec := same
	if index == 0 {
		dec = true
	}
	if dec {
		m--
	}
	return argonPhi(rand, uint64(m), uint64(s), refLane, lanes)
}

func argonPhi(rand, m, s uint64, lane, lanes uint32) uint32 {
	p := rand & 0xFFFFFFFF
	p = (p * p) >> 32
	p = (p * m) >> 32
	return lane*lanes + uint32((s+m-(p+1))%uint64(lanes)) //nolint:gosec // G115: below lanes
}

// argonHash is the variable-length hash H' (RFC 9106 §3.3).
func argonHash(out, in []byte) {
	n := len(out)
	size := blake2b.Size
	if n < blake2b.Size {
		size = n
	}
	b2 := must(blake2b.New(size, nil))
	var buffer [blake2b.Size]byte
	binary.LittleEndian.PutUint32(buffer[:4], uint32(n)) //nolint:gosec // G115: ≤ 1024
	b2.Write(buffer[:4])
	b2.Write(in)
	if n <= blake2b.Size {
		b2.Sum(out[:0])
		return
	}
	b2.Sum(buffer[:0])
	b2.Reset()
	copy(out, buffer[:32])
	out = out[32:]
	for len(out) > blake2b.Size {
		b2.Write(buffer[:])
		b2.Sum(buffer[:0])
		copy(out, buffer[:32])
		out = out[32:]
		b2.Reset()
	}
	last := must(blake2b.New(len(out), nil))
	last.Write(buffer[:])
	last.Sum(out[:0])
}

// argonProcessBlock is the compression function G (RFC 9106 §3.5): out = G(in1, in2), XORed into out if xor.
func argonProcessBlock(out, in1, in2 *argonBlock, xor bool) {
	var t argonBlock
	for i := range t {
		t[i] = in1[i] ^ in2[i]
	}
	for i := 0; i < argonBlockLength; i += 16 {
		blamka(&t[i+0], &t[i+1], &t[i+2], &t[i+3], &t[i+4], &t[i+5], &t[i+6], &t[i+7], //nolint:gosec // G602: i+15 < argonBlockLength, t is an array of that length
			&t[i+8], &t[i+9], &t[i+10], &t[i+11], &t[i+12], &t[i+13], &t[i+14], &t[i+15]) //nolint:gosec // G602: i+15 < argonBlockLength, t is an array of that length
	}
	for i := 0; i < argonBlockLength/8; i += 2 {
		blamka(&t[i], &t[i+1], &t[16+i], &t[16+i+1], &t[32+i], &t[32+i+1], &t[48+i], &t[48+i+1],
			&t[64+i], &t[64+i+1], &t[80+i], &t[80+i+1], &t[96+i], &t[96+i+1], &t[112+i], &t[112+i+1]) //nolint:gosec // G602: 112+i+1 < argonBlockLength, t is an array of that length
	}
	if xor {
		for i := range t {
			out[i] ^= in1[i] ^ in2[i] ^ t[i]
		}
		return
	}
	for i := range t {
		out[i] = in1[i] ^ in2[i] ^ t[i]
	}
}

// blamkaG is the BlaMka quarter-round step a += b + 2·lo(a)·lo(b).
func blamkaG(a, b uint64) uint64 { return a + b + 2*uint64(uint32(a))*uint64(uint32(b)) } //nolint:gosec // G115: truncation to the low 32 bits is BlaMka (RFC 9106 §3.6)

func rotr(x uint64, n uint) uint64 { return x>>n | x<<(64-n) }

// blamkaQuarter is one quarter round GB of the BlaMka permutation.
func blamkaQuarter(a, b, c, d *uint64) {
	*a = blamkaG(*a, *b)
	*d = rotr(*d^*a, 32)
	*c = blamkaG(*c, *d)
	*b = rotr(*b^*c, 24)
	*a = blamkaG(*a, *b)
	*d = rotr(*d^*a, 16)
	*c = blamkaG(*c, *d)
	*b = rotr(*b^*c, 63)
}

// blamka is the permutation P on 16 words.
func blamka(t00, t01, t02, t03, t04, t05, t06, t07, t08, t09, t10, t11, t12, t13, t14, t15 *uint64) {
	blamkaQuarter(t00, t04, t08, t12)
	blamkaQuarter(t01, t05, t09, t13)
	blamkaQuarter(t02, t06, t10, t14)
	blamkaQuarter(t03, t07, t11, t15)
	blamkaQuarter(t00, t05, t10, t15)
	blamkaQuarter(t01, t06, t11, t12)
	blamkaQuarter(t02, t07, t08, t13)
	blamkaQuarter(t03, t04, t09, t14)
}
