// Package slhdsa implements SLH-DSA-SHAKE-128s (FIPS 205), pure mode with a context, deterministic signing, for the
// hybrid signatures of the update channel (spec/16 §10, PQ-0). It is used for nothing else (spec/01 §1).
//
// Adapted from github.com/cloudflare/circl/sign/slhdsa (v1.6.4) and cut down: one parameter set (SHAKE-128s, plus a
// small toy set that only the tests use for fast mutation and MC/DC runs), no prehash, no randomized signing, the
// hash functions from crypto/sha3, and the tree hashes in the recursive form of FIPS 205 instead of circl's stack.
// Algorithm numbers refer to FIPS 205. The NIST ACVP vectors are checked in slhdsa_test.go; tools/slhdsadiff
// compares the package with circl.
//
// circl carries this notice:
//
// Copyright (c) 2019 Cloudflare. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
//   - Redistributions of source code must retain the above copyright notice, this list of conditions and the
//     following disclaimer.
//   - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
//     following disclaimer in the documentation and/or other materials provided with the distribution.
//   - Neither the name of Cloudflare nor the names of its contributors may be used to endorse or promote products
//     derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
// GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
package slhdsa

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// Sizes of SLH-DSA-SHAKE-128s in bytes.
const (
	SeedSize       = 48   // SK.seed ‖ SK.prf ‖ PK.seed, the input of NewKeyFromSeed
	PublicKeySize  = 32   // PK.seed ‖ PK.root
	PrivateKeySize = 64   // SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root
	SignatureSize  = 7856 // R ‖ SIG_FORS ‖ SIG_HT
	MaxContextSize = 255
)

var (
	// ErrSeed is returned for a seed that is not SeedSize bytes long.
	ErrSeed = errors.New("slhdsa: seed must be 48 bytes")
	// ErrKey is returned for a private key that is not PrivateKeySize bytes long.
	ErrKey = errors.New("slhdsa: private key must be 64 bytes")
	// ErrContext is returned for a context longer than MaxContextSize.
	ErrContext = errors.New("slhdsa: context longer than 255 bytes")
	// ErrFault is returned when a fresh signature does not verify under the key's own public key: a fault during
	// signing or a private key whose PK.root does not belong to its seeds (spec/16 PQ-8). The signature is dropped.
	ErrFault = errors.New("slhdsa: signature failed its own verification")
)

// params is a parameter set (FIPS 205 §11, table 2). lg_w is 4 for every set, so w = 16, len1 = 2n, len2 = 3.
type params struct {
	n, h, d, hp, a, k, m int
}

// shake128s is SLH-DSA-SHAKE-128s.
var shake128s = params{n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30}

const (
	lgW  = 4
	w    = 1 << lgW
	len2 = 3
)

func (p *params) len1() int    { return 2 * p.n }
func (p *params) wotsLen() int { return p.len1() + len2 }

// xmssSize is the size of one XMSS signature: a WOTS+ signature and the authentication path.
func (p *params) xmssSize() int { return (p.wotsLen() + p.hp) * p.n }

// forsSize is the size of a FORS signature: k secret values, each with its authentication path.
func (p *params) forsSize() int { return p.k * (p.a + 1) * p.n }

func (p *params) sigSize() int { return p.n + p.forsSize() + p.d*p.xmssSize() }

// Address types (FIPS 205 §4.2).
const (
	addrWotsHash = iota
	addrWotsPK
	addrTree
	addrForsTree
	addrForsRoots
	addrWotsPRF
	addrForsPRF
)

// adrs is the 32-byte address of the SHAKE parameter sets (FIPS 205 §4.2): layer (4), tree (12), type (4), key pair
// (4), chain or tree height (4), hash or tree index (4). It is passed by value, so a callee never changes its caller's
// address.
type adrs [32]byte

func (a *adrs) setLayer(l int) { binary.BigEndian.PutUint32(a[0:4], uint32(l)) } //nolint:gosec // G115: l < d

// setTree sets the 12-byte tree address; tree indices have at most h - h/d = 54 bits, so the first 4 bytes stay 0.
func (a *adrs) setTree(t uint64) { binary.BigEndian.PutUint64(a[8:16], t) }

func (a *adrs) setTypeAndClear(t uint32) {
	binary.BigEndian.PutUint32(a[16:20], t)
	clear(a[20:32])
}

func (a *adrs) setKeyPair(i uint32)   { binary.BigEndian.PutUint32(a[20:24], i) }
func (a *adrs) keyPair() uint32       { return binary.BigEndian.Uint32(a[20:24]) }
func (a *adrs) setChain(i int)        { binary.BigEndian.PutUint32(a[24:28], uint32(i)) } //nolint:gosec // G115: i < len
func (a *adrs) setTreeHeight(z int)   { binary.BigEndian.PutUint32(a[24:28], uint32(z)) } //nolint:gosec // G115: z ≤ a
func (a *adrs) setHash(j uint32)      { binary.BigEndian.PutUint32(a[28:32], j) }
func (a *adrs) setTreeIndex(i uint32) { binary.BigEndian.PutUint32(a[28:32], i) }
func (a *adrs) treeIndex() uint32     { return binary.BigEndian.Uint32(a[28:32]) }

// state holds what one key operation needs: the parameters, the seeds and one SHAKE256 instance that every hash call
// resets. skSeed is nil for verification.
type state struct {
	p      *params
	pkSeed []byte
	skSeed []byte
	h      *sha3.SHAKE
}

func newState(p *params, pkSeed, skSeed []byte) *state {
	return &state{p: p, pkSeed: pkSeed, skSeed: skSeed, h: sha3.NewSHAKE256()}
}

// shake returns the first size bytes of SHAKE256 over the concatenation of parts.
func (s *state) shake(size int, parts ...[]byte) []byte {
	s.h.Reset()
	for _, x := range parts {
		_, _ = s.h.Write(x)
	}
	out := make([]byte, size)
	_, _ = s.h.Read(out)
	return out
}

// thash is F, H and T_l of FIPS 205 §11.1: SHAKE256(PK.seed ‖ ADRS ‖ M, 8n).
func (s *state) thash(a *adrs, msg ...[]byte) []byte {
	return s.shake(s.p.n, append([][]byte{s.pkSeed, a[:]}, msg...)...)
}

// prf is PRF of FIPS 205 §11.1: SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 8n).
func (s *state) prf(a *adrs) []byte { return s.thash(a, s.skSeed) }

// base2b is FIPS 205 Algorithm 4: outLen integers of b bits each, read from x most significant bit first.
func base2b(x []byte, b, outLen int) []uint32 {
	out := make([]uint32, outLen)
	in, bits, total := 0, 0, uint32(0)
	for i := range out {
		for bits < b {
			total = total<<8 | uint32(x[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = (total >> bits) & (1<<b - 1)
	}
	return out
}

// wotsDigits returns the base-w digits of a WOTS+ message followed by those of its checksum (Algorithm 7 lines 1–9).
func (s *state) wotsDigits(msg []byte) []uint32 {
	digits := base2b(msg, lgW, s.p.len1())
	csum := uint32(0)
	for _, d := range digits {
		csum += w - 1 - d
	}
	csum <<= (8 - (len2*lgW)%8) % 8
	return append(digits, base2b([]byte{byte(csum >> 8), byte(csum)}, lgW, len2)...)
}

// chain is Algorithm 5: steps applications of F starting at position start.
func (s *state) chain(x []byte, start, steps uint32, a adrs) []byte {
	for j := start; j < start+steps; j++ {
		a.setHash(j)
		x = s.thash(&a, x)
	}
	return x
}

// wotsPkGen is Algorithm 6.
func (s *state) wotsPkGen(a adrs) []byte {
	sk := a
	sk.setTypeAndClear(addrWotsPRF)
	sk.setKeyPair(a.keyPair())
	tmp := make([][]byte, s.p.wotsLen())
	for i := range tmp {
		sk.setChain(i)
		a.setChain(i)
		tmp[i] = s.chain(s.prf(&sk), 0, w-1, a)
	}
	pk := a
	pk.setTypeAndClear(addrWotsPK)
	pk.setKeyPair(a.keyPair())
	return s.thash(&pk, tmp...)
}

// wotsSign is Algorithm 7.
func (s *state) wotsSign(msg []byte, a adrs) []byte {
	sk := a
	sk.setTypeAndClear(addrWotsPRF)
	sk.setKeyPair(a.keyPair())
	sig := make([]byte, 0, s.p.wotsLen()*s.p.n)
	for i, d := range s.wotsDigits(msg) {
		sk.setChain(i)
		a.setChain(i)
		sig = append(sig, s.chain(s.prf(&sk), 0, d, a)...)
	}
	return sig
}

// wotsPkFromSig is Algorithm 8.
func (s *state) wotsPkFromSig(sig, msg []byte, a adrs) []byte {
	n := s.p.n
	digits := s.wotsDigits(msg)
	tmp := make([][]byte, len(digits))
	for i, d := range digits {
		a.setChain(i)
		tmp[i] = s.chain(sig[i*n:(i+1)*n], d, w-1-d, a)
	}
	pk := a
	pk.setTypeAndClear(addrWotsPK)
	pk.setKeyPair(a.keyPair())
	return s.thash(&pk, tmp...)
}

// xmssNode is Algorithm 9: the node at height z and index i of the XMSS tree at address a.
func (s *state) xmssNode(i uint32, z int, a adrs) []byte {
	if z == 0 {
		a.setTypeAndClear(addrWotsHash)
		a.setKeyPair(i)
		return s.wotsPkGen(a)
	}
	left := s.xmssNode(2*i, z-1, a)
	right := s.xmssNode(2*i+1, z-1, a)
	a.setTypeAndClear(addrTree)
	a.setTreeHeight(z)
	a.setTreeIndex(i)
	return s.thash(&a, left, right)
}

// xmssSign is Algorithm 10: the WOTS+ signature of msg with leaf idx, followed by the authentication path.
func (s *state) xmssSign(msg []byte, idx uint32, a adrs) []byte {
	auth := make([]byte, 0, s.p.hp*s.p.n)
	for j := range s.p.hp {
		auth = append(auth, s.xmssNode(idx>>j^1, j, a)...)
	}
	a.setTypeAndClear(addrWotsHash)
	a.setKeyPair(idx)
	return append(s.wotsSign(msg, a), auth...)
}

// xmssPkFromSig is Algorithm 11.
func (s *state) xmssPkFromSig(idx uint32, sig, msg []byte, a adrs) []byte {
	n := s.p.n
	wl := s.p.wotsLen() * n
	a.setTypeAndClear(addrWotsHash)
	a.setKeyPair(idx)
	node := s.wotsPkFromSig(sig[:wl], msg, a)
	auth := sig[wl:]
	a.setTypeAndClear(addrTree)
	a.setTreeIndex(idx)
	for k := range s.p.hp {
		a.setTreeHeight(k + 1)
		sibling := auth[k*n : (k+1)*n]
		if idx>>k&1 == 0 {
			a.setTreeIndex(a.treeIndex() / 2)
			node = s.thash(&a, node, sibling)
		} else {
			a.setTreeIndex((a.treeIndex() - 1) / 2)
			node = s.thash(&a, sibling, node)
		}
	}
	return node
}

// nextIndex splits the lowest hp bits off a tree index: the leaf index in the next layer up and the remaining tree.
func (s *state) nextIndex(tree uint64) (uint64, uint32) {
	return tree >> s.p.hp, uint32(tree & (1<<s.p.hp - 1)) //nolint:gosec // G115: masked to hp ≤ 9 bits
}

// htSign is Algorithm 12. Like circl, it computes the root of each layer before it signs the next one, so the root
// of the top layer (the public key) is never computed.
func (s *state) htSign(msg []byte, tree uint64, leaf uint32) []byte {
	var a adrs
	a.setTree(tree)
	layer := s.xmssSign(msg, leaf, a)
	sig := layer
	root := msg
	for j := 1; j < s.p.d; j++ {
		root = s.xmssPkFromSig(leaf, layer, root, a)
		tree, leaf = s.nextIndex(tree)
		a.setLayer(j)
		a.setTree(tree)
		layer = s.xmssSign(root, leaf, a)
		sig = append(sig, layer...)
	}
	return sig
}

// htVerify is Algorithm 13. The roots are public; the comparison is constant-time anyway.
func (s *state) htVerify(msg, sig []byte, tree uint64, leaf uint32, root []byte) bool {
	size := s.p.xmssSize()
	var a adrs
	a.setTree(tree)
	node := s.xmssPkFromSig(leaf, sig[:size], msg, a)
	for j := 1; j < s.p.d; j++ {
		tree, leaf = s.nextIndex(tree)
		a.setLayer(j)
		a.setTree(tree)
		node = s.xmssPkFromSig(leaf, sig[j*size:(j+1)*size], node, a)
	}
	return subtle.ConstantTimeCompare(node, root) == 1
}

// forsSkGen is Algorithm 14.
func (s *state) forsSkGen(a adrs, idx uint32) []byte {
	sk := a
	sk.setTypeAndClear(addrForsPRF)
	sk.setKeyPair(a.keyPair())
	sk.setTreeIndex(idx)
	return s.prf(&sk)
}

// forsNode is Algorithm 15.
func (s *state) forsNode(i uint32, z int, a adrs) []byte {
	if z == 0 {
		sk := s.forsSkGen(a, i)
		a.setTreeHeight(0)
		a.setTreeIndex(i)
		return s.thash(&a, sk)
	}
	left := s.forsNode(2*i, z-1, a)
	right := s.forsNode(2*i+1, z-1, a)
	a.setTreeHeight(z)
	a.setTreeIndex(i)
	return s.thash(&a, left, right)
}

// forsSign is Algorithm 16.
func (s *state) forsSign(md []byte, a adrs) []byte {
	sig := make([]byte, 0, s.p.forsSize())
	for i, idx := range base2b(md, s.p.a, s.p.k) {
		base := uint32(i) << s.p.a
		sig = append(sig, s.forsSkGen(a, base+idx)...)
		for j := range s.p.a {
			sig = append(sig, s.forsNode(uint32(i)<<(s.p.a-j)+(idx>>j^1), j, a)...)
		}
	}
	return sig
}

// forsPkFromSig is Algorithm 17.
func (s *state) forsPkFromSig(sig, md []byte, a adrs) []byte {
	n := s.p.n
	roots := make([][]byte, s.p.k)
	for i, idx := range base2b(md, s.p.a, s.p.k) {
		part := sig[i*(s.p.a+1)*n : (i+1)*(s.p.a+1)*n]
		a.setTreeHeight(0)
		a.setTreeIndex(uint32(i)<<s.p.a + idx)
		node := s.thash(&a, part[:n])
		for j := range s.p.a {
			sibling := part[(j+1)*n : (j+2)*n]
			a.setTreeHeight(j + 1)
			if idx>>j&1 == 0 {
				a.setTreeIndex(a.treeIndex() / 2)
				node = s.thash(&a, node, sibling)
			} else {
				a.setTreeIndex((a.treeIndex() - 1) / 2)
				node = s.thash(&a, sibling, node)
			}
		}
		roots[i] = node
	}
	pk := a
	pk.setTypeAndClear(addrForsRoots)
	pk.setKeyPair(a.keyPair())
	return s.thash(&pk, roots...)
}

// keyGenInternal is Algorithm 18. The seeds are n bytes each; it returns PK.seed ‖ PK.root and SK.seed ‖ SK.prf ‖
// PK.seed ‖ PK.root.
func keyGenInternal(p *params, skSeed, skPrf, pkSeed []byte) (pub, priv []byte) {
	s := newState(p, pkSeed, skSeed)
	var a adrs
	a.setLayer(p.d - 1)
	root := s.xmssNode(0, p.hp, a)
	pub = append(append([]byte{}, pkSeed...), root...)
	priv = append(append(append([]byte{}, skSeed...), skPrf...), pub...)
	return pub, priv
}

// digest splits H_msg(R, PK.seed, PK.root, M) into the FORS message, the tree index and the leaf index
// (Algorithm 19 lines 6–10, Algorithm 20 lines 8–12).
func (s *state) digest(r, root, msg []byte) (md []byte, tree uint64, leaf uint32) {
	p := s.p
	d := s.shake(p.m, r, s.pkSeed, root, msg)
	l1 := (p.k*p.a + 7) / 8
	l2 := (p.h - p.h/p.d + 7) / 8
	l3 := (p.h/p.d + 7) / 8
	var t [8]byte
	copy(t[8-l2:], d[l1:l1+l2])
	var l [4]byte
	copy(l[4-l3:], d[l1+l2:l1+l2+l3])
	tree = binary.BigEndian.Uint64(t[:]) & (1<<(p.h-p.h/p.d) - 1)
	leaf = binary.BigEndian.Uint32(l[:]) & (1<<(p.h/p.d) - 1)
	return d[:l1], tree, leaf
}

// signInternal is Algorithm 19. priv is SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root of 4n bytes.
func signInternal(p *params, priv, msg, addrnd []byte) []byte {
	n := p.n
	skSeed, skPrf, pkSeed, root := priv[:n], priv[n:2*n], priv[2*n:3*n], priv[3*n:4*n]
	s := newState(p, pkSeed, skSeed)
	r := s.shake(n, skPrf, addrnd, msg)
	md, tree, leaf := s.digest(r, root, msg)
	var a adrs
	a.setTree(tree)
	a.setTypeAndClear(addrForsTree)
	a.setKeyPair(leaf)
	fors := s.forsSign(md, a)
	pkFors := s.forsPkFromSig(fors, md, a)
	return append(append(r, fors...), s.htSign(pkFors, tree, leaf)...)
}

// verifyInternal is Algorithm 20. pub is PK.seed ‖ PK.root of 2n bytes.
func verifyInternal(p *params, pub, msg, sig []byte) bool {
	n := p.n
	if len(pub) != 2*n || len(sig) != p.sigSize() {
		return false
	}
	s := newState(p, pub[:n], nil)
	root := pub[n : 2*n]
	r, fors, ht := sig[:n], sig[n:n+p.forsSize()], sig[n+p.forsSize():]
	md, tree, leaf := s.digest(r, root, msg)
	var a adrs
	a.setTree(tree)
	a.setTypeAndClear(addrForsTree)
	a.setKeyPair(leaf)
	return s.htVerify(s.forsPkFromSig(fors, md, a), ht, tree, leaf, root)
}

// messagePrime is M' of Algorithms 22 and 24 for the pure mode: 0 ‖ |ctx| ‖ ctx ‖ M.
func messagePrime(msg, ctx []byte) ([]byte, error) {
	if len(ctx) > MaxContextSize {
		return nil, ErrContext
	}
	return append(append([]byte{0, byte(len(ctx))}, ctx...), msg...), nil //nolint:gosec // G115: checked ≤ 255 above
}

// NewKeyFromSeed derives a key pair from seed = SK.seed ‖ SK.prf ‖ PK.seed (Algorithm 18; spec/16 PQ-1 derives the
// seed from hmac-secret). It returns the public key (PublicKeySize bytes) and the private key (PrivateKeySize).
func NewKeyFromSeed(seed []byte) (pub, priv []byte, err error) {
	if len(seed) != SeedSize {
		return nil, nil, ErrSeed
	}
	n := shake128s.n
	pub, priv = keyGenInternal(&shake128s, seed[:n], seed[n:2*n], seed[2*n:])
	return pub, priv, nil
}

// Sign returns the deterministic pure signature of msg under ctx (Algorithm 22 with opt_rand = PK.seed). It verifies
// the signature before returning it and returns ErrFault instead if that fails (spec/16 PQ-8).
func Sign(priv, msg, ctx []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, ErrKey
	}
	mp, err := messagePrime(msg, ctx)
	if err != nil {
		return nil, err
	}
	n := shake128s.n
	sig := signInternal(&shake128s, priv, mp, priv[2*n:3*n])
	if !verifyInternal(&shake128s, priv[2*n:], mp, sig) {
		return nil, ErrFault
	}
	return sig, nil
}

// Verify reports whether sig is a valid pure signature of msg under ctx and the public key pub (Algorithm 24). Any
// length other than PublicKeySize, SignatureSize or at most MaxContextSize is invalid.
func Verify(pub, msg, ctx, sig []byte) bool {
	mp, err := messagePrime(msg, ctx)
	if err != nil {
		return false
	}
	return verifyInternal(&shake128s, pub, mp, sig)
}
