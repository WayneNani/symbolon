package auth

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Proof window: a proof is accepted from ProofMaxAge in the past to ProofMaxSkew in the future.
const (
	ProofMaxAge  = 60 * time.Second
	ProofMaxSkew = 30 * time.Second
	nonceSize    = 16
	maxProofText = 8192
)

// requestProof is what the session bundle signs for every request.
type requestProof struct {
	V         uint   `cbor:"v"`
	Procedure string `cbor:"procedure"`
	Token     []byte `cbor:"token"` // TokenHash(token)
	Time      uint64 `cbor:"time"`  // Unix seconds
	Nonce     []byte `cbor:"nonce"`
	Body      []byte `cbor:"body"` // H(LABEL("request-body") || body as sent)
}

// proofHeader is the CBOR in the Symbolon-Proof header (base64url without padding).
type proofHeader struct {
	Time  uint64 `cbor:"time"`
	Nonce []byte `cbor:"nonce"`
	Sig   []byte `cbor:"sig"`
}

func bodyHash(body []byte) []byte {
	h := crypto.Hash(crypto.Label("request-body"), body)
	return h[:]
}

func proofMessage(procedure string, tokenHash []byte, t uint64, nonce, body []byte) []byte {
	m, err := cbor.Marshal(requestProof{V: 1, Procedure: procedure, Token: tokenHash, Time: t, Nonce: nonce, Body: bodyHash(body)})
	if err != nil {
		panic(err) // fixed schema: cannot fail
	}
	return m
}

// SignRequest returns the Symbolon-Proof header value for a request. Clients (core API client, tests) call it
// with the keys of the session bundle.
func SignRequest(keys *crypto.AuthorityKeys, procedure string, token []byte, body []byte, now time.Time) (string, error) {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // crypto/rand.Read never fails
	t := uint64(now.Unix()) // #nosec G115 -- clock after 1970
	sig, err := keys.Sign(LabelRequest, proofMessage(procedure, TokenHash(token), t, nonce, body))
	if err != nil {
		return "", err
	}
	h, err := cbor.Marshal(proofHeader{Time: t, Nonce: nonce, Sig: sig.Bytes()})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(h), nil
}

// VerifyRequest checks a Symbolon-Proof header against the session bundle, the procedure, the token hash and the
// body, and records the nonce in replay. It returns ErrProof for every failure.
func VerifyRequest(bundle *crypto.Bundle, header, procedure string, tokenHash, body []byte, now time.Time, replay *Replay) error {
	if header == "" || len(header) > maxProofText {
		return ErrProof
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ErrProof
	}
	var h proofHeader
	if cbor.Unmarshal(raw, &h) != nil || len(h.Nonce) != nonceSize {
		return ErrProof
	}
	t := time.Unix(int64(h.Time), 0) // #nosec G115 -- out-of-range values fail the window check below
	if h.Time > 1<<62 || t.Before(now.Add(-ProofMaxAge)) || t.After(now.Add(ProofMaxSkew)) {
		return ErrProof
	}
	sig, err := crypto.ParseSignature(h.Sig)
	if err != nil {
		return ErrProof
	}
	if crypto.Verify(bundle, LabelRequest, proofMessage(procedure, tokenHash, h.Time, h.Nonce, body), sig) != nil {
		return ErrProof
	}
	if !replay.fresh(h.Nonce, t.Add(ProofMaxAge+ProofMaxSkew), now) {
		return ErrProof
	}
	return nil
}

// Replay remembers the nonces of accepted proofs until they leave the time window. It is per process: after a
// restart, or across several instances, a captured proof can be replayed once within the window, and only for
// the identical request (procedure, token and body are signed). See server/README.md.
type Replay struct {
	mu        sync.Mutex
	seen      map[[nonceSize]byte]time.Time
	max       int
	lastSweep time.Time
}

// NewReplay returns a replay cache holding at most max nonces.
func NewReplay(max int) *Replay {
	return &Replay{seen: map[[nonceSize]byte]time.Time{}, max: max}
}

// fresh records the nonce and reports whether it was new. When the cache is full of unexpired nonces it refuses
// (fail closed).
func (r *Replay) fresh(nonce []byte, until, now time.Time) bool {
	var k [nonceSize]byte
	copy(k[:], nonce)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seen) >= r.max || now.Sub(r.lastSweep) > ProofMaxAge {
		for n, exp := range r.seen {
			if !exp.After(now) {
				delete(r.seen, n)
			}
		}
		r.lastSweep = now
	}
	if exp, ok := r.seen[k]; ok && exp.After(now) {
		return false
	}
	if len(r.seen) >= r.max {
		return false
	}
	r.seen[k] = until
	return true
}
