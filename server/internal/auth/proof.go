package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Proof window: a proof is accepted from ProofMaxAge in the past to ProofMaxSkew in the future.
const (
	ProofMaxAge  = 60 * time.Second
	ProofMaxSkew = 30 * time.Second
	nonceSize    = 16
	maxProofText = 512
)

// requestProof is what the session key signs for every request (spec/05 §17).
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
	return must(cbor.Marshal(requestProof{V: 1, Procedure: procedure, Token: tokenHash, Time: t, Nonce: nonce, Body: bodyHash(body)}))
}

// SignRequest returns the Symbolon-Proof header value for a request. Clients (core API client, tests) call it
// with the session key of the session. It cannot fail: the label is a constant and the header has a fixed schema.
func SignRequest(key *crypto.SessionKey, procedure string, token []byte, body []byte, now time.Time) string {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // crypto/rand.Read never fails
	t := uint64(now.Unix()) // #nosec G115 -- clock after 1970
	sig := must(key.Sign(LabelRequest, proofMessage(procedure, TokenHash(token), t, nonce, body)))
	return base64.RawURLEncoding.EncodeToString(must(cbor.Marshal(proofHeader{Time: t, Nonce: nonce, Sig: sig})))
}

// NonceFunc records the nonce of a verified proof until it leaves the window and reports whether it was new.
type NonceFunc func(nonce []byte, until time.Time) (bool, error)

// ErrNonceStore is a failure to record a nonce (the database); the request is refused.
var ErrNonceStore = errors.New("auth: nonce cache unavailable")

// VerifyRequest checks a Symbolon-Proof header against the session key, the procedure, the token hash and the
// body, then its time against the window, then records the nonce with use. It returns ErrProof for every invalid or
// replayed proof and ErrProofTime (which matches ErrProof) for a proof that is valid but outside the window. The
// signature is checked before the time (SV-11), so only the holder of the session key can tell a clock problem from
// any other refusal; a valid token alone reveals nothing more than before.
func VerifyRequest(key *crypto.SessionPublicKey, header, procedure string, tokenHash, body []byte, now time.Time, use NonceFunc) error {
	// Single-condition decisions (docs/engineering.md, testing standard 5): condition coverage implies MC/DC.
	if header == "" {
		return ErrProof
	}
	if len(header) > maxProofText {
		return ErrProof
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ErrProof
	}
	var h proofHeader
	if cbor.Unmarshal(raw, &h) != nil {
		return ErrProof
	}
	if len(h.Nonce) != nonceSize {
		return ErrProof
	}
	if h.Time > 1<<62 {
		return ErrProof
	}
	if crypto.VerifySession(key, LabelRequest, proofMessage(procedure, tokenHash, h.Time, h.Nonce, body), h.Sig) != nil {
		return ErrProof
	}
	t := time.Unix(int64(h.Time), 0) // #nosec G115 -- h.Time <= 2^62 fits
	if t.Before(now.Add(-ProofMaxAge)) {
		return ErrProofTime
	}
	if t.After(now.Add(ProofMaxSkew)) {
		return ErrProofTime
	}
	fresh, err := use(h.Nonce, t.Add(ProofMaxAge+ProofMaxSkew))
	if err != nil {
		return errors.Join(ErrNonceStore, err)
	}
	if !fresh {
		return ErrProof
	}
	return nil
}
