// Package auth authenticates requests with device-bound sessions and enforces the privilege every RPC declares.
//
// Server authentication is an access-control layer, not part of the confidentiality argument (spec/02 §13): the
// clients treat the server as an adversary and validate every log entry, head, blob and envelope themselves. The
// server verifies only what it needs to decide who may read or write which opaque bytes:
//
//   - sign-in: a WebAuthn assertion (RP ID symbolon.tools) or a hybrid signature of a registered authority over a
//     server challenge (label "server-signin");
//   - every request: the session token (Authorization: Symbolon <token>) and a proof (Symbolon-Proof) signed with
//     the session's bundle over the procedure, the token hash, a time, a nonce and the body hash (label
//     "server-request"). A stolen token alone is useless; a captured proof is valid only for the same request
//     within the time window and is rejected when its nonce repeats.
//
// The proposed formats close OI-9 for phase 1 and are described in server/README.md; spec/05 must adopt them.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Signature labels (spec/01 §6 label registry; to be registered in spec).
const (
	LabelSignIn  = "server-signin"
	LabelRequest = "server-request"
)

// Header names.
const (
	HeaderAuthorization = "Authorization"
	HeaderProof         = "Symbolon-Proof"
	authScheme          = "Symbolon "
)

// TokenSize is the size of session and poll tokens in bytes.
const TokenSize = 32

var (
	// ErrToken is a malformed token.
	ErrToken = errors.New("auth: malformed token")
	// ErrProof is a missing, malformed, stale, replayed or wrong request proof.
	ErrProof = errors.New("auth: invalid request proof")
	// ErrSignIn is a sign-in signature that does not verify.
	ErrSignIn = errors.New("auth: sign-in signature invalid")
)

// NewToken returns a fresh random token (base64url without padding) and its hash.
func NewToken() (token string, hash []byte) {
	b := make([]byte, TokenSize)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return base64.RawURLEncoding.EncodeToString(b), TokenHash(b)
}

// TokenHash is the stored form of a session token: H(LABEL("session-token") || token).
func TokenHash(token []byte) []byte {
	h := crypto.Hash(crypto.Label("session-token"), token)
	return h[:]
}

// ParseToken decodes a base64url session token.
func ParseToken(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != TokenSize {
		return nil, ErrToken
	}
	return b, nil
}

// PollHash is the stored form of a pairing poll token.
func PollHash(token []byte) []byte {
	h := crypto.Hash(crypto.Label("poll-token"), token)
	return h[:]
}

// InviteHash is the stored form of an account invite token (the base64url text as printed).
func InviteHash(token string) []byte {
	h := crypto.Hash(crypto.Label("invite"), []byte(token))
	return h[:]
}

// signIn is the message every sign-in signature covers. server is the server's public origin, so a signature for
// one server is useless at another; session is the kid of the bundle the session is bound to.
type signIn struct {
	V         uint   `cbor:"v"`
	Server    string `cbor:"server"`
	Account   []byte `cbor:"account"`
	Authority []byte `cbor:"authority"` // empty for WebAuthn and account creation proofs of possession
	Challenge []byte `cbor:"challenge"`
	Session   []byte `cbor:"session"`
}

// SignInMessage returns the canonical CBOR of the sign-in message.
func SignInMessage(server string, account, authority, challenge []byte, session crypto.Kid) []byte {
	m, err := cbor.Marshal(signIn{V: 1, Server: server, Account: account, Authority: authority, Challenge: challenge, Session: session[:]})
	if err != nil {
		panic(err) // fixed schema of byte strings and text: cannot fail
	}
	return m
}

// VerifySignIn checks a sign-in signature by bundle over msg.
func VerifySignIn(bundle *crypto.Bundle, msg, sig []byte) error {
	s, err := crypto.ParseSignature(sig)
	if err != nil {
		return ErrSignIn
	}
	if crypto.Verify(bundle, LabelSignIn, msg, s) != nil {
		return ErrSignIn
	}
	return nil
}

// Session is the authenticated caller of a request.
type Session struct {
	Account     [16]byte
	AuthorityID [16]byte // zero when the session was created by WebAuthn
	Privileges  []string
	TokenHash   []byte
}

// Has reports whether the session holds a privilege.
func (s Session) Has(privilege string) bool {
	for _, p := range s.Privileges {
		if p == privilege {
			return true
		}
	}
	return false
}

type sessionKey struct{}

// WithSession puts the authenticated session into the context. The middleware calls it; tests use it directly.
func WithSession(ctx context.Context, s Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, s)
}

// SessionFrom returns the session of the request, if any.
func SessionFrom(ctx context.Context) (Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(Session)
	return s, ok
}
