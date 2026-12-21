package auth

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Stateless sign-in challenges (spec/05 SV-2a, OI-39). The server stores nothing when a public sign-in begins: the
// challenge id it hands out is a token
//
//	v (1) ‖ key id (8) ‖ issued (8, Unix seconds) ‖ nonce (16) ‖ account (16) ‖ subject (16) [‖ session key (32)] ‖ tag (32)
//
// with tag = MAC(K, "server-challenge", kind ‖ 0x00 ‖ everything before the tag) under a server key K
// (app.challenge_keys). The tag is the challenge the client signs (authority and machine sign-in) or the nonce of
// the WebAuthn challenge (SV-3). A token is valid for ChallengeTTL after it was issued; its single use is recorded
// only when a sign-in is accepted (app.use_challenge), so nobody can occupy the account's challenge places.

// Challenge kinds of the stateless challenges. Only "webauthn-login" carries a session key.
const (
	KindAuthority     = "authority"
	KindMachine       = "machine"
	KindWebAuthnLogin = "webauthn-login"
)

// LabelChallenge is the MAC label of the challenge tags (spec/01 label registry).
const LabelChallenge = "server-challenge"

// ChallengeTTL is the lifetime of a challenge (SV-2: at most 5 minutes).
const ChallengeTTL = 5 * time.Minute

// challengeSkew is how far in the future a challenge's issue time may lie: another server instance whose clock runs
// ahead issued it.
const challengeSkew = 30 * time.Second

const (
	challengeVersion = 1
	challengeNonce   = 16
	challengeHead    = 1 + 8 + 8 + challengeNonce + 16 + 16
	sessionKeySize   = 32
	challengeTagSize = crypto.MACSize
)

// ErrChallenge is a challenge token that is malformed, forged, expired or of another kind. Callers report it like
// a failed sign-in.
var ErrChallenge = errors.New("auth: invalid challenge")

// ChallengeKey is a MAC key of the challenges with the id that tokens name.
type ChallengeKey struct {
	ID  uint64
	Key crypto.Secret
}

// Challenge is the content of a challenge token.
type Challenge struct {
	Kind       string
	Account    [16]byte
	Subject    [16]byte // authority or machine id; zero for a WebAuthn login
	SessionKey []byte   // the session key of a WebAuthn login; nil otherwise
	Issued     time.Time
	Tag        []byte // the challenge proper (32 bytes)
}

// Expires is the end of the challenge's validity.
func (c Challenge) Expires() time.Time { return c.Issued.Add(ChallengeTTL) }

// SealChallenge issues a token for c (Issued truncated to seconds, Tag ignored) under key and returns it with the
// tag filled in. A WebAuthn login needs a 32-byte session key, the other kinds none.
func SealChallenge(key ChallengeKey, c Challenge) (token []byte, out Challenge, err error) {
	if !validShape(c.Kind, len(c.SessionKey)) {
		return nil, Challenge{}, ErrChallenge
	}
	body := make([]byte, 0, challengeHead+len(c.SessionKey)+challengeTagSize)
	body = append(body, challengeVersion)
	body = binary.BigEndian.AppendUint64(body, key.ID)
	body = binary.BigEndian.AppendUint64(body, uint64(c.Issued.Unix())) //nolint:gosec // G115: times after 1970
	nonce := make([]byte, challengeNonce)
	_, _ = rand.Read(nonce) // crypto/rand.Read never fails
	body = append(body, nonce...)
	body = append(body, c.Account[:]...)
	body = append(body, c.Subject[:]...)
	body = append(body, c.SessionKey...)
	tag, err := crypto.MAC(key.Key, LabelChallenge, macInput(c.Kind, body))
	if err != nil {
		return nil, Challenge{}, err
	}
	c.Issued = time.Unix(c.Issued.Unix(), 0)
	c.Tag = tag
	return append(body, tag...), c, nil
}

// OpenChallenge checks a token of the given kind against keys at time now and returns its content. Every failure
// is ErrChallenge.
func OpenChallenge(keys []ChallengeKey, kind string, token []byte, now time.Time) (Challenge, error) {
	n := len(token) - challengeHead - challengeTagSize
	if n < 0 || !validShape(kind, n) || token[0] != challengeVersion {
		return Challenge{}, ErrChallenge
	}
	body, tag := token[:len(token)-challengeTagSize], token[len(token)-challengeTagSize:]
	id := binary.BigEndian.Uint64(body[1:9])
	issued := int64(binary.BigEndian.Uint64(body[9:17])) //nolint:gosec // G115: a forged value fails the MAC
	verified := false
	for _, k := range keys {
		if k.ID == id && crypto.VerifyMAC(k.Key, LabelChallenge, macInput(kind, body), tag) == nil {
			verified = true
		}
	}
	if !verified {
		return Challenge{}, ErrChallenge
	}
	c := Challenge{Kind: kind, Issued: time.Unix(issued, 0), Tag: tag}
	if c.Issued.After(now.Add(challengeSkew)) || !now.Before(c.Expires()) {
		return Challenge{}, ErrChallenge
	}
	off := 17 + challengeNonce
	copy(c.Account[:], body[off:off+16])
	copy(c.Subject[:], body[off+16:off+32])
	if n > 0 {
		c.SessionKey = body[challengeHead:]
	}
	return c, nil
}

// validShape reports whether a kind carries a session key of n bytes.
func validShape(kind string, n int) bool {
	switch kind {
	case KindAuthority, KindMachine:
		return n == 0
	case KindWebAuthnLogin:
		return n == sessionKeySize
	}
	return false
}

// macInput is kind ‖ 0x00 ‖ body: a token of one kind never opens as another.
func macInput(kind string, body []byte) []byte {
	return append(append([]byte(kind), 0), body...)
}
