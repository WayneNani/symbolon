package client

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"strings"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// WebAuthn sign-in and registration of native clients (spec/05 §2.1, §17 SV-3). The ceremonies themselves run in
// the caller (internal/ctap); this file carries the options and responses as JSON and binds the sign-in to the
// client's session key.

// ErrChallenge: the server's WebAuthn login challenge does not bind this client's session key (spec/05 SK-7 step 2).
const ErrChallenge Error = "client: WebAuthn challenge does not bind the session key"

// Limits of the server's WebAuthn answers.
const (
	maxCredentialID     = 1023
	maxLoginCredentials = 64
	maxOptionsJSON      = 64 << 10
)

// WebAuthnCredential is a credential the server lists for a WebAuthn sign-in: its id and, for a PRF passkey, the
// authority id the server recorded (nil for a login-only credential, spec/02 §3.5). Both are claims of the server;
// the client checks them against the account log (LC-2, PK-4).
type WebAuthnCredential struct {
	ID        []byte
	Authority *sync.ID
}

// WebAuthnLogin is an open WebAuthn sign-in (spec/05 §17 SV-3).
type WebAuthnLogin struct {
	c           *Client
	account     sync.ID
	key         *crypto.SessionKey
	challengeID []byte
	// Options are the PublicKeyCredentialRequestOptions as JSON (the deployment's RP ID; the caller compares it with
	// the account's pinned one).
	Options []byte
	// Credentials are the account's credentials with their authority ids (PK-1).
	Credentials []WebAuthnCredential
}

// BeginWebAuthnLogin starts a WebAuthn sign-in of account with a fresh session key. It checks that the challenge in
// the options is H(LABEL("webauthn-login") ‖ nonce ‖ session_key) (SV-3, SK-7 step 2), so that an assertion over it
// certifies only this client's session key; another challenge is ErrChallenge.
func (c *Client) BeginWebAuthnLogin(ctx context.Context, account sync.ID) (*WebAuthnLogin, error) {
	key := crypto.GenerateSessionKey()
	pub := key.Public().Bytes()
	res, err := unary(ctx, c.anon, c.anon.svc.auth.BeginWebAuthnLogin,
		&symbolonv1.BeginWebAuthnLoginRequest{AccountId: account[:], SessionKey: pub})
	if err != nil {
		return nil, err
	}
	got, err := optionsChallenge(res.GetOptionsJson())
	if err != nil {
		return nil, err
	}
	want := crypto.Hash(crypto.Label("webauthn-login"), res.GetNonce(), pub)
	if subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return nil, ErrChallenge
	}
	l := &WebAuthnLogin{c: c, account: account, key: key, challengeID: res.GetChallengeId(),
		Options: res.GetOptionsJson()}
	if len(res.GetCredentials()) > maxLoginCredentials {
		return nil, ErrProtocol
	}
	for _, ref := range res.GetCredentials() {
		cred, err := credentialRef(ref)
		if err != nil {
			return nil, err
		}
		l.Credentials = append(l.Credentials, cred)
	}
	return l, nil
}

// Account returns the account of the sign-in.
func (l *WebAuthnLogin) Account() sync.ID { return l.account }

// credentialRef checks one credential reference: an id of 1…1023 bytes and an empty or 16-byte authority id.
func credentialRef(ref *symbolonv1.WebAuthnCredentialRef) (WebAuthnCredential, error) {
	id := ref.GetCredentialId()
	if len(id) == 0 {
		return WebAuthnCredential{}, ErrProtocol
	}
	if len(id) > maxCredentialID {
		return WebAuthnCredential{}, ErrProtocol
	}
	cred := WebAuthnCredential{ID: id}
	if len(ref.GetAuthorityId()) == 0 {
		return cred, nil
	}
	a, err := toID(ref.GetAuthorityId())
	if err != nil {
		return WebAuthnCredential{}, err
	}
	cred.Authority = &a
	return cred, nil
}

// optionsChallenge returns the challenge of PublicKeyCredentialRequestOptions JSON.
func optionsChallenge(options []byte) ([]byte, error) {
	if len(options) > maxOptionsJSON {
		return nil, ErrProtocol
	}
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, ErrProtocol
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(o.PublicKey.Challenge, "="))
	if err != nil {
		return nil, ErrProtocol
	}
	return b, nil
}

// Finish sends the assertion (a PublicKeyCredential as JSON, without PRF results) and returns a session bound to the
// login's session key, with the id of the credential the server verified. The session has no signer, so it cannot
// renew itself: it ends with the server's expiry or SignOut.
func (l *WebAuthnLogin) Finish(ctx context.Context, assertion []byte) (*Session, []byte, error) {
	c := l.c
	res, err := unary(ctx, c.anon, c.anon.svc.auth.FinishWebAuthnLogin,
		&symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: l.challengeID, AssertionJson: assertion})
	if err != nil {
		return nil, nil, err
	}
	s := c.newSession()
	s.account = l.account
	if err := s.set(res.GetSessionToken(), l.key, res.GetExpiresAt().AsTime()); err != nil {
		return nil, nil, err
	}
	return s, res.GetCredentialId(), nil
}

// BeginWebAuthnRegistration starts the registration of a PRF passkey for an authority id chosen before (spec/02
// §3.2, 05 SK-4 step 1). It returns the ceremony id and the PublicKeyCredentialCreationOptions as JSON.
func (s *Session) BeginWebAuthnRegistration(ctx context.Context, authority sync.ID) ([]byte, []byte, error) {
	res, err := unary(ctx, s, s.svc.auth.BeginWebAuthnRegistration,
		&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority[:]})
	if err != nil {
		return nil, nil, err
	}
	return res.GetChallengeId(), res.GetOptionsJson(), nil
}

// FinishWebAuthnRegistration sends the attestation (a PublicKeyCredential as JSON, format none, no PRF results) and
// returns the credential id the server stored.
func (s *Session) FinishWebAuthnRegistration(ctx context.Context, challengeID, attestation []byte) ([]byte, error) {
	res, err := unary(ctx, s, s.svc.auth.FinishWebAuthnRegistration,
		&symbolonv1.FinishWebAuthnRegistrationRequest{ChallengeId: challengeID, AttestationJson: attestation})
	if err != nil {
		return nil, err
	}
	return res.GetCredentialId(), nil
}
