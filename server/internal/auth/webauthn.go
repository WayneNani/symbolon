package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/WayneNani/symbolon/core/rpid"
)

// DefaultRPID is the project RP ID (spec/02 §13, review H5), the default of SYMBOLON_RP_ID. A deployment may
// configure its own (RI-1, RI-5); clients pin the RP ID per account and refuse a server configured for another one.
const DefaultRPID = rpid.Default

// DefaultOrigin is the web origin of DefaultRPID. Native apps on Android add their apk-key-hash origins as opaque
// origins.
const DefaultOrigin = "https://" + DefaultRPID

// ceremonyTimeout bounds WebAuthn ceremonies (the challenge row expires at the same time).
const ceremonyTimeout = 5 * time.Minute

var (
	// ErrWebAuthn is any failed WebAuthn verification. Details go to the log only.
	ErrWebAuthn = errors.New("auth: webauthn verification failed")
	// ErrPRFOutput is a client response that carries PRF results: the authority secret must never reach the server.
	ErrPRFOutput = errors.New("auth: response carries PRF results")
)

// WebAuthn verifies registrations and assertions for the deployment's RP ID. Server-side WebAuthn is access control
// only; the PRF output that derives passkey authorities stays on the client.
type WebAuthn struct{ w *webauthn.WebAuthn }

// RPID returns the configured RP ID (RI-5); GetRelyingParty reports it to clients before an account exists (RI-8).
func (a *WebAuthn) RPID() string { return a.w.Config.RPID }

// NewWebAuthn configures the relying party rpID (checked with rpid.Check). origins are web origins (normally only
// https://<rpID>); opaque are native-app origins such as "android:apk-key-hash:...".
func NewWebAuthn(rpID string, origins, opaque []string) (*WebAuthn, error) {
	if err := rpid.Check(rpID); err != nil {
		return nil, err
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:            rpID,
		RPDisplayName:   "Symbolon",
		RPOrigins:       origins,
		RPOpaqueOrigins: opaque,
		// No attestation: the server does not decide which authenticators users may trust.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout},
		},
	})
	if err != nil {
		return nil, err
	}
	return &WebAuthn{w}, nil
}

// user adapts an account to go-webauthn. The WebAuthn user handle is the account id (opaque, 16 bytes).
type user struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u user) WebAuthnID() []byte                         { return u.id }
func (u user) WebAuthnName() string                       { return u.name }
func (u user) WebAuthnDisplayName() string                { return u.name }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// DecodeCredentials parses stored credential JSON.
func DecodeCredentials(stored [][]byte) ([]webauthn.Credential, error) {
	out := make([]webauthn.Credential, len(stored))
	for i, b := range stored {
		if err := json.Unmarshal(b, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// BeginLogin returns assertion options and the session data to store with the challenge. challenge is derived
// by the caller from a nonce and the session kid, so the assertion binds the session key.
func (a *WebAuthn) BeginLogin(account []byte, creds []webauthn.Credential, challenge []byte) (options, session []byte, err error) {
	opts, sd, err := a.w.BeginLogin(user{id: account, creds: creds},
		webauthn.WithChallenge(challenge), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, err
	}
	return marshalPair(opts, sd)
}

// FinishLogin verifies an assertion against the stored session data and returns the used credential with
// updated counters. A sign counter that went backwards (possible clone) fails.
func (a *WebAuthn) FinishLogin(account []byte, creds []webauthn.Credential, session, assertion []byte) (*webauthn.Credential, error) {
	if err := rejectPRF(assertion); err != nil {
		return nil, err
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertion)
	if err != nil {
		return nil, errors.Join(ErrWebAuthn, err)
	}
	cred, err := a.w.ValidateLogin(user{id: account, creds: creds}, sd, parsed)
	if err != nil {
		return nil, errors.Join(ErrWebAuthn, err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, errors.Join(ErrWebAuthn, errors.New("sign counter went backwards"))
	}
	return cred, nil
}

// BeginRegistration returns creation options for a new credential of the account, the session data to store and
// the raw challenge.
func (a *WebAuthn) BeginRegistration(account []byte, handle string, existing []webauthn.Credential) (options, session, challenge []byte, err error) {
	exclude := make([]protocol.CredentialDescriptor, len(existing))
	for i, c := range existing {
		exclude[i] = c.Descriptor()
	}
	opts, sd, err := a.w.BeginRegistration(user{id: account, name: handle, creds: existing}, webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, nil, nil, err
	}
	options, session, err = marshalPair(opts, sd)
	return options, session, []byte(opts.Response.Challenge), err
}

// FinishRegistration verifies an attestation against the stored session data and returns the new credential.
func (a *WebAuthn) FinishRegistration(account []byte, handle string, session, attestation []byte) (*webauthn.Credential, error) {
	if err := rejectPRF(attestation); err != nil {
		return nil, err
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(attestation)
	if err != nil {
		return nil, errors.Join(ErrWebAuthn, err)
	}
	cred, err := a.w.CreateCredential(user{id: account, name: handle}, sd, parsed)
	if err != nil {
		return nil, errors.Join(ErrWebAuthn, err)
	}
	return cred, nil
}

// rejectPRF refuses a client response whose clientExtensionResults mention PRF at all. PRF results are the
// authority secret (spec/02 §3.2); a client must strip them before sending. Checked before any parsing so the
// secret is never processed or logged.
func rejectPRF(response []byte) error {
	var r struct {
		Ext map[string]json.RawMessage `json:"clientExtensionResults"`
	}
	if err := json.Unmarshal(response, &r); err != nil {
		return ErrWebAuthn
	}
	for k, v := range r.Ext {
		if k == "prf" {
			return ErrPRFOutput
		}
		if bytes.Contains(v, []byte(`"results"`)) {
			return ErrPRFOutput
		}
	}
	return nil
}

func marshalPair(options any, session *webauthn.SessionData) ([]byte, []byte, error) {
	o, err := json.Marshal(options)
	if err != nil {
		return nil, nil, err
	}
	s, err := json.Marshal(session)
	if err != nil {
		return nil, nil, err
	}
	return o, s, nil
}
