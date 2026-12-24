package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

type authServer struct{ *server }

const challengeTTL = 5 * time.Minute

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return b
}

func newID() store.ID { return id16(random(16)) }

func invalid(msg string) error { return connect.NewError(connect.CodeInvalidArgument, errors.New(msg)) }

func alreadyExists(err error) error {
	if errors.Is(err, store.ErrConflict) {
		return connect.NewError(connect.CodeAlreadyExists, errors.New("already exists"))
	}
	return err
}

func (a authServer) CreateAccount(ctx context.Context, req *connect.Request[symbolonv1.CreateAccountRequest]) (*connect.Response[symbolonv1.CreateAccountResponse], error) {
	m := req.Msg
	if m.GetGenesis().GetSeq() != 0 {
		return nil, invalid("genesis must have seq 0")
	}
	bundle, err := crypto.ParseBundle(m.GetBundle())
	if err != nil {
		return nil, invalid("invalid bundle")
	}
	if _, err := crypto.ParseSessionPublicKey(m.GetSessionKey()); err != nil {
		return nil, invalid("invalid session key")
	}
	invite := auth.InviteHash(m.GetInviteToken())
	msg := auth.SignInMessage(a.origin, m.GetAccountId(), m.GetAuthorityId(), invite, m.GetSessionKey())
	if err := auth.VerifySignIn(bundle, msg, m.GetSignature()); err != nil {
		return nil, toConnect(ctx, errSignIn)
	}
	token, hash := auth.NewToken()
	kid := bundle.Kid()
	expires, err := a.st.CreateAccount(ctx, store.NewAccount{
		InviteHash: invite, Account: id16(m.GetAccountId()), Handle: m.GetHandle(),
		AuthorityID: id16(m.GetAuthorityId()), Kid: kid[:], Bundle: m.GetBundle(),
		Genesis: store.LogAppend{Seq: 0, EntryHash: m.GetGenesis().GetEntryHash(), Entry: m.GetGenesis().GetEntry()},
		Session: store.NewSession{TokenHash: hash, Method: "account", AuthorityID: id16(m.GetAuthorityId()),
			SessionKey: m.GetSessionKey(), Privileges: store.AllPrivileges, TTL: a.ttl},
	})
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateAccountResponse{SessionToken: token, ExpiresAt: ts(expires)}), nil
}

// GetRelyingParty reports the configured RP ID and nothing else (02 RI-8). It is public and rate limited like the
// other public methods; it reads no account data.
func (a authServer) GetRelyingParty(context.Context, *connect.Request[symbolonv1.GetRelyingPartyRequest]) (*connect.Response[symbolonv1.GetRelyingPartyResponse], error) {
	return connect.NewResponse(&symbolonv1.GetRelyingPartyResponse{RpId: a.rpID}), nil
}

func (a authServer) ResolveAccount(ctx context.Context, req *connect.Request[symbolonv1.ResolveAccountRequest]) (*connect.Response[symbolonv1.ResolveAccountResponse], error) {
	id, err := a.st.ResolveAccount(ctx, req.Msg.GetHandle())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ResolveAccountResponse{AccountId: id[:]}), nil
}

// BeginAuthoritySignIn stores nothing: the challenge is a token of the server (SV-2a) that names account and
// authority, so it reveals nothing about either and nobody can occupy the account's challenge places.
func (a authServer) BeginAuthoritySignIn(ctx context.Context, req *connect.Request[symbolonv1.BeginAuthoritySignInRequest]) (*connect.Response[symbolonv1.BeginAuthoritySignInResponse], error) {
	token, c, err := a.sealChallenge(ctx, auth.Challenge{Kind: auth.KindAuthority,
		Account: id16(req.Msg.GetAccountId()), Subject: id16(req.Msg.GetAuthorityId())})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.BeginAuthoritySignInResponse{
		ChallengeId: token, Challenge: c.Tag, ExpiresAt: ts(c.Expires())}), nil
}

func (a authServer) FinishAuthoritySignIn(ctx context.Context, req *connect.Request[symbolonv1.FinishAuthoritySignInRequest]) (*connect.Response[symbolonv1.FinishAuthoritySignInResponse], error) {
	m := req.Msg
	if _, err := crypto.ParseSessionPublicKey(m.GetSessionKey()); err != nil {
		return nil, invalid("invalid session key")
	}
	c, err := a.openChallenge(ctx, auth.KindAuthority, m.GetChallengeId())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	account, authorityID := store.ID(c.Account), store.ID(c.Subject)
	_, stored, err := a.st.SigninAuthority(ctx, account, authorityID)
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	authority, err := storedBundle(ctx, stored)
	if err != nil {
		return nil, err
	}
	// The authority's signature certifies the session key (a recovery authority certifies the new device's key).
	msg := auth.SignInMessage(a.origin, account[:], authorityID[:], c.Tag, m.GetSessionKey())
	if err := auth.VerifySignIn(authority, msg, m.GetAuthoritySignature()); err != nil {
		return nil, toConnect(ctx, errSignIn)
	}
	if err := a.useChallenge(ctx, c); err != nil {
		return nil, toConnect(ctx, err)
	}
	token, hash := auth.NewToken()
	expires, err := a.st.CreateSession(ctx, account, store.NewSession{TokenHash: hash, Method: "authority",
		AuthorityID: authorityID, SessionKey: m.GetSessionKey(), Privileges: store.AllPrivileges, TTL: a.ttl})
	if err != nil { // the account may have been disabled since the challenge
		return nil, toConnect(ctx, signInErr(err))
	}
	return connect.NewResponse(&symbolonv1.FinishAuthoritySignInResponse{SessionToken: token, ExpiresAt: ts(expires)}), nil
}

// errOldFormat: the key was registered with version 0.1, before key bundles named their generation (spec/01 GN-1). Such an
// account is created anew (spec/28 CM-5); its clients get this message instead of an internal error.
var errOldFormat = connect.NewError(connect.CodeUnimplemented,
	errors.New("created with version 0.1, whose format this server does not read: create the account anew"))

// storedBundle parses a bundle from the database. It was validated at registration, so one that does not parse is of
// version 0.1 (errOldFormat) or damaged (Internal, logged).
func storedBundle(ctx context.Context, stored []byte) (*crypto.Bundle, error) {
	b, err := crypto.ParseBundle(stored)
	if err == nil {
		return b, nil
	}
	if auth.OldBundle(stored) {
		return nil, errOldFormat
	}
	return nil, toConnect(ctx, err)
}

// signInErr hides whether a challenge, account or authority exists.
func signInErr(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return errSignIn
	}
	return err
}

// webauthnLoginChallenge binds the session key into the WebAuthn challenge: the assertion certifies it.
func webauthnLoginChallenge(nonce, sessionKey []byte) []byte {
	h := crypto.Hash(crypto.Label("webauthn-login"), nonce, sessionKey)
	return h[:]
}

func (a authServer) loginCredentials(ctx context.Context, account store.ID) ([]store.Credential, error) {
	creds, err := a.st.LoginCredentials(ctx, account)
	if err != nil {
		return nil, err
	}
	if len(creds) == 0 {
		return nil, store.ErrNotFound
	}
	return creds, nil
}

func decode(creds []store.Credential) ([][]byte, map[string]store.Credential) {
	raw := make([][]byte, len(creds))
	byID := make(map[string]store.Credential, len(creds))
	for i, c := range creds {
		raw[i] = c.JSON
		byID[string(c.CredentialID)] = c
	}
	return raw, byID
}

// loginOptions returns the assertion options and go-webauthn session data of a WebAuthn login with the given
// server nonce (the challenge's tag, SV-2a) for the account's current credentials.
func (a authServer) loginOptions(account store.ID, creds []store.Credential, nonce, sessionKey []byte) (options, session []byte, err error) {
	raw, _ := decode(creds)
	parsed, err := auth.DecodeCredentials(raw)
	if err != nil {
		return nil, nil, err
	}
	return a.wa.BeginLogin(account[:], parsed, webauthnLoginChallenge(nonce, sessionKey))
}

// BeginWebAuthnLogin stores nothing: the nonce of the WebAuthn challenge is the tag of a server token that names
// the account and the session key (SV-2a, SV-3).
func (a authServer) BeginWebAuthnLogin(ctx context.Context, req *connect.Request[symbolonv1.BeginWebAuthnLoginRequest]) (*connect.Response[symbolonv1.BeginWebAuthnLoginResponse], error) {
	account := id16(req.Msg.GetAccountId())
	if _, err := crypto.ParseSessionPublicKey(req.Msg.GetSessionKey()); err != nil {
		return nil, invalid("invalid session key")
	}
	creds, err := a.loginCredentials(ctx, account)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	token, c, err := a.sealChallenge(ctx, auth.Challenge{Kind: auth.KindWebAuthnLogin, Account: account,
		SessionKey: req.Msg.GetSessionKey()})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	options, _, err := a.loginOptions(account, creds, c.Tag, c.SessionKey)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.BeginWebAuthnLoginResponse{ChallengeId: token, OptionsJson: options, Nonce: c.Tag}
	for _, cr := range creds {
		ref := &symbolonv1.WebAuthnCredentialRef{CredentialId: cr.CredentialID}
		if cr.AuthorityID != (store.ID{}) {
			ref.AuthorityId = cr.AuthorityID[:]
		}
		res.Credentials = append(res.Credentials, ref)
	}
	return connect.NewResponse(res), nil
}

// FinishWebAuthnLogin rebuilds the session data of the login from the token and the account's current credentials
// (a credential removed in between no longer signs in), verifies the assertion and records the challenge as used.
func (a authServer) FinishWebAuthnLogin(ctx context.Context, req *connect.Request[symbolonv1.FinishWebAuthnLoginRequest]) (*connect.Response[symbolonv1.FinishWebAuthnLoginResponse], error) {
	m := req.Msg
	c, err := a.openChallenge(ctx, auth.KindWebAuthnLogin, m.GetChallengeId())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	account := store.ID(c.Account)
	creds, err := a.loginCredentials(ctx, account)
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	_, session, err := a.loginOptions(account, creds, c.Tag, c.SessionKey)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	raw, byID := decode(creds)
	parsed, err := auth.DecodeCredentials(raw)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	cred, err := a.wa.FinishLogin(account[:], parsed, session, m.GetAssertionJson())
	if errors.Is(err, auth.ErrPRFOutput) {
		return nil, toConnect(ctx, err)
	}
	if err != nil {
		logFailure(ctx, "webauthn login", err)
		return nil, toConnect(ctx, errSignIn)
	}
	if err := a.useChallenge(ctx, c); err != nil {
		return nil, toConnect(ctx, err)
	}
	updated, _ := json.Marshal(cred) // plain data (byte slices, strings, numbers, bools): cannot fail
	stored := byID[string(cred.ID)]
	token, hash := auth.NewToken()
	expires, err := a.st.LoginSession(ctx, account, store.Credential{CredentialID: stored.CredentialID, JSON: updated},
		store.NewSession{TokenHash: hash, Method: "webauthn", CredentialID: stored.CredentialID,
			SessionKey: c.SessionKey, Privileges: store.AllPrivileges, TTL: a.ttl})
	if err != nil { // the account may have been disabled since the challenge
		return nil, toConnect(ctx, signInErr(err))
	}
	return connect.NewResponse(&symbolonv1.FinishWebAuthnLoginResponse{
		SessionToken: token, ExpiresAt: ts(expires), CredentialId: stored.CredentialID}), nil
}

func (a authServer) BeginWebAuthnRegistration(ctx context.Context, req *connect.Request[symbolonv1.BeginWebAuthnRegistrationRequest]) (*connect.Response[symbolonv1.BeginWebAuthnRegistrationResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	handle, err := a.st.AccountHandle(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	existing, err := a.st.AccountCredentials(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	raw, _ := decode(existing)
	parsed, err := auth.DecodeCredentials(raw)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	options, session, challenge, err := a.wa.BeginRegistration(id.Account[:], handle, parsed)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	c := store.Challenge{ID: newID(), Kind: "webauthn-register", Account: id.Account, Challenge: challenge, Data: session}
	if len(req.Msg.GetAuthorityId()) == 16 {
		c.AuthorityID = id16(req.Msg.GetAuthorityId())
	}
	if _, err := a.st.CreateChallenge(ctx, c, challengeTTL); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.BeginWebAuthnRegistrationResponse{ChallengeId: c.ID[:], OptionsJson: options}), nil
}

func (a authServer) FinishWebAuthnRegistration(ctx context.Context, req *connect.Request[symbolonv1.FinishWebAuthnRegistrationRequest]) (*connect.Response[symbolonv1.FinishWebAuthnRegistrationResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	c, err := a.st.TakeChallenge(ctx, id16(req.Msg.GetChallengeId()), "webauthn-register")
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if c.Account != id.Account {
		return nil, toConnect(ctx, store.ErrNotFound) // another account's ceremony: indistinguishable from a missing one
	}
	handle, err := a.st.AccountHandle(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	cred, err := a.wa.FinishRegistration(id.Account[:], handle, c.Data, req.Msg.GetAttestationJson())
	if errors.Is(err, auth.ErrPRFOutput) {
		return nil, toConnect(ctx, err)
	}
	if err != nil {
		logFailure(ctx, "webauthn registration", err)
		return nil, invalid("registration failed")
	}
	stored, _ := json.Marshal(cred) // plain data (byte slices, strings, numbers, bools): cannot fail
	if err := a.st.AddCredential(ctx, id, store.Credential{CredentialID: cred.ID, AuthorityID: c.AuthorityID, JSON: stored}); err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.FinishWebAuthnRegistrationResponse{CredentialId: cred.ID}), nil
}

var authorityKinds = map[symbolonv1.AuthorityKind]string{
	symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE:    "device",
	symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY:   "passkey",
	symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY:  "recovery",
	symbolonv1.AuthorityKind_AUTHORITY_KIND_EMERGENCY: "emergency",
}

func (a authServer) RegisterAuthority(ctx context.Context, req *connect.Request[symbolonv1.RegisterAuthorityRequest]) (*connect.Response[symbolonv1.RegisterAuthorityResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	bundle, err := crypto.ParseBundle(req.Msg.GetBundle())
	if err != nil {
		return nil, invalid("invalid bundle")
	}
	kid := bundle.Kid()
	err = a.st.RegisterAuthority(ctx, id, id16(req.Msg.GetAuthorityId()), authorityKinds[req.Msg.GetKind()], kid[:], req.Msg.GetBundle())
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.RegisterAuthorityResponse{Kid: kid[:]}), nil
}

func (a authServer) RevokeAuthority(ctx context.Context, req *connect.Request[symbolonv1.RevokeAuthorityRequest]) (*connect.Response[symbolonv1.RevokeAuthorityResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := a.st.RevokeAuthority(ctx, id, id16(req.Msg.GetAuthorityId())); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.RevokeAuthorityResponse{}), nil
}

// authorityKindOf maps the stored kinds back (the database CHECK admits no others).
var authorityKindOf = map[string]symbolonv1.AuthorityKind{
	"device":    symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE,
	"passkey":   symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY,
	"recovery":  symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY,
	"emergency": symbolonv1.AuthorityKind_AUTHORITY_KIND_EMERGENCY,
}

// ListAuthorities lists what can sign in to the caller's account, for the comparison with the account log on the
// clients (spec/02 LC-2, spec/05 RV-8).
func (a authServer) ListAuthorities(ctx context.Context, req *connect.Request[symbolonv1.ListAuthoritiesRequest]) (*connect.Response[symbolonv1.ListAuthoritiesResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	as, cs, more, err := a.st.ListAuthorities(ctx, id, id16(m.GetAfterAuthorityId()), optHash(m.GetAfterCredentialId()),
		pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListAuthoritiesResponse{HasMore: more}
	for _, x := range as {
		res.Authorities = append(res.Authorities, &symbolonv1.RegisteredAuthority{AuthorityId: optID(x.ID),
			Kind: authorityKindOf[x.Kind], Kid: x.Kid, RegisteredAt: ts(x.Registered)})
	}
	for _, c := range cs {
		res.Credentials = append(res.Credentials, &symbolonv1.RegisteredCredential{CredentialId: c.ID,
			AuthorityId: optID(c.Authority), RegisteredAt: ts(c.Registered)})
	}
	return connect.NewResponse(res), nil
}

// RevokeCredential removes a login-only credential of the caller's account and ends its sessions (spec/05 RV-6). Like
// RevokeAuthority it is a claim of the account's session: the server cannot read the account log (OI-29), and clients
// refuse a removed credential by the log alone.
func (a authServer) RevokeCredential(ctx context.Context, req *connect.Request[symbolonv1.RevokeCredentialRequest]) (*connect.Response[symbolonv1.RevokeCredentialResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := a.st.RevokeCredential(ctx, id, req.Msg.GetCredentialId()); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.RevokeCredentialResponse{}), nil
}

func (a authServer) SignOut(ctx context.Context, _ *connect.Request[symbolonv1.SignOutRequest]) (*connect.Response[symbolonv1.SignOutResponse], error) {
	s, _ := auth.SessionFrom(ctx) // the interceptor admits only authenticated callers
	id := store.Identity{Account: s.Account, Machine: s.Machine, Privileges: s.Privileges}
	if err := a.st.RevokeSession(ctx, id, s.TokenHash); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.SignOutResponse{}), nil
}

// logFailure records why a ceremony failed; the client only learns that it did.
func logFailure(ctx context.Context, what string, err error) {
	slog.WarnContext(ctx, what+" failed", "err", err)
}
