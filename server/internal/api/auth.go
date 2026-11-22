package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
	symbolonv1 "github.com/WayneNani/symbolon/server/proto/gen/symbolon/v1"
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
	invite := auth.InviteHash(m.GetInviteToken())
	msg := auth.SignInMessage(a.origin, m.GetAccountId(), m.GetAuthorityId(), invite, bundle.Kid())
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
			Bundle: m.GetBundle(), Privileges: store.AllPrivileges, TTL: a.ttl},
	})
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateAccountResponse{SessionToken: token, ExpiresAt: ts(expires)}), nil
}

func (a authServer) ResolveAccount(ctx context.Context, req *connect.Request[symbolonv1.ResolveAccountRequest]) (*connect.Response[symbolonv1.ResolveAccountResponse], error) {
	id, err := a.st.ResolveAccount(ctx, req.Msg.GetHandle())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ResolveAccountResponse{AccountId: id[:]}), nil
}

func (a authServer) BeginAuthoritySignIn(ctx context.Context, req *connect.Request[symbolonv1.BeginAuthoritySignInRequest]) (*connect.Response[symbolonv1.BeginAuthoritySignInResponse], error) {
	c := store.Challenge{ID: newID(), Kind: "authority", Account: id16(req.Msg.GetAccountId()),
		AuthorityID: id16(req.Msg.GetAuthorityId()), Challenge: random(32)}
	expires, err := a.st.CreateChallenge(ctx, c, challengeTTL)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.BeginAuthoritySignInResponse{
		ChallengeId: c.ID[:], Challenge: c.Challenge, ExpiresAt: ts(expires)}), nil
}

func (a authServer) FinishAuthoritySignIn(ctx context.Context, req *connect.Request[symbolonv1.FinishAuthoritySignInRequest]) (*connect.Response[symbolonv1.FinishAuthoritySignInResponse], error) {
	m := req.Msg
	session, err := crypto.ParseBundle(m.GetSessionBundle())
	if err != nil {
		return nil, invalid("invalid session bundle")
	}
	c, err := a.st.TakeChallenge(ctx, id16(m.GetChallengeId()), "authority")
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	_, stored, err := a.st.SigninAuthority(ctx, c.Account, c.AuthorityID)
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	authority, err := crypto.ParseBundle(stored)
	if err != nil {
		return nil, toConnect(ctx, err) // stored bundles were validated at registration
	}
	msg := auth.SignInMessage(a.origin, c.Account[:], c.AuthorityID[:], c.Challenge, session.Kid())
	if err := auth.VerifySignIn(authority, msg, m.GetAuthoritySignature()); err != nil {
		return nil, toConnect(ctx, errSignIn)
	}
	// A different session bundle (a recovery authority signing in for a new device) proves possession too.
	if session.Kid() != authority.Kid() {
		if err := auth.VerifySignIn(session, msg, m.GetSessionSignature()); err != nil {
			return nil, toConnect(ctx, errSignIn)
		}
	}
	token, hash := auth.NewToken()
	expires, err := a.st.CreateSession(ctx, c.Account, store.NewSession{TokenHash: hash, Method: "authority",
		AuthorityID: c.AuthorityID, Bundle: m.GetSessionBundle(), Privileges: store.AllPrivileges, TTL: a.ttl})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.FinishAuthoritySignInResponse{SessionToken: token, ExpiresAt: ts(expires)}), nil
}

// signInErr hides whether a challenge, account or authority exists.
func signInErr(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return errSignIn
	}
	return err
}

// webauthnLoginChallenge binds the session key into the WebAuthn challenge.
func webauthnLoginChallenge(nonce, sessionKid []byte) []byte {
	h := crypto.Hash(crypto.Label("webauthn-login"), nonce, sessionKid)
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

func (a authServer) BeginWebAuthnLogin(ctx context.Context, req *connect.Request[symbolonv1.BeginWebAuthnLoginRequest]) (*connect.Response[symbolonv1.BeginWebAuthnLoginResponse], error) {
	account := id16(req.Msg.GetAccountId())
	creds, err := a.loginCredentials(ctx, account)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	raw, _ := decode(creds)
	parsed, err := auth.DecodeCredentials(raw)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	challenge := webauthnLoginChallenge(random(32), req.Msg.GetSessionKid())
	options, session, err := a.wa.BeginLogin(account[:], parsed, challenge)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	c := store.Challenge{ID: newID(), Kind: "webauthn-login", Account: account, SessionKid: req.Msg.GetSessionKid(),
		Challenge: challenge, Data: session}
	if _, err := a.st.CreateChallenge(ctx, c, challengeTTL); err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.BeginWebAuthnLoginResponse{ChallengeId: c.ID[:], OptionsJson: options}
	for _, cr := range creds {
		ref := &symbolonv1.WebAuthnCredentialRef{CredentialId: cr.CredentialID}
		if cr.AuthorityID != (store.ID{}) {
			ref.AuthorityId = cr.AuthorityID[:]
		}
		res.Credentials = append(res.Credentials, ref)
	}
	return connect.NewResponse(res), nil
}

func (a authServer) FinishWebAuthnLogin(ctx context.Context, req *connect.Request[symbolonv1.FinishWebAuthnLoginRequest]) (*connect.Response[symbolonv1.FinishWebAuthnLoginResponse], error) {
	m := req.Msg
	session, err := crypto.ParseBundle(m.GetSessionBundle())
	if err != nil {
		return nil, invalid("invalid session bundle")
	}
	c, err := a.st.TakeChallenge(ctx, id16(m.GetChallengeId()), "webauthn-login")
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	kid := session.Kid()
	if string(kid[:]) != string(c.SessionKid) {
		return nil, toConnect(ctx, errSignIn)
	}
	msg := auth.SignInMessage(a.origin, c.Account[:], nil, c.Challenge, kid)
	if err := auth.VerifySignIn(session, msg, m.GetSessionSignature()); err != nil {
		return nil, toConnect(ctx, errSignIn)
	}
	creds, err := a.loginCredentials(ctx, c.Account)
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	raw, byID := decode(creds)
	parsed, err := auth.DecodeCredentials(raw)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	cred, err := a.wa.FinishLogin(c.Account[:], parsed, c.Data, m.GetAssertionJson())
	if errors.Is(err, auth.ErrPRFOutput) {
		return nil, toConnect(ctx, err)
	}
	if err != nil {
		logFailure(ctx, "webauthn login", err)
		return nil, toConnect(ctx, errSignIn)
	}
	updated, err := json.Marshal(cred)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	stored := byID[string(cred.ID)]
	token, hash := auth.NewToken()
	expires, err := a.st.LoginSession(ctx, c.Account, store.Credential{CredentialID: stored.CredentialID, JSON: updated},
		store.NewSession{TokenHash: hash, Method: "webauthn", CredentialID: stored.CredentialID,
			Bundle: m.GetSessionBundle(), Privileges: store.AllPrivileges, TTL: a.ttl})
	if err != nil {
		return nil, toConnect(ctx, err)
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
	if err == nil && c.Account != id.Account {
		err = store.ErrNotFound // another account's ceremony: indistinguishable from a missing one
	}
	if err != nil {
		return nil, toConnect(ctx, err)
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
	stored, err := json.Marshal(cred)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := a.st.AddCredential(ctx, id, store.Credential{CredentialID: cred.ID, AuthorityID: c.AuthorityID, JSON: stored}); err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.FinishWebAuthnRegistrationResponse{CredentialId: cred.ID}), nil
}

var authorityKinds = map[symbolonv1.AuthorityKind]string{
	symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE:   "device",
	symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY:  "passkey",
	symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY: "recovery",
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

func (a authServer) SignOut(ctx context.Context, _ *connect.Request[symbolonv1.SignOutRequest]) (*connect.Response[symbolonv1.SignOutResponse], error) {
	s, _ := auth.SessionFrom(ctx) // the interceptor admits only authenticated callers
	id := store.Identity{Account: s.Account, Privileges: s.Privileges}
	if err := a.st.RevokeSession(ctx, id, s.TokenHash); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.SignOutResponse{}), nil
}

// logFailure records why a ceremony failed; the client only learns that it did.
func logFailure(ctx context.Context, what string, err error) {
	slog.WarnContext(ctx, what+" failed", "err", err)
}
