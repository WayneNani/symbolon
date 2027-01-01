package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	stdsync "sync"
	"sync/atomic"
	"time"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Labels and headers of server sessions (spec/05 §17).
const (
	labelSignIn  = "server-signin"
	labelRequest = "server-request"
	headerAuth   = "Authorization"
	headerProof  = "Symbolon-Proof"
	authScheme   = "Symbolon "
	tokenSize    = 32
	nonceSize    = 16
)

// Signer signs sign-in messages with an authority (*crypto.AuthorityKeys implements it).
type Signer interface {
	Sign(label string, msg []byte) (*crypto.Signature, error)
}

// Session is a sync.Transport bound to one server session of one account (or to none, see Client.Anonymous).
// Every request carries the session token and a proof signed with the session's Ed25519 key over the procedure,
// the token hash, the time, a fresh nonce and the body hash (spec/05 §17). A session created by SignIn or
// CreateAccount signs in again with the same authority when the server ends it (expiry after at most 7 days) and
// repeats the refused request once. A Session is safe for concurrent use.
type Session struct {
	c   *Client
	svc services

	mu        stdsync.Mutex
	account   sync.ID
	authority sync.ID
	signer    Signer
	machine   bool // a machine session: renew signs in as the machine (SV-9)
	token     []byte
	key       *crypto.SessionKey
	expires   time.Time

	ahead   atomic.Pointer[answers] // what Ahead holds, nil outside a sync
	changes atomic.Uint64           // counts what ends held answers
}

var _ sync.Transport = (*Session)(nil)

// Account returns the session's account (the zero id for an anonymous transport).
func (s *Session) Account() sync.ID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.account
}

// Expires returns when the server ends the current session (zero for an anonymous transport).
func (s *Session) Expires() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expires
}

// credentials returns the token and session key, or nil for a request without a session.
func (s *Session) credentials() ([]byte, *crypto.SessionKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token, s.key
}

// signInMsg is the message every sign-in signature covers (spec/05 §17 SignIn).
type signInMsg struct {
	V          uint64 `cbor:"v"`
	Server     string `cbor:"server"`
	Account    []byte `cbor:"account"`
	Authority  []byte `cbor:"authority"`
	Challenge  []byte `cbor:"challenge"`
	SessionKey []byte `cbor:"session_key"`
}

// signIn returns the signature of signer over the sign-in message for a fresh session key.
func (c *Client) signIn(signer Signer, account, authority sync.ID, challenge []byte,
	key *crypto.SessionKey) ([]byte, error) {
	msg := must(cbor.Marshal(signInMsg{V: 1, Server: c.origin, Account: account[:], Authority: authority[:],
		Challenge: challenge, SessionKey: key.Public().Bytes()}))
	sig, err := signer.Sign(labelSignIn, msg)
	if err != nil {
		return nil, err
	}
	return sig.Bytes(), nil
}

// SignIn signs in with an authority registered for the account (spec/05 §17 SV-2) and returns a session bound to
// a fresh session key. A recovery or passkey authority signing in for a new device passes that authority's
// signer: it certifies the new device's session key (§4 step 7).
func (c *Client) SignIn(ctx context.Context, account, authority sync.ID, signer Signer) (*Session, error) {
	s := c.newSession()
	s.account, s.authority, s.signer = account, authority, signer
	if err := s.renew(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// renew performs an authority (or machine) sign-in with the session's signer and replaces the token and key.
func (s *Session) renew(ctx context.Context) error {
	if s.isMachine() {
		return s.renewMachine(ctx)
	}
	c := s.c
	account, authority := s.Account(), s.authorityID()
	begin, err := unary(ctx, c.anon, c.anon.svc.auth.BeginAuthoritySignIn,
		&symbolonv1.BeginAuthoritySignInRequest{AccountId: account[:], AuthorityId: authority[:]})
	if err != nil {
		return err
	}
	key := crypto.GenerateSessionKey()
	sig, err := c.signIn(s.signer, account, authority, begin.GetChallenge(), key)
	if err != nil {
		return err
	}
	res, err := unary(ctx, c.anon, c.anon.svc.auth.FinishAuthoritySignIn, &symbolonv1.FinishAuthoritySignInRequest{
		ChallengeId: begin.GetChallengeId(), AuthoritySignature: sig, SessionKey: key.Public().Bytes()})
	if err != nil {
		return err
	}
	return s.set(res.GetSessionToken(), key, res.GetExpiresAt().AsTime())
}

func (s *Session) authorityID() sync.ID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authority
}

// set installs a session token (base64url as the server returns it) and its key.
func (s *Session) set(token string, key *crypto.SessionKey, expires time.Time) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return ErrProtocol
	}
	if len(raw) != tokenSize {
		return ErrProtocol
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token, s.key, s.expires = raw, key, expires
	return nil
}

// CreateAccount creates the account of a genesis entry with a single-use invite (spec/05 §1 step 6, §17 SV-4) and
// returns a session of its first device. The genesis names the account and the first device authority; signer
// must be that authority. The server stores the genesis as account-log seq 0, so the caller does not append it
// again (an identical append is accepted anyway, see Session.AppendLog).
func (c *Client) CreateAccount(ctx context.Context, invite, handle string, genesis *logs.Entry,
	signer Signer) (*Session, error) {
	g, err := genesisAuthority(genesis)
	if err != nil {
		return nil, err
	}
	account := genesis.Log.ID
	key := crypto.GenerateSessionKey()
	ih := crypto.Hash(crypto.Label("invite"), []byte(invite))
	sig, err := c.signIn(signer, account, g.ID, ih[:], key)
	if err != nil {
		return nil, err
	}
	h := genesis.Hash()
	res, err := unary(ctx, c.anon, c.anon.svc.auth.CreateAccount, &symbolonv1.CreateAccountRequest{
		InviteToken: invite, AccountId: account[:], Handle: handle, AuthorityId: g.ID[:], Bundle: g.Bundle.B.Bytes(),
		Genesis:   &symbolonv1.LogAppend{Seq: 0, EntryHash: h[:], Entry: genesis.Encode()},
		Signature: sig, SessionKey: key.Public().Bytes()})
	if err != nil {
		return nil, err
	}
	s := c.newSession()
	s.account, s.authority, s.signer = account, g.ID, signer
	if err := s.set(res.GetSessionToken(), key, res.GetExpiresAt().AsTime()); err != nil {
		return nil, err
	}
	return s, nil
}

// genesisAuthority returns the first device authority of an account-log genesis entry (sync.ErrInvalid for a nil
// entry or anything but an account-log genesis).
func genesisAuthority(e *logs.Entry) (*logs.AuthorityRecord, error) {
	if e == nil {
		return nil, sync.ErrInvalid
	}
	if e.Log.Kind != logs.KindAccount {
		return nil, sync.ErrInvalid
	}
	if e.Seq != 0 {
		return nil, sync.ErrInvalid
	}
	if e.Type != logs.TypeGenesis {
		return nil, sync.ErrInvalid
	}
	var b logs.GenesisBody
	if err := cbor.Unmarshal(e.Body, &b); err != nil {
		return nil, sync.ErrInvalid
	}
	return &b.Authority, nil // a decoded bundle is parsed and never nil (logs.Key)
}

// kinds maps authority kinds of the account log to the server's.
var kinds = map[logs.AuthorityKind]symbolonv1.AuthorityKind{
	logs.AuthorityDevice:    symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE,
	logs.AuthorityPasskey:   symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY,
	logs.AuthorityRecovery:  symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY,
	logs.AuthorityEmergency: symbolonv1.AuthorityKind_AUTHORITY_KIND_EMERGENCY,
}

// RegisterAuthority records an authority the account log lists, so that it can sign in (spec/05 §1 step 6, PR-5,
// §4 step 7). AppendLog calls it for every add-authority entry it uploads; registering the same authority again
// succeeds.
func (s *Session) RegisterAuthority(ctx context.Context, id sync.ID, kind logs.AuthorityKind,
	bundle *crypto.Bundle) error {
	k, ok := kinds[kind]
	if !ok {
		return sync.ErrInvalid
	}
	if bundle == nil {
		return sync.ErrInvalid
	}
	_, err := unary(ctx, s, s.svc.auth.RegisterAuthority, &symbolonv1.RegisterAuthorityRequest{
		AuthorityId: id[:], Kind: k, Bundle: bundle.Bytes()})
	return ignore(err, sync.ErrConflict)
}

// RevokeAuthority marks an authority removed at the server, removes its passkey credentials and ends every
// session it created (spec/05 §4 step 9, §6), including this one if it signed this session in.
func (s *Session) RevokeAuthority(ctx context.Context, id sync.ID) error {
	_, err := unary(ctx, s, s.svc.auth.RevokeAuthority, &symbolonv1.RevokeAuthorityRequest{AuthorityId: id[:]})
	return err
}

// RevokeCredential removes a login-only passkey credential of the account at the server and ends every session it
// signed in (spec/05 §7, RV-6). The server answers sync.ErrNotFound for a credential it does not hold as a login-only
// credential of this account (removed already, or the credential of a passkey authority, which goes with
// RevokeAuthority).
func (s *Session) RevokeCredential(ctx context.Context, credentialID []byte) error {
	_, err := unary(ctx, s, s.svc.auth.RevokeCredential, &symbolonv1.RevokeCredentialRequest{CredentialId: credentialID})
	return err
}

// Bounds of ListAuthorities: an account has a few authorities; a server that lists more than this many pages is not
// read to the end (sync.Registrations.Truncated).
const (
	authorityPage  = 256
	authorityPages = 16
)

// ListAuthorities returns the authorities and WebAuthn credentials that can sign in to the account, as the server
// reports them (spec/02 LC-2).
func (s *Session) ListAuthorities(ctx context.Context) (sync.Registrations, error) {
	var out sync.Registrations
	req := &symbolonv1.ListAuthoritiesRequest{PageSize: authorityPage}
	for range authorityPages {
		res, err := unary(ctx, s, s.svc.auth.ListAuthorities, req)
		if err != nil {
			return sync.Registrations{}, err
		}
		next := &symbolonv1.ListAuthoritiesRequest{PageSize: authorityPage, AfterAuthorityId: req.GetAfterAuthorityId(),
			AfterCredentialId: req.GetAfterCredentialId()}
		for _, a := range res.GetAuthorities() {
			r, err := registeredAuthority(a, next.GetAfterAuthorityId())
			if err != nil {
				return sync.Registrations{}, err
			}
			out.Authorities = append(out.Authorities, r)
			next.AfterAuthorityId = a.GetAuthorityId()
		}
		for _, c := range res.GetCredentials() {
			r, err := registeredCredential(c, next.GetAfterCredentialId())
			if err != nil {
				return sync.Registrations{}, err
			}
			out.Credentials = append(out.Credentials, r)
			next.AfterCredentialId = c.GetCredentialId()
		}
		again, err := more(res.GetHasMore(), len(res.GetAuthorities())+len(res.GetCredentials()), true)
		if err != nil {
			return sync.Registrations{}, err
		}
		if !again {
			return out, nil
		}
		req = next
	}
	out.Truncated = true
	return out, nil
}

// registeredAuthority converts a listed authority; its id must follow the previous one (after), so that pages
// advance.
func registeredAuthority(a *symbolonv1.RegisteredAuthority, after []byte) (sync.RegisteredAuthority, error) {
	id, err := toID(a.GetAuthorityId())
	if err != nil {
		return sync.RegisteredAuthority{}, err
	}
	if bytes.Compare(id[:], after) <= 0 {
		return sync.RegisteredAuthority{}, ErrProtocol
	}
	out := sync.RegisteredAuthority{ID: id, Registered: a.GetRegisteredAt().AsTime()}
	if len(a.GetKid()) != len(out.Kid) {
		return sync.RegisteredAuthority{}, ErrProtocol
	}
	copy(out.Kid[:], a.GetKid())
	for k, v := range kinds {
		if v == a.GetKind() {
			out.Kind = k
		}
	}
	return out, nil
}

// registeredCredential converts a listed credential, as registeredAuthority.
func registeredCredential(c *symbolonv1.RegisteredCredential, after []byte) (sync.RegisteredCredential, error) {
	if bytes.Compare(c.GetCredentialId(), after) <= 0 {
		return sync.RegisteredCredential{}, ErrProtocol
	}
	if len(c.GetCredentialId()) > 1023 {
		return sync.RegisteredCredential{}, ErrProtocol
	}
	out := sync.RegisteredCredential{ID: c.GetCredentialId(), Registered: c.GetRegisteredAt().AsTime()}
	return out, optionalID(&out.Authority, c.GetAuthorityId())
}

// SignOut ends the session at the server and forgets its credentials; the session no longer renews itself.
func (s *Session) SignOut(ctx context.Context) error {
	_, err := unary(ctx, s, s.svc.auth.SignOut, &symbolonv1.SignOutRequest{})
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token, s.key, s.signer, s.expires = nil, nil, nil, time.Time{}
	return err
}

// unary performs one call. A call refused as unauthenticated on a session that can sign in again is repeated once
// after a new sign-in, unless the server refused it for the time of the request proof (SV-11): a new session would
// be refused the same way, so that is ErrClock with the difference the server claims.
func unary[Req, Res any](ctx context.Context, s *Session,
	fn func(context.Context, *Req) (*Res, error), msg *Req) (*Res, error) {
	return held(ctx, s, msg, func() (*Res, error) { return call(ctx, s, fn, msg) })
}

func call[Req, Res any](ctx context.Context, s *Session,
	fn func(context.Context, *Req) (*Res, error), msg *Req) (*Res, error) {
	res, err := fn(ctx, msg)
	_, clock := clockRefusal(err)
	if unauthenticated(err) && !clock {
		if s.renewed(ctx) {
			res, err = fn(ctx, msg)
		}
	}
	if server, clock := clockRefusal(err); clock {
		return nil, clockError(server, s.c.now(), err)
	}
	if err != nil {
		if err = mapErr(err); s.isMachine() {
			err = unreachable(err)
		}
		return nil, err
	}
	return res, nil
}

// renewed signs in again if the session has a signer and reports whether that succeeded.
func (s *Session) renewed(ctx context.Context) bool {
	s.mu.Lock()
	can := s.signer != nil
	s.mu.Unlock()
	if !can {
		return false
	}
	return s.renew(ctx) == nil
}

// ignore returns nil for an error that matches target.
func ignore(err, target error) error {
	if errors.Is(err, target) {
		return nil
	}
	return err
}

// signer is the HTTP transport of a session: it adds the session token and a request proof to every request of a
// session with credentials and bounds every response body.
type signer struct {
	s    *Session
	base http.RoundTripper
	max  int64
}

// RoundTrip implements http.RoundTripper.
func (t *signer) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.send(r)
	if err != nil {
		return nil, err
	}
	if res.ContentLength > t.max {
		_ = res.Body.Close()
		return nil, ErrLimit
	}
	res.Body = &limited{r: res.Body, max: t.max}
	return res, nil
}

// send sends r, signed if the session has credentials. A signed request that the server's limit per client address
// refuses (429 with Retry-After) is sent again after that time with a new proof, as long as the timeout of the request
// allows: the first sync of a large vault and an import need more requests than the limit takes at once.
func (t *signer) send(r *http.Request) (*http.Response, error) {
	token, key := t.s.credentials()
	if token == nil {
		return t.base.RoundTrip(r)
	}
	for {
		signed, err := t.sign(r, token, key)
		if err != nil {
			return nil, err
		}
		res, err := t.base.RoundTrip(signed)
		if err != nil {
			return nil, err
		}
		wait := retryAfter(res)
		if deadline, ok := r.Context().Deadline(); wait == 0 || (ok && time.Until(deadline) <= wait) {
			return res, nil
		}
		_, _ = io.CopyN(io.Discard, res.Body, 1<<10) // a body read to its end keeps the connection
		_ = res.Body.Close()
		select {
		case <-time.After(wait):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		signed.Body = must(signed.GetBody())
		r = signed
	}
}

// retryAfter returns how long a 429 answer asks to wait, at least a second, or 0 for every other answer.
func retryAfter(res *http.Response) time.Duration {
	if res.StatusCode != http.StatusTooManyRequests {
		return 0
	}
	n, err := strconv.ParseUint(res.Header.Get("Retry-After"), 10, 16)
	if err != nil {
		return 0
	}
	return time.Duration(max(n, 1)) * time.Second
}

// sign returns a copy of r with the Authorization and Symbolon-Proof headers (spec/05 §17).
func (t *signer) sign(r *http.Request, token []byte, key *crypto.SessionKey) (*http.Request, error) {
	var body []byte
	if r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
		_ = r.Body.Close()
		if err != nil {
			return nil, err
		}
		body = b
	}
	if len(body) > maxRequest {
		return nil, sync.ErrTooLarge
	}
	proof := proofHeader(key, r.URL.Path, token, body, t.s.c.now())
	out := r.Clone(r.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	out.ContentLength = int64(len(body))
	out.Header.Set(headerAuth, authScheme+base64.RawURLEncoding.EncodeToString(token))
	out.Header.Set(headerProof, proof)
	return out, nil
}

// requestProof is what the session key signs for every request (spec/05 §17 RequestProof).
type requestProof struct {
	V         uint64 `cbor:"v"`
	Procedure string `cbor:"procedure"`
	Token     []byte `cbor:"token"`
	Time      uint64 `cbor:"time"`
	Nonce     []byte `cbor:"nonce"`
	Body      []byte `cbor:"body"`
}

// proofWire is the CBOR in the Symbolon-Proof header.
type proofWire struct {
	Time  uint64 `cbor:"time"`
	Nonce []byte `cbor:"nonce"`
	Sig   []byte `cbor:"sig"`
}

// proofMessage returns the encoded RequestProof for a token hash and a body hash.
func proofMessage(procedure string, tokenHash []byte, t uint64, nonce, bodyHash []byte) []byte {
	return must(cbor.Marshal(requestProof{V: 1, Procedure: procedure, Token: tokenHash, Time: t, Nonce: nonce,
		Body: bodyHash}))
}

// proofHeader returns the Symbolon-Proof header value for a request.
func proofHeader(key *crypto.SessionKey, procedure string, token, body []byte, now time.Time) string {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error (Go >= 1.24)
	t := uint64(max(now.Unix(), 0))
	th := crypto.Hash(crypto.Label("session-token"), token)
	bh := crypto.Hash(crypto.Label("request-body"), body)
	sig := must(key.Sign(labelRequest, proofMessage(procedure, th[:], t, nonce, bh[:])))
	return base64.RawURLEncoding.EncodeToString(must(cbor.Marshal(proofWire{Time: t, Nonce: nonce, Sig: sig})))
}

// must panics on errors that fixed structures and checked keys cannot produce.
func must[T any](v T, err error) T {
	if err != nil {
		panic("client: internal invariant violated")
	}
	return v
}

// toID converts an identifier from the server.
func toID(b []byte) (sync.ID, error) {
	var id sync.ID
	if len(b) != len(id) {
		return id, ErrProtocol
	}
	copy(id[:], b)
	return id, nil
}
