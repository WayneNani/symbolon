package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	symbolonv1 "github.com/WayneNani/symbolon/server/proto/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/proto/gen/symbolon/v1/symbolonv1connect"
)

const origin = "https://vault.example.org"

// env is one server against a fresh database.
type env struct {
	t   *testing.T
	db  testdb.DB
	st  *store.Store
	srv *httptest.Server
	now func() time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	wa, err := auth.NewWebAuthn([]string{auth.DefaultOrigin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, st: st, now: time.Now}
	h := api.NewHandler(api.Config{Store: st, WebAuthn: wa, Origin: origin})
	e.srv = httptest.NewServer(auth.Middleware(st.SessionByToken, auth.NewReplay(1<<16), func() time.Time { return e.now() }, h))
	t.Cleanup(e.srv.Close)
	return e
}

func randID() store.ID {
	var id store.ID
	_, _ = rand.Read(id[:])
	return id
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// invite stores a fresh invite and returns its token.
func (e *env) invite() string {
	e.t.Helper()
	token, _ := auth.NewToken()
	if _, err := e.db.Admin.Exec(context.Background(),
		"insert into app.invites (token_hash, expires_at) values ($1, now() + interval '1 hour')", auth.InviteHash(token)); err != nil {
		e.t.Fatal(err)
	}
	return token
}

// client is a device of one account: its authority keys, its session and Connect clients that sign every request.
type client struct {
	e         *env
	account   store.ID
	authority store.ID
	handle    string
	keys      *crypto.AuthorityKeys
	token     string

	auth    symbolonv1connect.AuthServiceClient
	acct    symbolonv1connect.AccountServiceClient
	vault   symbolonv1connect.VaultServiceClient
	pairing symbolonv1connect.PairingServiceClient

	genesisHash []byte
}

// anonymous returns clients without a session.
func (e *env) anonymous() *client {
	c := &client{e: e}
	c.connect()
	return c
}

func (c *client) connect() {
	hc := &http.Client{Transport: signer{c}}
	c.auth = symbolonv1connect.NewAuthServiceClient(hc, c.e.srv.URL)
	c.acct = symbolonv1connect.NewAccountServiceClient(hc, c.e.srv.URL)
	c.vault = symbolonv1connect.NewVaultServiceClient(hc, c.e.srv.URL)
	c.pairing = symbolonv1connect.NewPairingServiceClient(hc, c.e.srv.URL)
}

// signer adds the session token and a fresh request proof to every request of a client with a session.
type signer struct{ c *client }

func (s signer) RoundTrip(r *http.Request) (*http.Response, error) {
	if s.c.token == "" {
		return http.DefaultTransport.RoundTrip(r)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	token, err := auth.ParseToken(s.c.token)
	if err != nil {
		return nil, err
	}
	proof, err := auth.SignRequest(s.c.keys, r.URL.Path, token, body, s.c.e.now())
	if err != nil {
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(body))
	r2.ContentLength = int64(len(body))
	r2.Header.Set(auth.HeaderAuthorization, "Symbolon "+s.c.token)
	r2.Header.Set(auth.HeaderProof, proof)
	return http.DefaultTransport.RoundTrip(r2)
}

// signUp creates an account with a fresh device authority and returns its signed-in client.
func (e *env) signUp(handle string) *client {
	e.t.Helper()
	c := &client{e: e, account: randID(), authority: randID(), handle: handle, keys: crypto.GenerateAuthorityKeys(),
		genesisHash: randBytes(32)}
	c.connect()
	inv := e.invite()
	msg := auth.SignInMessage(origin, c.account[:], c.authority[:], auth.InviteHash(inv), c.keys.Kid())
	sig, err := c.keys.Sign(auth.LabelSignIn, msg)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := c.auth.CreateAccount(context.Background(), connect.NewRequest(&symbolonv1.CreateAccountRequest{
		InviteToken: inv, AccountId: c.account[:], Handle: handle, AuthorityId: c.authority[:],
		Bundle: c.keys.Bundle().Bytes(), Signature: sig.Bytes(),
		Genesis: &symbolonv1.LogAppend{Seq: 0, EntryHash: c.genesisHash, Entry: []byte("genesis of " + handle)},
	}))
	if err != nil {
		e.t.Fatalf("CreateAccount %s: %v", handle, err)
	}
	c.token = res.Msg.GetSessionToken()
	return c
}

// signIn performs an authority sign-in of keys (registered as authority) with sessionKeys as session bundle and
// returns a client with the new session.
func (c *client) signIn(authority store.ID, keys, sessionKeys *crypto.AuthorityKeys) (*client, error) {
	ctx := context.Background()
	anon := c.e.anonymous()
	begin, err := anon.auth.BeginAuthoritySignIn(ctx, connect.NewRequest(&symbolonv1.BeginAuthoritySignInRequest{
		AccountId: c.account[:], AuthorityId: authority[:]}))
	if err != nil {
		return nil, err
	}
	msg := auth.SignInMessage(origin, c.account[:], authority[:], begin.Msg.GetChallenge(), sessionKeys.Kid())
	asig, err := keys.Sign(auth.LabelSignIn, msg)
	if err != nil {
		return nil, err
	}
	req := &symbolonv1.FinishAuthoritySignInRequest{ChallengeId: begin.Msg.GetChallengeId(),
		SessionBundle: sessionKeys.Bundle().Bytes(), AuthoritySignature: asig.Bytes()}
	if sessionKeys != keys {
		ssig, err := sessionKeys.Sign(auth.LabelSignIn, msg)
		if err != nil {
			return nil, err
		}
		req.SessionSignature = ssig.Bytes()
	}
	res, err := anon.auth.FinishAuthoritySignIn(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	n := &client{e: c.e, account: c.account, authority: authority, handle: c.handle, keys: sessionKeys,
		token: res.Msg.GetSessionToken(), genesisHash: c.genesisHash}
	n.connect()
	return n, nil
}

// withPrivileges returns a client of the same account and keys whose new session holds only privs.
func (c *client) withPrivileges(privs ...string) *client {
	c.e.t.Helper()
	token, hash := auth.NewToken()
	_, err := c.e.st.CreateSession(context.Background(), c.account, store.NewSession{TokenHash: hash, Method: "authority",
		AuthorityID: c.authority, Bundle: c.keys.Bundle().Bytes(), Privileges: privs, TTL: time.Hour})
	if err != nil {
		c.e.t.Fatal(err)
	}
	n := *c
	n.token = token
	n.connect()
	return &n
}

// registerAuthority registers a fresh authority of kind for the account and returns its id and keys.
func (c *client) registerAuthority(kind symbolonv1.AuthorityKind) (store.ID, *crypto.AuthorityKeys) {
	c.e.t.Helper()
	id, keys := randID(), crypto.GenerateAuthorityKeys()
	_, err := c.auth.RegisterAuthority(context.Background(), connect.NewRequest(&symbolonv1.RegisterAuthorityRequest{
		AuthorityId: id[:], Kind: kind, Bundle: keys.Bundle().Bytes()}))
	if err != nil {
		c.e.t.Fatal(err)
	}
	return id, keys
}

func code(err error) connect.Code {
	if err == nil {
		return 0
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce.Code()
	}
	return connect.CodeUnknown
}

func expect(t *testing.T, what string, err error, want connect.Code) {
	t.Helper()
	if got := code(err); got != want {
		t.Errorf("%s: got %v (%v), want %v", what, got, err, want)
	}
}

// must returns v or panics: a failed setup step ends the test binary with the error and its stack.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func req[T any](m *T) *connect.Request[T] { return connect.NewRequest(m) }
