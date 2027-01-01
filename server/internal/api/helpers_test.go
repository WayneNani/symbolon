package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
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
	return newEnvWith(t, nil)
}

// newEnvWith is newEnv with a changed handler configuration.
func newEnvWith(t *testing.T, configure func(*api.Config)) *env {
	t.Helper()
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	wa, err := auth.NewWebAuthn(auth.DefaultRPID, []string{auth.DefaultOrigin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, st: st, now: time.Now}
	cfg := api.Config{Store: st, WebAuthn: wa, Origin: origin, ShareLinks: true, RequestLinks: true, MailConfirm: true,
		PushOrigins: []string{pushOrigin}, Log: testLog(st, func() time.Time { return e.now() }), IdP: testIdPIssuers(),
		Now: func() time.Time { return e.now() }}
	if configure != nil {
		configure(&cfg)
	}
	h := api.NewHandler(cfg)
	e.srv = httptest.NewServer(auth.Middleware(st, func() time.Time { return e.now() }, h))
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

// client is a device of one account: its authority keys, its session (token and Ed25519 session key) and Connect
// clients that sign every request.
type client struct {
	e         *env
	account   store.ID
	authority store.ID
	handle    string
	keys      *crypto.AuthorityKeys
	session   *crypto.SessionKey
	token     string

	auth    symbolonv1connect.AuthServiceClient
	acct    symbolonv1connect.AccountServiceClient
	vault   symbolonv1connect.VaultServiceClient
	pairing symbolonv1connect.PairingServiceClient
	machine symbolonv1connect.MachineServiceClient
	share   symbolonv1connect.SharingServiceClient
	links   symbolonv1connect.ShareLinkServiceClient
	rlinks  symbolonv1connect.RequestLinkServiceClient
	privacy symbolonv1connect.PrivacyServiceClient
	attach  symbolonv1connect.AttachmentServiceClient
	emerg   symbolonv1connect.EmergencyServiceClient
	relay   symbolonv1connect.OrgRelayServiceClient
	push    symbolonv1connect.PushServiceClient
	access  symbolonv1connect.AccessServiceClient
	agents  symbolonv1connect.AgentServiceClient
	tlog    symbolonv1connect.TransparencyServiceClient
	idp     symbolonv1connect.IdPServiceClient
	sync    symbolonv1connect.SyncServiceClient

	genesisHash []byte
	reads       func(method string, request []byte, status int, response []byte) // sees every request of the client
	together    map[string]bool                                                  // if not nil: methods sent in a Write, set to true once sent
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
	c.machine = symbolonv1connect.NewMachineServiceClient(hc, c.e.srv.URL)
	c.share = symbolonv1connect.NewSharingServiceClient(hc, c.e.srv.URL)
	c.links = symbolonv1connect.NewShareLinkServiceClient(hc, c.e.srv.URL)
	c.rlinks = symbolonv1connect.NewRequestLinkServiceClient(hc, c.e.srv.URL)
	c.privacy = symbolonv1connect.NewPrivacyServiceClient(hc, c.e.srv.URL)
	c.attach = symbolonv1connect.NewAttachmentServiceClient(hc, c.e.srv.URL)
	c.emerg = symbolonv1connect.NewEmergencyServiceClient(hc, c.e.srv.URL)
	c.relay = symbolonv1connect.NewOrgRelayServiceClient(hc, c.e.srv.URL)
	c.push = symbolonv1connect.NewPushServiceClient(hc, c.e.srv.URL)
	c.access = symbolonv1connect.NewAccessServiceClient(hc, c.e.srv.URL)
	c.agents = symbolonv1connect.NewAgentServiceClient(hc, c.e.srv.URL)
	c.tlog = symbolonv1connect.NewTransparencyServiceClient(hc, c.e.srv.URL)
	c.idp = symbolonv1connect.NewIdPServiceClient(hc, c.e.srv.URL)
	c.sync = symbolonv1connect.NewSyncServiceClient(hc, c.e.srv.URL)
}

// registerMachine registers a fresh machine for the client's account and returns its id and keys.
func (c *client) registerMachine() (store.ID, *crypto.AuthorityKeys) {
	c.e.t.Helper()
	id, keys := randID(), crypto.GenerateAuthorityKeys()
	_, err := c.machine.RegisterMachine(context.Background(), &symbolonv1.RegisterMachineRequest{
		MachineId: id[:], Bundle: keys.Bundle().Bytes()})
	if err != nil {
		c.e.t.Fatal(err)
	}
	return id, keys
}

// machineSignIn signs in as a machine of the client's account (spec/05 §17 SV-9) and returns a client with the
// machine session.
func (c *client) machineSignIn(machine store.ID, keys *crypto.AuthorityKeys) (*client, error) {
	ctx := context.Background()
	anon := c.e.anonymous()
	begin, err := anon.machine.BeginMachineSignIn(ctx, &symbolonv1.BeginMachineSignInRequest{
		AccountId: c.account[:], MachineId: machine[:]})
	if err != nil {
		return nil, err
	}
	session := crypto.GenerateSessionKey()
	msg := auth.SignInMessage(origin, c.account[:], machine[:], begin.GetChallenge(), session.Public().Bytes())
	sig, err := keys.Sign(auth.LabelSignIn, msg)
	if err != nil {
		return nil, err
	}
	res, err := anon.machine.FinishMachineSignIn(ctx, &symbolonv1.FinishMachineSignInRequest{
		ChallengeId: begin.GetChallengeId(), Signature: sig.Bytes(), SessionKey: session.Public().Bytes()})
	if err != nil {
		return nil, err
	}
	n := &client{e: c.e, account: c.account, authority: machine, handle: c.handle, keys: keys, session: session,
		token: res.GetSessionToken(), genesisHash: c.genesisHash}
	n.connect()
	return n, nil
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
	r2 := r.Clone(r.Context())
	_, together := s.c.together[r.URL.Path]
	if together {
		s.c.together[r.URL.Path] = true
		if body, err = proto.Marshal(&symbolonv1.WriteRequest{Commands: []*symbolonv1.Command{{Method: r.URL.Path, Request: body}}}); err != nil {
			return nil, err
		}
		r2.URL.Path = symbolonv1connect.SyncServiceWriteProcedure
	}
	proof := auth.SignRequest(s.c.session, r2.URL.Path, token, body, s.c.e.now())
	r2.Body = io.NopCloser(bytes.NewReader(body))
	r2.ContentLength = int64(len(body))
	r2.Header.Set(auth.HeaderAuthorization, "Symbolon "+s.c.token)
	r2.Header.Set(auth.HeaderProof, proof)
	if s.c.reads == nil && !together {
		return http.DefaultTransport.RoundTrip(r2)
	}
	r2.Header.Set("Accept-Encoding", "identity")
	res, err := http.DefaultTransport.RoundTrip(r2)
	if err != nil {
		return nil, err
	}
	got, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if together && res.StatusCode == http.StatusOK {
		w := &symbolonv1.WriteResponse{}
		if err := proto.Unmarshal(got, w); err != nil || len(w.GetResponses()) != 1 {
			return nil, fmt.Errorf("a Write of one command: %w, %d responses", err, len(w.GetResponses()))
		}
		got = w.GetResponses()[0]
		res.ContentLength = int64(len(got))
		res.Header.Set("Content-Length", strconv.Itoa(len(got)))
	}
	res.Body = io.NopCloser(bytes.NewReader(got))
	if s.c.reads != nil {
		s.c.reads(r.URL.Path, body, res.StatusCode, got)
	}
	return res, err
}

// signUp creates an account with a fresh device authority and returns its signed-in client.
func (e *env) signUp(handle string) *client {
	e.t.Helper()
	c := &client{e: e, account: randID(), authority: randID(), handle: handle, keys: crypto.GenerateAuthorityKeys(),
		session: crypto.GenerateSessionKey(), genesisHash: randBytes(32)}
	c.connect()
	inv := e.invite()
	msg := auth.SignInMessage(origin, c.account[:], c.authority[:], auth.InviteHash(inv), c.session.Public().Bytes())
	sig, err := c.keys.Sign(auth.LabelSignIn, msg)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := c.auth.CreateAccount(context.Background(), &symbolonv1.CreateAccountRequest{
		InviteToken: inv, AccountId: c.account[:], Handle: handle, AuthorityId: c.authority[:],
		Bundle: c.keys.Bundle().Bytes(), Signature: sig.Bytes(), SessionKey: c.session.Public().Bytes(),
		Genesis: &symbolonv1.LogAppend{Seq: 0, EntryHash: c.genesisHash, Entry: []byte("genesis of " + handle)},
	})
	if err != nil {
		e.t.Fatalf("CreateAccount %s: %v", handle, err)
	}
	c.token = res.GetSessionToken()
	return c
}

// signIn performs an authority sign-in with keys (registered as authority) that certifies a fresh session key
// and returns a client with the new session.
func (c *client) signIn(authority store.ID, keys *crypto.AuthorityKeys) (*client, error) {
	ctx := context.Background()
	anon := c.e.anonymous()
	begin, err := anon.auth.BeginAuthoritySignIn(ctx, &symbolonv1.BeginAuthoritySignInRequest{
		AccountId: c.account[:], AuthorityId: authority[:]})
	if err != nil {
		return nil, err
	}
	session := crypto.GenerateSessionKey()
	msg := auth.SignInMessage(origin, c.account[:], authority[:], begin.GetChallenge(), session.Public().Bytes())
	asig, err := keys.Sign(auth.LabelSignIn, msg)
	if err != nil {
		return nil, err
	}
	res, err := anon.auth.FinishAuthoritySignIn(ctx, &symbolonv1.FinishAuthoritySignInRequest{
		ChallengeId: begin.GetChallengeId(), AuthoritySignature: asig.Bytes(), SessionKey: session.Public().Bytes()})
	if err != nil {
		return nil, err
	}
	n := &client{e: c.e, account: c.account, authority: authority, handle: c.handle, keys: keys, session: session,
		token: res.GetSessionToken(), genesisHash: c.genesisHash}
	n.connect()
	return n, nil
}

// withPrivileges returns a client of the same account and keys whose new session holds only privs.
func (c *client) withPrivileges(privs ...string) *client {
	c.e.t.Helper()
	token, hash := auth.NewToken()
	_, err := c.e.st.CreateSession(context.Background(), c.account, store.NewSession{TokenHash: hash, Method: "authority",
		AuthorityID: c.authority, SessionKey: c.session.Public().Bytes(), Privileges: privs, TTL: time.Hour})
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
	_, err := c.auth.RegisterAuthority(context.Background(), &symbolonv1.RegisterAuthorityRequest{
		AuthorityId: id[:], Kind: kind, Bundle: keys.Bundle().Bytes()})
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

// blobHash is the hash an item ref names (spec/04 SY-6).
func blobHash(blob string) []byte {
	h := sha256.Sum256([]byte(blob))
	return h[:]
}
