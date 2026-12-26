package client_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// fake is an honest Symbolon server for the client tests: the Connect API of api/symbolon/v1 over memserver, with
// sign-in (spec/05 §17 SV-2, SV-4) and request proofs (SV-6) checked independently of the client's code. Pages are
// capped at page entries so that tests see several of them. hooks replace the answer of a procedure.
type fake struct {
	symbolonv1connect.UnimplementedAuthServiceHandler
	symbolonv1connect.UnimplementedAccountServiceHandler
	symbolonv1connect.UnimplementedVaultServiceHandler
	symbolonv1connect.UnimplementedPairingServiceHandler
	symbolonv1connect.UnimplementedMachineServiceHandler
	symbolonv1connect.UnimplementedSharingServiceHandler

	t      *testing.T
	srv    *httptest.Server
	origin string
	mem    *memserver.Server

	mu          stdsync.Mutex
	page        int
	invites     map[string]bool
	handles     map[string]logs.ID
	authorities map[[2]logs.ID]authority
	credentials map[string]logs.ID // login-only credentials by id, with their account
	challenges  map[string]challenge
	sessions    map[string]fakeSession // by token hash
	nonces      map[string]bool
	gossip      map[logs.ID]map[logs.ID][]byte
	hooks       map[string]func(connect.AnyRequest) (connect.AnyResponse, error)
	calls       map[string]int
	raw         http.Handler // replaces the whole HTTP handler when set
	machines    fakeMachines
	agentReqs   map[logs.ID]*fakeAgentReq
}

type authority struct {
	kind    symbolonv1.AuthorityKind
	bundle  *crypto.Bundle
	removed bool
}

type challenge struct {
	account, authority logs.ID
	value              []byte
}

type fakeSession struct {
	account, authority logs.ID
	key                *crypto.SessionPublicKey
}

type ctxKey struct{}

// newFake starts the fake over TLS.
func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, mem: memserver.New(func() uint64 { return uint64(time.Now().Unix()) }), page: 2,
		invites: map[string]bool{}, handles: map[string]logs.ID{}, authorities: map[[2]logs.ID]authority{},
		credentials: map[string]logs.ID{},
		challenges:  map[string]challenge{}, sessions: map[string]fakeSession{}, nonces: map[string]bool{},
		gossip: map[logs.ID]map[logs.ID][]byte{}, hooks: map[string]func(connect.AnyRequest) (connect.AnyResponse, error){},
		calls: map[string]int{}, machines: newFakeMachines(), agentReqs: map[logs.ID]*fakeAgentReq{}}
	mux := http.NewServeMux()
	opts := connect.WithInterceptors(hookInterceptor{f})
	for _, mount := range []func() (string, http.Handler){
		func() (string, http.Handler) { return symbolonv1connect.NewAuthServiceHandler(f, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewAccountServiceHandler(f, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewVaultServiceHandler(f, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewPairingServiceHandler(f, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewMachineServiceHandler(f, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewSharingServiceHandler(fakeSharing{f}, opts) },
		func() (string, http.Handler) {
			return symbolonv1connect.NewShareLinkServiceHandler(fakeShareLinks{f}, opts)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewRequestLinkServiceHandler(fakeRequestLinks{f}, opts)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewPrivacyServiceHandler(fakePrivacy{f}, opts)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewAttachmentServiceHandler(fakeAttachments{f}, opts)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewEmergencyServiceHandler(fakeEmergency{f}, opts)
		},
		func() (string, http.Handler) { return symbolonv1connect.NewOrgRelayServiceHandler(fakeRelay{f}, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewAccessServiceHandler(fakeAccess{f}, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewAgentServiceHandler(fakeAgents{f}, opts) },
		func() (string, http.Handler) { return symbolonv1connect.NewPushServiceHandler(fakePush{f}, opts) },
		func() (string, http.Handler) {
			return symbolonv1connect.NewTransparencyServiceHandler(fakeTransparency{f}, opts)
		},
		func() (string, http.Handler) { return symbolonv1connect.NewIdPServiceHandler(fakeIdP{f}, opts) },
	} {
		path, h := mount()
		mux.Handle(path, h)
	}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		raw := f.raw
		f.mu.Unlock()
		if raw != nil {
			raw.ServeHTTP(w, r)
			return
		}
		f.authenticate(mux).ServeHTTP(w, r)
	}))
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.origin = f.srv.URL
	return f
}

// client returns a client that trusts the fake's certificate.
func (f *fake) client(mod ...func(*client.Config)) *client.Client {
	f.t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(f.srv.Certificate())
	cfg := client.Config{Server: f.origin, RootCAs: pool}
	for _, m := range mod {
		m(&cfg)
	}
	c, err := client.New(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// hook replaces the answer of a procedure (for example "/symbolon.v1.VaultService/GetHeads").
func (f *fake) hook(procedure string, fn func(connect.AnyRequest) (connect.AnyResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hooks[procedure] = fn
}

func (f *fake) count(procedure string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[procedure]
}

type hookInterceptor struct{ f *fake }

func (h hookInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		h.f.mu.Lock()
		h.f.calls[req.Spec().Procedure]++
		fn := h.f.hooks[req.Spec().Procedure]
		h.f.mu.Unlock()
		if fn != nil {
			return fn(req)
		}
		return next(ctx, req)
	}
}

func (hookInterceptor) WrapStreamingClient(n connect.StreamingClientFunc) connect.StreamingClientFunc {
	return n
}

func (hookInterceptor) WrapStreamingHandler(n connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return n
}

// proofHeader and requestProof mirror spec/05 §17.
type proofHeader struct {
	Time  uint64 `cbor:"time"`
	Nonce []byte `cbor:"nonce"`
	Sig   []byte `cbor:"sig"`
}

type requestProof struct {
	V         uint64 `cbor:"v"`
	Procedure string `cbor:"procedure"`
	Token     []byte `cbor:"token"`
	Time      uint64 `cbor:"time"`
	Nonce     []byte `cbor:"nonce"`
	Body      []byte `cbor:"body"`
}

type signIn struct {
	V          uint64 `cbor:"v"`
	Server     string `cbor:"server"`
	Account    []byte `cbor:"account"`
	Authority  []byte `cbor:"authority"`
	Challenge  []byte `cbor:"challenge"`
	SessionKey []byte `cbor:"session_key"`
}

func hashOf(label string, b []byte) []byte {
	h := crypto.Hash(crypto.Label(label), b)
	return h[:]
}

// authenticate checks the token and the request proof of requests that carry a token, like server/internal/auth.
func (f *fake) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		if authz == "" {
			next.ServeHTTP(w, r)
			return
		}
		s, err := f.verify(r, authz)
		if errors.Is(err, errClock) {
			e := connect.NewError(connect.CodeUnauthenticated, errors.New("request time outside the accepted window"))
			d, _ := connect.NewErrorDetail(&symbolonv1.ProofTimeRejected{ServerTime: time.Now().Unix()})
			e.AddDetail(d)
			_ = connect.NewErrorWriter().Write(w, r, e)
			return
		}
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":"unauthenticated","message":"invalid session"}`)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	})
}

// errClock is a valid proof outside the time window (spec/05 SV-11).
var errClock = errors.New("clock")

func (f *fake) verify(r *http.Request, authz string) (fakeSession, error) {
	bad := errors.New("bad")
	text, found := strings.CutPrefix(authz, "Symbolon ")
	if !found {
		return fakeSession{}, bad
	}
	token, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return fakeSession{}, bad
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return fakeSession{}, bad
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	raw, err := base64.RawURLEncoding.DecodeString(r.Header.Get("Symbolon-Proof"))
	if err != nil {
		return fakeSession{}, bad
	}
	var h proofHeader
	if err := cbor.Unmarshal(raw, &h); err != nil {
		return fakeSession{}, bad
	}
	th := hashOf("session-token", token)
	f.mu.Lock()
	defer f.mu.Unlock()
	s, found := f.sessions[string(th)]
	if !found {
		return fakeSession{}, bad
	}
	if f.authorities[[2]logs.ID{s.account, s.authority}].removed {
		return fakeSession{}, bad
	}
	msg, _ := cbor.Marshal(requestProof{V: 1, Procedure: r.URL.Path, Token: th, Time: h.Time, Nonce: h.Nonce,
		Body: hashOf("request-body", body)})
	if crypto.VerifySession(s.key, "server-request", msg, h.Sig) != nil {
		return fakeSession{}, bad
	}
	now := uint64(time.Now().Unix())
	if h.Time+60 < now || h.Time > now+30 {
		return fakeSession{}, errClock
	}
	if f.nonces[string(h.Nonce)] {
		return fakeSession{}, bad
	}
	f.nonces[string(h.Nonce)] = true
	return s, nil
}

func session(ctx context.Context) (fakeSession, error) {
	s, ok := ctx.Value(ctxKey{}).(fakeSession)
	if !ok {
		return s, connect.NewError(connect.CodeUnauthenticated, errors.New("sign in required"))
	}
	return s, nil
}

// codeOf maps memserver's refusals to the codes of the real server.
func codeOf(err error) error {
	if errors.Is(err, sync.ErrIdPLogin) { // the gate's refusal with its detail (spec/24 IP-14)
		ce := connect.NewError(connect.CodePermissionDenied, errors.New("IdP login required"))
		d, _ := connect.NewErrorDetail(&symbolonv1.IdPLoginRequired{})
		ce.AddDetail(d)
		return ce
	}
	for target, code := range map[error]connect.Code{
		sync.ErrConflict: connect.CodeAborted, sync.ErrSequence: connect.CodeFailedPrecondition,
		sync.ErrNotFound: connect.CodeNotFound, sync.ErrForbidden: connect.CodePermissionDenied,
		sync.ErrRateLimited: connect.CodeResourceExhausted, sync.ErrTooLarge: connect.CodeInvalidArgument,
		sync.ErrInvalid: connect.CodeInvalidArgument, memserver.ErrCode: connect.CodeUnauthenticated,
		memserver.ErrNoMail: connect.CodeFailedPrecondition,
	} {
		if errors.Is(err, target) {
			return connect.NewError(code, errors.New("refused"))
		}
	}
	return err
}

func id(b []byte) logs.ID {
	var i logs.ID
	copy(i[:], b)
	return i
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// newSession stores a session and returns its token as the server encodes it.
func (f *fake) newSession(account, authorityID logs.ID, key []byte) (string, error) {
	pk, err := crypto.ParseSessionPublicKey(key)
	if err != nil {
		return "", connect.NewError(connect.CodeInvalidArgument, err)
	}
	token := random(32)
	f.sessions[string(hashOf("session-token", token))] = fakeSession{account: account, authority: authorityID, key: pk}
	return base64.RawURLEncoding.EncodeToString(token), nil
}

func (f *fake) invite() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	inv := base64.RawURLEncoding.EncodeToString(random(32))
	f.invites[inv] = true
	return inv
}

// expire ends every session (as the server does after their lifetime).
func (f *fake) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = map[string]fakeSession{}
}

func signInMessage(origin string, account, authority, challenge, key []byte) []byte {
	m, _ := cbor.Marshal(signIn{V: 1, Server: origin, Account: account, Authority: authority, Challenge: challenge, SessionKey: key})
	return m
}

func (f *fake) CreateAccount(_ context.Context, req *connect.Request[symbolonv1.CreateAccountRequest]) (*connect.Response[symbolonv1.CreateAccountResponse], error) {
	m := req.Msg
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.invites[m.GetInviteToken()] {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("invalid invite"))
	}
	bundle, err := crypto.ParseBundle(m.GetBundle())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	sig, err := crypto.ParseSignature(m.GetSignature())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	msg := signInMessage(f.origin, m.GetAccountId(), m.GetAuthorityId(), hashOf("invite", []byte(m.GetInviteToken())), m.GetSessionKey())
	if crypto.Verify(bundle, "server-signin", msg, sig) != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sign-in failed"))
	}
	account, authorityID := id(m.GetAccountId()), id(m.GetAuthorityId())
	g := m.GetGenesis()
	if err := f.mem.Session(account).AppendLog(context.Background(), logs.LogID{Kind: logs.KindAccount, ID: account},
		sync.Append{Seq: 0, Hash: logs.Hash(g.GetEntryHash()), Bytes: g.GetEntry()}); err != nil {
		return nil, codeOf(err)
	}
	delete(f.invites, m.GetInviteToken())
	f.handles[m.GetHandle()] = account
	f.mem.SetHandle(account, m.GetHandle())
	f.authorities[[2]logs.ID{account, authorityID}] = authority{kind: symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE, bundle: bundle}
	token, err := f.newSession(account, authorityID, m.GetSessionKey())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&symbolonv1.CreateAccountResponse{SessionToken: token,
		ExpiresAt: timestamppb.New(time.Now().Add(24 * time.Hour))}), nil
}

func (f *fake) GetRelyingParty(context.Context, *connect.Request[symbolonv1.GetRelyingPartyRequest]) (*connect.Response[symbolonv1.GetRelyingPartyResponse], error) {
	return connect.NewResponse(&symbolonv1.GetRelyingPartyResponse{RpId: "passkey.example.org"}), nil
}

func (f *fake) ResolveAccount(_ context.Context, req *connect.Request[symbolonv1.ResolveAccountRequest]) (*connect.Response[symbolonv1.ResolveAccountResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, found := f.handles[req.Msg.GetHandle()]
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("not found"))
	}
	return connect.NewResponse(&symbolonv1.ResolveAccountResponse{AccountId: a[:]}), nil
}

func (f *fake) BeginAuthoritySignIn(_ context.Context, req *connect.Request[symbolonv1.BeginAuthoritySignInRequest]) (*connect.Response[symbolonv1.BeginAuthoritySignInResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cid, value := random(16), random(32)
	f.challenges[string(cid)] = challenge{account: id(req.Msg.GetAccountId()), authority: id(req.Msg.GetAuthorityId()), value: value}
	return connect.NewResponse(&symbolonv1.BeginAuthoritySignInResponse{ChallengeId: cid, Challenge: value}), nil
}

func (f *fake) FinishAuthoritySignIn(_ context.Context, req *connect.Request[symbolonv1.FinishAuthoritySignInRequest]) (*connect.Response[symbolonv1.FinishAuthoritySignInResponse], error) {
	m := req.Msg
	f.mu.Lock()
	defer f.mu.Unlock()
	failed := connect.NewError(connect.CodeUnauthenticated, errors.New("sign-in failed"))
	c, found := f.challenges[string(m.GetChallengeId())]
	delete(f.challenges, string(m.GetChallengeId()))
	if !found {
		return nil, failed
	}
	a, found := f.authorities[[2]logs.ID{c.account, c.authority}]
	if !found || a.removed {
		return nil, failed
	}
	sig, err := crypto.ParseSignature(m.GetAuthoritySignature())
	if err != nil {
		return nil, failed
	}
	if crypto.Verify(a.bundle, "server-signin", signInMessage(f.origin, c.account[:], c.authority[:], c.value, m.GetSessionKey()), sig) != nil {
		return nil, failed
	}
	token, err := f.newSession(c.account, c.authority, m.GetSessionKey())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&symbolonv1.FinishAuthoritySignInResponse{SessionToken: token,
		ExpiresAt: timestamppb.New(time.Now().Add(24 * time.Hour))}), nil
}

func (f *fake) RegisterAuthority(ctx context.Context, req *connect.Request[symbolonv1.RegisterAuthorityRequest]) (*connect.Response[symbolonv1.RegisterAuthorityResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	bundle, err := crypto.ParseBundle(req.Msg.GetBundle())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := [2]logs.ID{s.account, id(req.Msg.GetAuthorityId())}
	if _, found := f.authorities[k]; found {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("already exists"))
	}
	f.authorities[k] = authority{kind: req.Msg.GetKind(), bundle: bundle}
	kid := bundle.Kid()
	return connect.NewResponse(&symbolonv1.RegisterAuthorityResponse{Kid: kid[:]}), nil
}

func (f *fake) RevokeAuthority(ctx context.Context, req *connect.Request[symbolonv1.RevokeAuthorityRequest]) (*connect.Response[symbolonv1.RevokeAuthorityResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := [2]logs.ID{s.account, id(req.Msg.GetAuthorityId())}
	a, found := f.authorities[k]
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("not found"))
	}
	a.removed = true
	f.authorities[k] = a
	return connect.NewResponse(&symbolonv1.RevokeAuthorityResponse{}), nil
}

func (f *fake) RevokeCredential(ctx context.Context, req *connect.Request[symbolonv1.RevokeCredentialRequest]) (*connect.Response[symbolonv1.RevokeCredentialResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cid := string(req.Msg.GetCredentialId())
	if account, found := f.credentials[cid]; !found || account != s.account {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("not found"))
	}
	delete(f.credentials, cid)
	return connect.NewResponse(&symbolonv1.RevokeCredentialResponse{}), nil
}

func (f *fake) SignOut(ctx context.Context, _ *connect.Request[symbolonv1.SignOutRequest]) (*connect.Response[symbolonv1.SignOutResponse], error) {
	if _, err := session(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(&symbolonv1.SignOutResponse{}), nil
}

func (f *fake) mems(ctx context.Context) (*memserver.Session, error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	return f.mem.Session(s.account), nil
}

func (f *fake) pageSize() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.page
}

func logEntries(raw [][]byte, from uint64, page int) ([]*symbolonv1.LogEntry, bool) {
	var out []*symbolonv1.LogEntry
	for i, b := range raw {
		if i == page {
			return out, true
		}
		out = append(out, &symbolonv1.LogEntry{Seq: from + uint64(i), Entry: b})
	}
	return out, false
}

func logAppend(e *symbolonv1.LogAppend) sync.Append {
	a := sync.Append{Seq: e.GetSeq(), Hash: logs.Hash(e.GetEntryHash()), Bytes: e.GetEntry()}
	if len(e.GetPrevHash()) > 0 {
		h := logs.Hash(e.GetPrevHash())
		a.Prev = &h
	}
	return a
}

func (f *fake) AppendAccountLogEntry(ctx context.Context, req *connect.Request[symbolonv1.AppendAccountLogEntryRequest]) (*connect.Response[symbolonv1.AppendAccountLogEntryResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: m.Account()}, logAppend(req.Msg.GetEntry())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.AppendAccountLogEntryResponse{}), nil
}

func (f *fake) GetAccountLog(ctx context.Context, req *connect.Request[symbolonv1.GetAccountLogRequest]) (*connect.Response[symbolonv1.GetAccountLogResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := m.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: m.Account()}, req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw, req.Msg.GetFromSeq(), f.pageSize())
	return connect.NewResponse(&symbolonv1.GetAccountLogResponse{Entries: entries, HasMore: more}), nil
}

func (f *fake) PutEnvelope(ctx context.Context, req *connect.Request[symbolonv1.PutEnvelopeRequest]) (*connect.Response[symbolonv1.PutEnvelopeResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	cursor, err := m.PutEnvelope(ctx, sync.Envelope{ID: id(r.GetEnvelopeId()), Recipient: r.GetRecipient(), LogSeq: r.LogSeq, Payload: r.GetPayload()})
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutEnvelopeResponse{Cursor: cursor}), nil
}

func envelopes(in []sync.Envelope) []*symbolonv1.Envelope {
	var out []*symbolonv1.Envelope
	for _, e := range in {
		out = append(out, &symbolonv1.Envelope{EnvelopeId: e.ID[:], Recipient: e.Recipient, LogSeq: e.LogSeq, Payload: e.Payload, Cursor: e.Cursor})
	}
	return out
}

func (f *fake) GetEnvelopes(ctx context.Context, req *connect.Request[symbolonv1.GetEnvelopesRequest]) (*connect.Response[symbolonv1.GetEnvelopesResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	all, err := m.GetEnvelopes(ctx, req.Msg.GetRecipient(), req.Msg.GetAfterCursor())
	if err != nil {
		return nil, codeOf(err)
	}
	p := f.pageSize()
	more := len(all) > p
	if more {
		all = all[:p]
	}
	return connect.NewResponse(&symbolonv1.GetEnvelopesResponse{Envelopes: envelopes(all), HasMore: more}), nil
}

func (f *fake) FetchRecoveryMaterial(ctx context.Context, req *connect.Request[symbolonv1.FetchRecoveryMaterialRequest]) (*connect.Response[symbolonv1.FetchRecoveryMaterialResponse], error) {
	m, err := f.mem.Session(logs.ID{}).FetchRecovery(ctx, req.Msg.GetHandle())
	if err != nil {
		return nil, codeOf(err)
	}
	from := req.Msg.GetFromSeq()
	entries, more := logEntries(m.Entries[min(from, uint64(len(m.Entries))):], from, f.pageSize())
	return connect.NewResponse(&symbolonv1.FetchRecoveryMaterialResponse{AccountId: m.Account[:], Entries: entries,
		HasMore: more, Envelopes: envelopes(m.Envelopes)}), nil
}

func (f *fake) PutGossip(ctx context.Context, req *connect.Request[symbolonv1.PutGossipRequest]) (*connect.Response[symbolonv1.PutGossipResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gossip[s.account] == nil {
		f.gossip[s.account] = map[logs.ID][]byte{}
	}
	f.gossip[s.account][id(req.Msg.GetAuthorityId())] = req.Msg.GetRecord()
	return connect.NewResponse(&symbolonv1.PutGossipResponse{}), nil
}

func (f *fake) GetGossip(ctx context.Context, req *connect.Request[symbolonv1.GetGossipRequest]) (*connect.Response[symbolonv1.GetGossipResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []logs.ID
	for a := range f.gossip[s.account] {
		if bytes.Compare(a[:], req.Msg.GetAfterAuthorityId()) > 0 {
			ids = append(ids, a)
		}
	}
	slicesSort(ids)
	res := &symbolonv1.GetGossipResponse{}
	for i, a := range ids {
		if i == f.page {
			res.HasMore = true
			break
		}
		res.Records = append(res.Records, &symbolonv1.Gossip{AuthorityId: bytes.Clone(a[:]), Record: f.gossip[s.account][a]})
	}
	return connect.NewResponse(res), nil
}

func slicesSort(ids []logs.ID) {
	for i := range ids {
		for j := i + 1; j < len(ids); j++ {
			if bytes.Compare(ids[j][:], ids[i][:]) < 0 {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
	}
}

func (f *fake) CreateVault(ctx context.Context, req *connect.Request[symbolonv1.CreateVaultRequest]) (*connect.Response[symbolonv1.CreateVaultResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.CreateVault(ctx, id(req.Msg.GetVaultId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreateVaultResponse{}), nil
}

func (f *fake) AppendVaultLogEntry(ctx context.Context, req *connect.Request[symbolonv1.AppendVaultLogEntryRequest]) (*connect.Response[symbolonv1.AppendVaultLogEntryResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	e := logAppend(req.Msg.GetEntry())
	if h := req.Msg.GetHead(); h != nil && h.Seq == nil {
		e.Head = logs.NoHead()
	} else if h != nil {
		e.Head = logs.BindHead(logs.HeadRef{Seq: h.GetSeq(), Hash: logs.Hash(h.GetHash())})
	}
	if err := m.AppendLog(ctx, logs.LogID{Kind: logs.KindVault, ID: id(req.Msg.GetVaultId())}, e); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.AppendVaultLogEntryResponse{}), nil
}

func (f *fake) GetVaultLog(ctx context.Context, req *connect.Request[symbolonv1.GetVaultLogRequest]) (*connect.Response[symbolonv1.GetVaultLogResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := m.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: id(req.Msg.GetVaultId())}, req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw, req.Msg.GetFromSeq(), f.pageSize())
	return connect.NewResponse(&symbolonv1.GetVaultLogResponse{Entries: entries, HasMore: more}), nil
}

func (f *fake) PutHead(ctx context.Context, req *connect.Request[symbolonv1.PutHeadRequest]) (*connect.Response[symbolonv1.PutHeadResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	h := sync.HeadAppend{Seq: r.GetSeq(), LogSeq: r.GetLogSeq(), Hash: logs.Hash(r.GetHeadHash()), Record: r.GetHead()}
	if len(r.GetPrevHash()) > 0 {
		p := logs.Hash(r.GetPrevHash())
		h.Prev = &p
	}
	if err := m.PutHead(ctx, id(r.GetVaultId()), h); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutHeadResponse{}), nil
}

func (f *fake) GetHeads(ctx context.Context, req *connect.Request[symbolonv1.GetHeadsRequest]) (*connect.Response[symbolonv1.GetHeadsResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := m.GetHeads(ctx, id(req.Msg.GetVaultId()), req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw.Records, req.Msg.GetFromSeq(), f.pageSize())
	res := &symbolonv1.GetHeadsResponse{HasMore: more}
	for _, e := range entries {
		res.Heads = append(res.Heads, &symbolonv1.Head{Seq: e.GetSeq(), Head: e.GetEntry()})
	}
	return connect.NewResponse(res), nil
}

func (f *fake) PutItemBlobs(ctx context.Context, req *connect.Request[symbolonv1.PutItemBlobsRequest]) (*connect.Response[symbolonv1.PutItemBlobsResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	var blobs []sync.BlobData
	for _, b := range req.Msg.GetBlobs() {
		blobs = append(blobs, sync.BlobData{Item: id(b.GetItemId()), Rev: b.GetRev(), Bytes: b.GetBlob()})
	}
	if err := m.PutBlobs(ctx, id(req.Msg.GetVaultId()), blobs...); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutItemBlobsResponse{}), nil
}

func (f *fake) GetItemBlobs(ctx context.Context, req *connect.Request[symbolonv1.GetItemBlobsRequest]) (*connect.Response[symbolonv1.GetItemBlobsResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if len(req.Msg.GetRefs()) > 256 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("too many refs"))
	}
	var refs []sync.BlobRef
	for _, r := range req.Msg.GetRefs() {
		refs = append(refs, sync.BlobRef{Item: id(r.GetItemId()), Rev: r.GetRev(), Hash: sync.Hash(r.GetBlobHash())})
	}
	got, err := m.GetBlobs(ctx, id(req.Msg.GetVaultId()), refs)
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.GetItemBlobsResponse{Blobs: f.itemBlobs(got)}), nil
}

// itemBlobs is a response with item blobs; it ends after a page, as the server's does after its limit in bytes.
func (f *fake) itemBlobs(got []sync.BlobData) []*symbolonv1.ItemBlob {
	var out []*symbolonv1.ItemBlob
	for _, b := range got[:min(len(got), f.pageSize())] {
		out = append(out, &symbolonv1.ItemBlob{ItemId: b.Item[:], Rev: b.Rev, Blob: b.Bytes})
	}
	return out
}

func (f *fake) OpenPairingWindow(ctx context.Context, _ *connect.Request[symbolonv1.OpenPairingWindowRequest]) (*connect.Response[symbolonv1.OpenPairingWindowResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.OpenPairingWindow(ctx); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.OpenPairingWindowResponse{}), nil
}

func (f *fake) CreatePairing(ctx context.Context, req *connect.Request[symbolonv1.CreatePairingRequest]) (*connect.Response[symbolonv1.CreatePairingResponse], error) {
	r := req.Msg
	poll, err := f.mem.Session(logs.ID{}).CreatePairing(ctx, id(r.GetPairingId()), id(r.GetAccountId()), r.GetRequest())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreatePairingResponse{PollToken: poll}), nil
}

func (f *fake) GetPairingRequest(ctx context.Context, req *connect.Request[symbolonv1.GetPairingRequestRequest]) (*connect.Response[symbolonv1.GetPairingRequestResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r, err := m.GetPairingRequest(ctx, id(req.Msg.GetPairingId()))
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.GetPairingRequestResponse{Request: r}), nil
}

func (f *fake) CompletePairing(ctx context.Context, req *connect.Request[symbolonv1.CompletePairingRequest]) (*connect.Response[symbolonv1.CompletePairingResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.CompletePairing(ctx, id(req.Msg.GetPairingId()), req.Msg.GetResponse()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CompletePairingResponse{}), nil
}

func (f *fake) TakePairingResponse(ctx context.Context, req *connect.Request[symbolonv1.TakePairingResponseRequest]) (*connect.Response[symbolonv1.TakePairingResponseResponse], error) {
	ready, r, err := f.mem.Session(logs.ID{}).TakePairingResponse(ctx, id(req.Msg.GetPairingId()), req.Msg.GetPollToken())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.TakePairingResponseResponse{Ready: ready, Response: r}), nil
}

func (f *fake) CreateConfirmation(ctx context.Context, req *connect.Request[symbolonv1.CreateConfirmationRequest]) (*connect.Response[symbolonv1.CreateConfirmationResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	poll, err := m.CreateConfirmation(ctx, id(req.Msg.GetConfirmationId()), req.Msg.GetRequest())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreateConfirmationResponse{PollToken: poll}), nil
}

func (f *fake) GetConfirmationRequest(ctx context.Context, req *connect.Request[symbolonv1.GetConfirmationRequestRequest]) (*connect.Response[symbolonv1.GetConfirmationRequestResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r, err := m.GetConfirmationRequest(ctx, id(req.Msg.GetConfirmationId()))
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.GetConfirmationRequestResponse{Request: r}), nil
}

func (f *fake) CompleteConfirmation(ctx context.Context, req *connect.Request[symbolonv1.CompleteConfirmationRequest]) (*connect.Response[symbolonv1.CompleteConfirmationResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.CompleteConfirmation(ctx, id(req.Msg.GetConfirmationId()), req.Msg.GetResponse()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CompleteConfirmationResponse{}), nil
}

func (f *fake) TakeConfirmationResponse(ctx context.Context, req *connect.Request[symbolonv1.TakeConfirmationResponseRequest]) (*connect.Response[symbolonv1.TakeConfirmationResponseResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	ready, r, err := m.TakeConfirmationResponse(ctx, id(req.Msg.GetConfirmationId()), req.Msg.GetPollToken())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.TakeConfirmationResponseResponse{Ready: ready, Response: r}), nil
}
