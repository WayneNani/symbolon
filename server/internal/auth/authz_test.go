package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/reflect/protoreflect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

func method(t *testing.T, file protoreflect.FileDescriptor, service, name string) protoreflect.MethodDescriptor {
	t.Helper()
	md := file.Services().ByName(protoreflect.Name(service)).Methods().ByName(protoreflect.Name(name))
	if md == nil {
		t.Fatalf("no method %s.%s", service, name)
	}
	return md
}

// TestAuthorize checks the privilege decision for every kind of declaration: nothing declared, public,
// authenticated and a session privilege, each with and without a session.
func TestAuthorize(t *testing.T) {
	public := method(t, symbolonv1.File_symbolon_v1_account_proto, "AccountService", "FetchRecoveryMaterial")
	authenticated := method(t, symbolonv1.File_symbolon_v1_auth_proto, "AuthService", "SignOut")
	read := method(t, symbolonv1.File_symbolon_v1_account_proto, "AccountService", "GetAccountLog")
	for _, md := range []protoreflect.MethodDescriptor{public, authenticated, read} {
		if Privilege(md) == "" {
			t.Fatalf("%s declares nothing", md.FullName())
		}
	}
	reader := &Session{Privileges: []string{"account.read"}}
	writer := &Session{Privileges: []string{"account.write"}}
	machine := &Session{Privileges: []string{MachineRead}}
	heads := method(t, symbolonv1.File_symbolon_v1_vault_proto, "VaultService", "PutHead")
	none := &Session{}
	for _, tc := range []struct {
		name    string
		spec    connect.Spec
		session *Session
		want    connect.Code // 0: allowed
	}{
		{"undeclared, signed in", connect.Spec{}, reader, connect.CodePermissionDenied},
		{"public, anonymous", connect.Spec{Schema: public}, nil, 0},
		{"public, signed in", connect.Spec{Schema: public}, none, 0},
		{"authenticated, anonymous", connect.Spec{Schema: authenticated}, nil, connect.CodeUnauthenticated},
		{"authenticated, no privileges", connect.Spec{Schema: authenticated}, none, 0},
		{"privilege, anonymous", connect.Spec{Schema: read}, nil, connect.CodeUnauthenticated},
		{"privilege, missing", connect.Spec{Schema: read}, writer, connect.CodePermissionDenied},
		{"privilege, no privileges", connect.Spec{Schema: read}, none, connect.CodePermissionDenied},
		{"privilege, held", connect.Spec{Schema: read}, reader, 0},
		{"a read for machines too", connect.Spec{Schema: read}, machine, 0},
		{"not for machines", connect.Spec{Schema: heads}, machine, connect.CodePermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			if tc.session != nil {
				ctx = WithSession(ctx, *tc.session)
			}
			err := authorize(ctx, tc.spec)
			if got := connect.CodeOf(err); err != nil && got != tc.want || err == nil && tc.want != 0 {
				t.Errorf("authorize = %v, want code %v", err, tc.want)
			}
			stream := NewInterceptor().WrapStreamingHandler(func(context.Context, connect.StreamingHandlerConn) error { return nil })
			if err2 := stream(ctx, fakeConn{spec: tc.spec}); (err2 == nil) != (err == nil) {
				t.Errorf("streaming handler: %v, unary decision %v", err2, err)
			}
		})
	}
}

// TestInterceptorOverConnect runs the interceptor in a real Connect handler: an allowed call reaches the service
// (which answers Unimplemented), a refused one never does.
func TestInterceptorOverConnect(t *testing.T) {
	mux := http.NewServeMux()
	opts := connect.WithInterceptors(NewInterceptor())
	mux.Handle(symbolonv1connect.NewAccountServiceHandler(symbolonv1connect.UnimplementedAccountServiceHandler{}, opts))
	mux.Handle(symbolonv1connect.NewAuthServiceHandler(symbolonv1connect.UnimplementedAuthServiceHandler{}, opts))
	// The test session comes from a header instead of the session middleware.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Session") != "" {
			r = r.WithContext(WithSession(r.Context(), Session{Privileges: r.Header.Values("X-Test-Privilege")}))
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	acct := symbolonv1connect.NewAccountServiceClient(srv.Client(), srv.URL)
	authc := symbolonv1connect.NewAuthServiceClient(srv.Client(), srv.URL)
	for _, tc := range []struct {
		name string
		call func(ctx context.Context) error
		priv []string // nil: anonymous
		want connect.Code
	}{
		{"public, anonymous", func(ctx context.Context) error {
			_, err := acct.FetchRecoveryMaterial(ctx, &symbolonv1.FetchRecoveryMaterialRequest{})
			return err
		}, nil, connect.CodeUnimplemented},
		{"privilege, anonymous", func(ctx context.Context) error {
			_, err := acct.GetAccountLog(ctx, &symbolonv1.GetAccountLogRequest{})
			return err
		}, nil, connect.CodeUnauthenticated},
		{"privilege, missing", func(ctx context.Context) error {
			_, err := acct.GetAccountLog(ctx, &symbolonv1.GetAccountLogRequest{})
			return err
		}, []string{"vault.read"}, connect.CodePermissionDenied},
		{"privilege, held", func(ctx context.Context) error {
			_, err := acct.GetAccountLog(ctx, &symbolonv1.GetAccountLogRequest{})
			return err
		}, []string{"account.read"}, connect.CodeUnimplemented},
		{"authenticated", func(ctx context.Context) error {
			_, err := authc.SignOut(ctx, &symbolonv1.SignOutRequest{})
			return err
		}, []string{}, connect.CodeUnimplemented},
	} {
		if got := connect.CodeOf(tc.call(withPrivs(tc.priv))); got != tc.want {
			t.Errorf("%s: code %v, want %v", tc.name, got, tc.want)
		}
	}
}

// withPrivs is the context of a call as a session with the privileges; nil: anonymous.
func withPrivs(privs []string) context.Context {
	ctx, call := connect.NewClientContext(context.Background())
	if privs != nil {
		call.RequestHeader().Set("X-Test-Session", "1")
		for _, p := range privs {
			call.RequestHeader().Add("X-Test-Privilege", p)
		}
	}
	return ctx
}

// TestMiddlewareRejects covers every way a request with an Authorization header is refused. None of them may
// fall back to anonymous: the next handler never runs.
func TestMiddlewareRejects(t *testing.T) {
	key := crypto.GenerateSessionKey()
	tok, hash := NewToken()
	raw := must(ParseToken(tok))
	unknown, _ := NewToken()
	f := &fakeSessions{hash: hash, nonces: nonces{seen: map[string]bool{}},
		session: store.Session{Account: [16]byte{7}, SessionKey: key.Public().Bytes()}}
	h := Middleware(f, time.Now, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next handler reached")
	}))
	small := "{}"
	large := strings.Repeat("a", MaxBody+1)
	for _, tc := range []struct {
		name, authz, body string
		proof             func(body string) string
		want              int
	}{
		{"other scheme", "Bearer " + tok, small, nil, http.StatusUnauthorized},
		{"scheme without space", "Symbolon" + tok, small, nil, http.StatusUnauthorized},
		{"malformed token", "Symbolon !!!", small, nil, http.StatusUnauthorized},
		{"short token", "Symbolon AAAA", small, nil, http.StatusUnauthorized},
		{"unknown token", "Symbolon " + unknown, small, func(b string) string {
			return SignRequest(key, "/p", must(ParseToken(unknown)), []byte(b), time.Now())
		}, http.StatusUnauthorized},
		{"missing proof", "Symbolon " + tok, small, nil, http.StatusUnauthorized},
		{"proof for another procedure", "Symbolon " + tok, small, func(b string) string {
			return SignRequest(key, "/other", raw, []byte(b), time.Now())
		}, http.StatusUnauthorized},
		{"body too large", "Symbolon " + tok, large, func(b string) string {
			return SignRequest(key, "/p", raw, []byte(b), time.Now())
		}, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/p", strings.NewReader(tc.body))
			r.Header.Set(HeaderAuthorization, tc.authz)
			if tc.proof != nil {
				r.Header.Set(HeaderProof, tc.proof(tc.body))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Errorf("status %d, want %d", w.Code, tc.want)
			}
		})
	}
	// A body of exactly MaxBody is accepted.
	body := strings.Repeat("a", MaxBody)
	reached := false
	ok := Middleware(f, time.Now, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	r := httptest.NewRequest(http.MethodPost, "/p", strings.NewReader(body))
	r.Header.Set(HeaderAuthorization, "Symbolon "+tok)
	r.Header.Set(HeaderProof, SignRequest(key, "/p", raw, []byte(body), time.Now()))
	w := httptest.NewRecorder()
	ok.ServeHTTP(w, r)
	if !reached {
		t.Errorf("body of MaxBody refused: %d", w.Code)
	}
}

func TestUnexpected(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{ErrToken, false},
		{ErrProof, false},
		{store.ErrNotFound, false},
		{errors.Join(ErrNonceStore, errors.New("down")), true},
		{errors.New("database down"), true},
	} {
		if got := unexpected(tc.err); got != tc.want {
			t.Errorf("unexpected(%v) = %v", tc.err, got)
		}
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("must did not panic")
		}
	}()
	must(0, errors.New("broken"))
}
