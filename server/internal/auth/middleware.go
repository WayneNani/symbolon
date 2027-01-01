package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	authzv1 "github.com/WayneNani/symbolon/api/gen/symbolon/authz/v1"
	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// MaxBody bounds request bodies before they are hashed for the proof (largest RPC: item blobs, one of them up to 1 MiB + 64 KiB).
const MaxBody = 2 << 20

// Sessions is what the middleware needs from the store.
type Sessions interface {
	// SessionByToken returns the valid session behind a token hash, or store.ErrNotFound.
	SessionByToken(ctx context.Context, tokenHash []byte) (store.Session, error)
	// UseNonce records a proof nonce until the given time and reports whether it was new.
	UseNonce(ctx context.Context, nonce []byte, until time.Time) (bool, error)
}

// Middleware authenticates requests that carry a session token. A request without one continues anonymously
// (only public methods accept it); a request with an invalid token or proof is refused with 401 and never falls
// back to anonymous.
func Middleware(sessions Sessions, now func() time.Time, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get(HeaderAuthorization)
		if authz == "" {
			next.ServeHTTP(w, r)
			return
		}
		at := now()
		s, err := authenticate(r, authz, sessions, at)
		switch {
		case errors.Is(err, errBodyTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "resource_exhausted", "request too large")
			return
		case errors.Is(err, ErrProofTime):
			// Many of these at once mean the server's clock is off (docs/betrieb.md, NTP).
			slog.InfoContext(r.Context(), "request proof outside the time window")
			writeClockError(w, r, at)
			return
		case err != nil:
			if unexpected(err) {
				slog.ErrorContext(r.Context(), "session lookup failed", "err", err)
			}
			writeError(w, http.StatusUnauthorized, "unauthenticated", "invalid session")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithSession(r.Context(), s)))
	})
}

var errBodyTooLarge = errors.New("auth: body too large")

// unexpected reports whether an authentication failure is an operational error worth logging rather than a
// rejected token, proof or session.
func unexpected(err error) bool {
	for _, expected := range []error{ErrToken, ErrProof, store.ErrNotFound} {
		if errors.Is(err, expected) {
			return false
		}
	}
	return true
}

func authenticate(r *http.Request, authz string, sessions Sessions, now time.Time) (Session, error) {
	text, ok := strings.CutPrefix(authz, authScheme)
	if !ok {
		return Session{}, ErrToken
	}
	token, err := ParseToken(text)
	if err != nil {
		return Session{}, err
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return Session{}, ErrProof
	}
	if len(body) > MaxBody {
		return Session{}, errBodyTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	hash := TokenHash(token)
	s, err := sessions.SessionByToken(r.Context(), hash)
	if err != nil {
		return Session{}, err
	}
	key, err := crypto.ParseSessionPublicKey(s.SessionKey)
	if err != nil {
		return Session{}, ErrProof // stored keys were validated at sign-in
	}
	use := func(nonce []byte, until time.Time) (bool, error) { return sessions.UseNonce(r.Context(), nonce, until) }
	if err := VerifyRequest(key, r.Header.Get(HeaderProof), r.URL.Path, hash, body, now, use); err != nil {
		return Session{}, err
	}
	return Session{Account: s.Account, AuthorityID: s.AuthorityID, Machine: s.Machine, Privileges: s.Privileges,
		TokenHash: hash, SessionKey: s.SessionKey}, nil
}

// clockErrors writes the refusal of a proof outside the time window in the protocol of the request.
var clockErrors = connect.NewErrorWriter()

// writeClockError refuses a request whose proof is valid but outside the time window (SV-11): Unauthenticated with
// the detail ProofTimeRejected carrying the server's clock, so the client can say that a clock is off and by how
// much. The time is what the Date header says anyway, at second resolution.
func writeClockError(w http.ResponseWriter, r *http.Request, now time.Time) {
	e := connect.NewError(connect.CodeUnauthenticated, errors.New("request time outside the accepted window"))
	d, _ := connect.NewErrorDetail(&symbolonv1.ProofTimeRejected{ServerTime: now.Unix()}) // a registered message: never fails
	e.AddDetail(d)
	_ = clockErrors.Write(w, r, e)
}

// writeError answers in the Connect unary error format, so Connect clients see the code.
func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"code":"`+code+`","message":"`+msg+`"}`)
}

// Privilege kinds that are not session privileges.
const (
	Public        = "public"        // no session; allowlisted in internal/api/contract_test.go
	Authenticated = "authenticated" // any valid session

	MachineRead = "machine.read" // a session privilege: the reads of a machine
)

// Privilege returns what a method declares, or "" when it declares nothing.
func Privilege(md protoreflect.MethodDescriptor) string {
	p, _ := proto.GetExtension(md.Options(), authzv1.E_Privilege).(string)
	return p
}

// MethodPrivilege returns the declared privilege of a Connect spec, or "" (deny).
func MethodPrivilege(spec connect.Spec) string {
	md, ok := spec.Schema.(protoreflect.MethodDescriptor)
	if !ok {
		return ""
	}
	return Privilege(md)
}

type interceptor struct{}

// NewInterceptor enforces the declared privilege of every method: none declared means denied.
func NewInterceptor() connect.Interceptor { return interceptor{} }

func (interceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := authorize(ctx, req.Spec()); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (interceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := authorize(ctx, conn.Spec()); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

func (interceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func authorize(ctx context.Context, spec connect.Spec) error {
	priv := MethodPrivilege(spec)
	switch priv {
	case "":
		return denied()
	case Public:
		return nil
	}
	s, ok := SessionFrom(ctx)
	if !ok {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("sign in required"))
	}
	if priv == Authenticated {
		return nil
	}
	if s.Has(priv) || (servesMachines(spec) && s.Has(MachineRead)) {
		return nil
	}
	return denied()
}

// servesMachines reports whether the method is one of the reads that machine sessions share with devices (05 MA-4).
func servesMachines(spec connect.Spec) bool {
	md, _ := spec.Schema.(protoreflect.MethodDescriptor) // there is one: MethodPrivilege read it
	yes, _ := proto.GetExtension(md.Options(), authzv1.E_Machines).(bool)
	return yes
}

func denied() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
}
