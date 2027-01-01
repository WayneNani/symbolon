// Package api implements the Connect services of the Symbolon server. NewHandler is the only way to mount them,
// so the privilege and validation interceptors cannot be left out.
//
// The server is untrusted by its clients and stores opaque blobs. It does no cryptographic validation of content:
// log entries, heads, item blobs, envelopes and pairing messages are checked only for size (protovalidate and
// database constraints), sequence continuity (seq n needs seq n - 1 with the stated hash; item rev n needs rev
// n - 1) and uniqueness (one write per position, revision and id). Clients validate signatures, hash chains,
// heads and envelopes themselves (spec/03, spec/04, spec/05) and detect a server that lies. The only signatures
// the server verifies are sign-in signatures and request proofs (package auth), which decide access, never
// content.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"buf.build/go/protovalidate"
	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

// Config holds the dependencies of the handlers.
type Config struct {
	Store    *store.Store
	WebAuthn *auth.WebAuthn
	// Origin is this server's public origin (for example https://vault.example.org). Clients sign it into every
	// sign-in message, so a signature for one server is useless at another.
	Origin string
	// SessionTTL is the lifetime of a session (capped at 7 days by the database). Zero means 24 hours.
	SessionTTL time.Duration
	// Public limits the methods declared "public" per client address. Nil means no limit (tests).
	Public *ratelimit.Limiter
	// Requests is the limit of every request per client address, which the caller applies. A SyncService.Read takes one
	// token more from it for every query after the first. Nil means no limit (tests).
	Requests *ratelimit.Limiter
	// ShareLinks mounts ShareLinkService (spec/08). The server enables it only when it serves the recipient page.
	ShareLinks bool
	// RequestLinks mounts RequestLinkService (spec/18). The server enables it only with SYMBOLON_REQUEST_LINKS=on
	// and the submitter page.
	RequestLinks bool
	// MailConfirm accepts links with email confirmation and serves the code requests (spec/18 §10, MC-16;
	// SYMBOLON_MAIL_CONFIRM=on). The server sends no mail itself: the separate mailer reads the queue.
	MailConfirm bool
	// ShareOpen additionally limits OpenShareLink, OpenRequestLink, SubmitRequestLink and the code requests per
	// client address (SL-15, RL-15, MC-12). Nil means no extra limit (tests).
	ShareOpen *ratelimit.Limiter
	// Attachments is the attachment quota per vault and per account (spec/04 AT-8). Zero values mean the defaults.
	Attachments store.Quota
	// Items is the quota of item revisions per vault and per account (spec/04 IQ-1). Zero values mean the defaults.
	Items store.Quota
	// PushOrigins are the push origins subscription endpoints may belong to (spec/17 NT-8, NT-19, normalised by
	// push.ParseOrigins). Empty: the server accepts no subscriptions.
	PushOrigins []string
	// Log is the transparency log behind TransparencyService (spec/20, required).
	Log *translog.Log
	// IdP are the issuers with their key sets that IdP assertions may come from (spec/24 IP-13,
	// SYMBOLON_IDP_ISSUERS). Empty: no org can set an IdP mirror.
	IdP IdPIssuers
	// Now is the clock of the IdP checks (IP-10) and of the stateless sign-in challenges (SV-2a); nil means time.Now.
	Now func() time.Time
}

type server struct {
	st          *store.Store
	wa          *auth.WebAuthn
	origin      string
	ttl         time.Duration
	quota       store.Quota
	items       store.Quota
	pushOrigins []string
	mail        bool
	log         *translog.Log
	keys        *challengeKeys // MAC keys of the stateless sign-in challenges (SV-2a)
	idp         IdPIssuers
	now         func() time.Time
	requests    *ratelimit.Limiter
	rpID        string // the WebAuthn RP ID (RI-5), reported by GetRelyingParty (RI-8)
}

// Limits of the transport. A request body is at most auth.MaxBody (item blobs plus framing); a response at most 16 MiB
// (a log page of 8 MiB plus one entry; item blobs end at 512 KiB, one alone is larger).
const (
	readMaxBytes = auth.MaxBody
	sendMaxBytes = 16 << 20
)

// NewHandler serves every Connect service with rate limiting (public methods), the privilege interceptor,
// validation and the IdP gate (spec/24 IP-14), in that order. Validation runs after authorization, so a caller without access never sees the
// rules.
func NewHandler(cfg Config) http.Handler {
	s := &server{st: cfg.Store, wa: cfg.WebAuthn, origin: cfg.Origin, ttl: cfg.SessionTTL, quota: cfg.Attachments,
		items: cfg.Items, pushOrigins: cfg.PushOrigins, mail: cfg.MailConfirm, log: cfg.Log, idp: cfg.IdP,
		now: cfg.Now, requests: cfg.Requests}
	s.keys = &challengeKeys{read: s.st.ChallengeKeys}
	if cfg.WebAuthn != nil {
		s.rpID = cfg.WebAuthn.RPID()
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.ttl == 0 {
		s.ttl = 24 * time.Hour
	}
	if s.quota.Vault == 0 {
		s.quota.Vault = store.DefaultVaultQuota
	}
	if s.quota.Account == 0 {
		s.quota.Account = store.DefaultAccountQuota
	}
	if s.items.Vault == 0 {
		s.items.Vault = store.DefaultItemVaultQuota
	}
	if s.items.Account == 0 {
		s.items.Account = store.DefaultItemAccountQuota
	}
	interceptors := []connect.Interceptor{keepRefusal()}
	if cfg.Public != nil {
		interceptors = append(interceptors, ratelimit.Interceptor(cfg.Public, func(spec connect.Spec) bool {
			return auth.MethodPrivilege(spec) == auth.Public
		}))
	}
	if cfg.ShareOpen != nil {
		interceptors = append(interceptors, ratelimit.Interceptor(cfg.ShareOpen, func(spec connect.Spec) bool {
			return linkProcedures[spec.Procedure]
		}))
	}
	interceptors = append(interceptors, auth.NewInterceptor(), newValidator(), errorMapper(), s.idpGate())
	opts := []connect.HandlerOption{
		connect.WithInterceptors(interceptors...),
		connect.WithReadMaxBytes(readMaxBytes),
		connect.WithSendMaxBytes(sendMaxBytes),
	}
	mounts := []func() (string, http.Handler){
		func() (string, http.Handler) { return symbolonv1connect.NewAuthServiceHandler(authServer{s}, opts...) },
		func() (string, http.Handler) {
			return symbolonv1connect.NewAccountServiceHandler(accountServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewVaultServiceHandler(vaultServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewPairingServiceHandler(pairingServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewMachineServiceHandler(machineServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewSharingServiceHandler(sharingServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewPrivacyServiceHandler(privacyServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewAttachmentServiceHandler(attachmentServer{vaultServer{s}}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewEmergencyServiceHandler(emergencyServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewOrgRelayServiceHandler(orgRelayServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewAccessServiceHandler(accessServer{s}, opts...)
		},
		func() (string, http.Handler) {
			return symbolonv1connect.NewAgentServiceHandler(agentServer{s}, opts...)
		},
		func() (string, http.Handler) { return symbolonv1connect.NewPushServiceHandler(pushServer{s}, opts...) },
		func() (string, http.Handler) {
			return symbolonv1connect.NewTransparencyServiceHandler(transparencyServer{s}, opts...)
		},
		func() (string, http.Handler) { return symbolonv1connect.NewIdPServiceHandler(idpServer{s}, opts...) },
	}
	if cfg.ShareLinks {
		mounts = append(mounts, func() (string, http.Handler) {
			return symbolonv1connect.NewShareLinkServiceHandler(shareLinkServer{s}, opts...)
		})
	}
	if cfg.RequestLinks {
		mounts = append(mounts, func() (string, http.Handler) {
			return symbolonv1connect.NewRequestLinkServiceHandler(requestLinkServer{s}, opts...)
		})
	}
	routes := services{}
	mounts = append(mounts, func() (string, http.Handler) {
		return symbolonv1connect.NewSyncServiceHandler(syncServer{s, routes}, opts...)
	})
	for _, mount := range mounts {
		path, h := mount()
		routes[path] = h
	}
	return routes
}

// linkProcedures are the anonymous calls of the link pages that share the per-address limit (SL-15, RL-15, MC-12).
var linkProcedures = map[string]bool{
	OpenShareLinkProcedure:       true,
	OpenRequestLinkProcedure:     true,
	SubmitRequestLinkProcedure:   true,
	SendShareLinkCodeProcedure:   true,
	SendRequestLinkCodeProcedure: true,
}

// identity returns the RLS identity of the authenticated caller.
func identity(ctx context.Context) (store.Identity, error) {
	s, ok := auth.SessionFrom(ctx)
	if !ok {
		return store.Identity{}, errUnauthenticated
	}
	return store.Identity{Account: s.Account, Authority: s.AuthorityID, Machine: s.Machine, Privileges: s.Privileges}, nil
}

var (
	errUnauthenticated = errors.New("no session in context")
	errSignIn          = errors.New("sign-in failed")
)

// errorMapper passes every error of the IdP gate and the handlers through toConnect.
func errorMapper() connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			res, err := next(ctx, req)
			if err != nil {
				return nil, toConnect(ctx, err)
			}
			return res, nil
		}
	})
}

// toConnect keeps database and verification details out of responses; they go to the log with the request id.
func toConnect(ctx context.Context, err error) error {
	var ce *connect.Error
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, errUnauthenticated), errors.Is(err, errSignIn):
		return connect.NewError(connect.CodeUnauthenticated, errors.New("sign in required"))
	case errors.Is(err, store.ErrForbidden):
		return connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
	case errors.Is(err, store.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, errors.New("not found"))
	case errors.Is(err, store.ErrConflict):
		return connect.NewError(connect.CodeAborted, errors.New("already written; fetch the current state and retry"))
	case errors.Is(err, store.ErrSequence):
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("does not continue the stored chain"))
	case errors.Is(err, store.ErrInvalid):
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invalid input"))
	case errors.Is(err, store.ErrInvite):
		return connect.NewError(connect.CodePermissionDenied, errors.New("invalid invite"))
	case errors.Is(err, store.ErrRateLimited):
		return connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests"))
	case errors.Is(err, store.ErrVaultFull):
		return quotaFull("the storage quota of the vault is full", false)
	case errors.Is(err, store.ErrAccountFull):
		return quotaFull("the storage quota of the account is full", true)
	case errors.Is(err, store.ErrIdPRefused):
		return connect.NewError(connect.CodePermissionDenied, errors.New("IdP login refused"))
	case errors.Is(err, auth.ErrPRFOutput):
		return connect.NewError(connect.CodeInvalidArgument, errors.New("remove PRF results before sending"))
	default:
		slog.ErrorContext(ctx, "request failed", "err", err)
		return connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
}

func ts(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }

// id16 converts a validated 16-byte field.
func id16(b []byte) store.ID {
	var id store.ID
	copy(id[:], b)
	return id
}

// optHash maps an empty hash to SQL null.
func optHash(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// optInt64 converts an optional validated uint64 (nil: absent).
func optInt64(v *uint64) *int64 {
	if v == nil {
		return nil
	}
	n := int64Of(*v)
	return &n
}

// pageSize returns the requested page size or def when it is 0.
func pageSize(n int32, def int) int {
	if n <= 0 {
		return def
	}
	return int(n)
}

// int64Of converts a validated uint64 (protovalidate bounds it to the int64 range).
func int64Of(v uint64) int64 {
	if v > 1<<63-1 {
		return 1<<63 - 1
	}
	return int64(v)
}

// uint64Of converts a stored non-negative int64 (database CHECK constraints keep it non-negative).
func uint64Of(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// validator is the protovalidate interceptor. It runs after authorization.
type validator struct{ v protovalidate.Validator }

func newValidator() connect.Interceptor { return validator{protovalidate.GlobalValidator} }

func (v validator) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := v.check(req.Any()); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (v validator) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next // no streaming methods; a future one must validate each message itself
}

func (v validator) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (v validator) check(msg any) error {
	m, ok := msg.(proto.Message)
	if !ok {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invalid input"))
	}
	err := v.v.Validate(m)
	if err == nil {
		return nil
	}
	cerr := connect.NewError(connect.CodeInvalidArgument, errors.New("invalid input"))
	var ve *protovalidate.ValidationError
	if errors.As(err, &ve) {
		if d, derr := connect.NewErrorDetail(ve.ToProto()); derr == nil {
			cerr.AddDetail(d)
		}
	}
	return cerr
}
