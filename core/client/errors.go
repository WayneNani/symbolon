package client

import (
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Error is the type of the sentinel errors of this package. Compare them with errors.Is.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors of this package. Refusals of the server are the transport errors of core/sync (sync.ErrConflict,
// sync.ErrSequence, sync.ErrNotFound, sync.ErrForbidden, sync.ErrRateLimited, sync.ErrTooLarge, sync.ErrInvalid),
// wrapped together with the Connect error.
const (
	// ErrConfig: the configuration is invalid (server URL with a path, query, user info or without host).
	ErrConfig Error = "client: invalid configuration"
	// ErrInsecure: the server URL does not use https and AllowInsecureHTTP is not set.
	ErrInsecure Error = "client: server URL must use https"
	// ErrUnauthenticated: the operation needs a session and there is none, or the server ended it (expired,
	// signed out, authority revoked) and it could not be renewed.
	ErrUnauthenticated Error = "client: sign in required"
	// ErrUnimplemented: the operation belongs to a later phase (reading other accounts' logs, org logs; spec/05 §8,
	// §10) or the server does not offer it.
	ErrUnimplemented Error = "client: not implemented in phase 1"
	// ErrProtocol: the server's response is malformed (wrong identifier sizes, pages that do not advance).
	ErrProtocol Error = "client: malformed server response"
	// ErrLimit: the server's responses to one operation exceed the configured size limit.
	ErrLimit Error = "client: server response exceeds the size limit"
	// ErrServer: the server failed (internal error) or answered with an unexpected code.
	ErrServer Error = "client: server error"
	// ErrUnavailable: the server could not be reached or answered Unavailable (connection refused, DNS, TLS
	// handshake timeout, a proxy without upstream). Machines may then use their cache (spec/07 MS-3).
	ErrUnavailable Error = "client: server unavailable"
	// ErrStorageFull: the item revisions of the vault, or of this account in all vaults, reached the server's quota
	// (spec/04 IQ-1). It also matches sync.ErrRateLimited, but waiting does not help.
	ErrStorageFull Error = "client: storage quota reached"
	// ErrClock: the server refused a request only because the time of its proof lies outside its window (spec/05
	// SV-11): this device's clock or the server's is off. Signing in again would not help, so the client does not.
	// The error is a *ClockError with the difference the server claims.
	ErrClock Error = "client: this device's clock differs from the server's"
)

// ClockError is ErrClock with the difference between the server's clock, as the server reports it, and this
// device's clock when the refusal arrived. The value is only for display (SV-11): a malicious server can report any
// time, so nothing else uses it: no proof is signed with it, no expiry is judged by it.
type ClockError struct {
	// Offset is the server's reported time minus this device's time, rounded to seconds: positive when the server
	// is ahead of this device.
	Offset time.Duration
	err    error
}

// Error implements the error interface.
func (e *ClockError) Error() string {
	d, dir := e.Offset, "ahead of"
	if d < 0 {
		d, dir = -d, "behind"
	}
	return fmt.Sprintf("%s: the server reports a clock %s %s this device's (not verified; set this device's clock "+
		"by NTP, never by the server)", ErrClock, d, dir)
}

// Is makes a ClockError match ErrClock.
func (e *ClockError) Is(target error) bool { return target == ErrClock }

// Unwrap returns the Connect error.
func (e *ClockError) Unwrap() error { return e.err }

// clockRefusal returns the server time of a refusal with the detail ProofTimeRejected (SV-11), only for the code
// Unauthenticated, under which the server sends it.
func clockRefusal(err error) (int64, bool) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return 0, false
	}
	if ce.Code() != connect.CodeUnauthenticated {
		return 0, false
	}
	for _, d := range ce.Details() {
		v, err := d.Value()
		if err != nil {
			continue
		}
		if r, ok := v.(*symbolonv1.ProofTimeRejected); ok {
			return r.GetServerTime(), true
		}
	}
	return 0, false
}

// clockError returns the ClockError of a refusal at the server's time server, judged against this device's time
// now. A server time beyond what time.Duration can hold saturates (time.Time.Sub); it is only displayed.
func clockError(server int64, now time.Time, err error) error {
	return &ClockError{Offset: time.Unix(server, 0).Sub(now.Truncate(time.Second)), err: err}
}

// codes maps the Connect codes the server answers with (server/README.md) to the errors of this package and
// core/sync.
var codes = map[connect.Code]error{
	connect.CodeAborted:            sync.ErrConflict,
	connect.CodeAlreadyExists:      sync.ErrConflict,
	connect.CodeFailedPrecondition: sync.ErrSequence,
	connect.CodeNotFound:           sync.ErrNotFound,
	connect.CodePermissionDenied:   sync.ErrForbidden,
	connect.CodeResourceExhausted:  sync.ErrRateLimited,
	connect.CodeInvalidArgument:    sync.ErrInvalid,
	connect.CodeUnauthenticated:    ErrUnauthenticated,
	connect.CodeUnimplemented:      ErrUnimplemented,
	connect.CodeUnavailable:        ErrUnavailable,
}

// mapErr wraps an error of a Connect call so that it matches the corresponding sentinel. Errors without a Connect
// code (network, TLS, size limits of the client) are returned unchanged; the Connect messages are the server's
// generic texts and never contain payloads.
func mapErr(err error) error {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return err
	}
	if idpRefusal(ce) {
		return fmt.Errorf("%w: %w", sync.ErrIdPLogin, err) // the server's IdP gate (spec/24 IP-14)
	}
	if account, full := quotaRefusal(ce); full {
		scope := "this vault"
		if account {
			scope = "this account"
		}
		return fmt.Errorf("%w for %s: %w: %w", ErrStorageFull, scope, sync.ErrRateLimited, err)
	}
	target, ok := codes[ce.Code()]
	if !ok {
		target = ErrServer
	}
	return fmt.Errorf("%w: %w", target, err)
}

// unauthenticated reports whether a Connect call failed because the session is missing or no longer valid.
func unauthenticated(err error) bool { return connect.CodeOf(err) == connect.CodeUnauthenticated }

// quotaRefusal reports whether a Connect error carries the detail StorageQuotaExceeded (spec/04 IQ-1), and whether the
// quota is the account's.
func quotaRefusal(ce *connect.Error) (account, full bool) {
	if ce.Code() != connect.CodeResourceExhausted {
		return false, false
	}
	for _, d := range ce.Details() {
		v, err := d.Value()
		if err != nil {
			continue
		}
		if q, ok := v.(*symbolonv1.StorageQuotaExceeded); ok {
			return q.GetAccount(), true
		}
	}
	return false, false
}

// idpRefusal reports whether a Connect error carries the detail IdPLoginRequired of the server's IdP gate.
func idpRefusal(ce *connect.Error) bool {
	for _, d := range ce.Details() {
		v, err := d.Value()
		if err != nil {
			continue
		}
		if _, ok := v.(*symbolonv1.IdPLoginRequired); ok {
			return true
		}
	}
	return false
}
