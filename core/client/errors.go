package client

import (
	"errors"
	"fmt"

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
)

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
	target, ok := codes[ce.Code()]
	if !ok {
		target = ErrServer
	}
	return fmt.Errorf("%w: %w", target, err)
}

// unauthenticated reports whether a Connect call failed because the session is missing or no longer valid.
func unauthenticated(err error) bool { return connect.CodeOf(err) == connect.CodeUnauthenticated }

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
