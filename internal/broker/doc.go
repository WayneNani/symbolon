// Package broker is symbolon-broker (spec/22-broker.md, AP 4.1): a Symbolon machine (spec/05 §10) on a host of its
// own that exchanges the OIDC ID tokens of CI jobs (GitHub Actions, Forgejo Actions) for short-lived credentials.
//
// The policy is a vault item read through the machine (BR-5…BR-7, ParsePolicy, PolicySource). A token is verified
// with core/oidc and core/crypto only (Verifier, BR-15…BR-22; the parser is the one of spec/24 IP-10): strict
// base64url and JSON, a header with RS256 or ES256 and a kid and nothing that could carry a key, the key pinned or
// fetched for the token's issuer (KeySets, BR-20, BR-21), audience, time, restart fence and a replay cache keyed by
// the hash of the signing input.
// The role's claim patterns decide what is issued (Role.Match, BR-14): static secrets (BR-29), a dynamic Postgres
// user through the DynamicDB of package pgroles (BR-24…BR-27), an SSH certificate from the CA key in the vault
// (BR-28). Handler serves POST /v1/exchange with a global rate limit before parsing and a per-role limit after
// (BR-30…BR-32); every request ends in one line of the hash-chained audit log (Audit, BR-33). Main runs the
// service with TLS, the loopback health listener, the policy refresher and the Postgres reapers.
//
// The broker also mints short-lived HTTP API tokens for AI agents (§5a, BR-38…BR-44): the policy's agent roles name
// one adapter of package tokens each (Forgejo, GitHub App, OAuth 2.0, Proxmox VE, Cloudflare; ssh certifies a key)
// with credentials as vault references, which count as the broker's own keys. Handler serves POST /v1/agent:
// Broker.Agent syncs the owner's account log through the broker's machine (Self), opens the grant a device
// signcrypted to the machine's bundle (core/agent), applies the role's limit and the grant's replay key, mints one
// token and signcrypts it to the agent bundle the grant names. ReapTokens deletes expired Forgejo, Cloudflare and
// Proxmox VE tokens with the Postgres reapers.
//
// No token, value, password or private key is ever logged or put into an error body.
package broker

import "fmt"

// Error is the type of the sentinel errors of this package. Messages never contain secret material.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors of this package. Handler maps them to status codes (BR-31).
const (
	// ErrToken reports an ID token that fails a check of BR-15…BR-22 (401).
	ErrToken Error = "broker: token rejected" //nolint:gosec // G101: an error message, not a credential
	// ErrGrant reports an agent grant that fails a check of BR-40 (401).
	ErrGrant Error = "broker: agent grant rejected"
	// ErrRestarted reports an agent grant from before the restart fence (BR-41, 401).
	ErrRestarted Error = "broker: agent grant from before the restart fence"
	// ErrForbidden reports a role that does not exist or does not match the token (403).
	ErrForbidden Error = "broker: role not allowed"
	// ErrRequest reports a malformed request body (400).
	ErrRequest Error = "broker: invalid request"
	// ErrRateLimited reports an exceeded rate limit (429).
	ErrRateLimited Error = "broker: rate limited"
	// ErrUpstream reports a failed vault validation, a Postgres or template failure (502).
	ErrUpstream Error = "broker: upstream failure"
	// ErrUnavailable reports a missing or stale policy, a missing key set, a full replay cache or target (503).
	ErrUnavailable Error = "broker: unavailable"
	// ErrPolicy reports an invalid policy (BR-7, BR-8…BR-14).
	ErrPolicy Error = "broker: invalid policy"
	// ErrKeySet reports an invalid JWK set (BR-20).
	ErrKeySet Error = "broker: invalid key set"
	// ErrRef reports a reference outside the grammar of BR-2.
	ErrRef Error = "broker: invalid reference"
	// ErrConfig reports an invalid local configuration.
	ErrConfig Error = "broker: invalid configuration"
)

// errUpstream wraps ErrUpstream with a message that never contains secret material.
func errUpstream(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUpstream}, args...)...)
}
