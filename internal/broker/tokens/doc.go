// Package tokens holds the adapters of symbolon-broker that mint short-lived HTTP API tokens for AI agents at a
// third-party service (spec/22-broker.md). The broker decides policy, resolves the vault secrets the adapters need,
// writes the audit log and enforces rate limits and replay protection; an adapter only talks to its service and
// returns an Issued: the token, the end of its window and a non-secret reference for the audit log.
//
// Five adapters exist:
//
//   - Forgejo (and Gitea) creates a personal access token of one (bot) user per issuance with basic auth and
//     deletes it after its end with Reap. Forgejo tokens have no expiry of their own, so the token's name is the
//     ledger: "symbolon-broker-<16 hex>-<expiry in Unix seconds>". Reap lists the user's tokens and deletes every
//     token whose name follows that grammar exactly and whose expiry has passed, so the tokens of a broker that
//     crashed (or of an Issue whose response was lost) are deleted by the next reap; other names are never touched.
//   - GitHubApp exchanges a JWT signed with the app's private key for an installation access token, optionally
//     narrowed to repositories and permissions.
//   - OAuth2 runs the client credentials grant (RFC 6749 §4.4) with client_secret_basic against a token endpoint
//     (Keycloak, Authentik, Authelia and the like), or the refresh token grant (RFC 6749 §6) of a confidential or
//     public client (Home Assistant), and requires an expires_in in the answer. A rotated refresh token in the
//     answer is dropped and reported (Issued.Rotated): the broker cannot store it.
//   - Proxmox logs in to Proxmox VE with a (bot) user's password and creates an API token without privilege
//     separation (the user's ACLs) whose expiry PVE enforces; the id "sb-<16 hex>-<expiry>" is the ledger of
//     Reap, which deletes the user's ended tokens of that grammar.
//   - Cloudflare creates an account or user API token with a parent token that may create tokens, with strict
//     policies (single accounts and zones by id), optional client addresses and an expires_on that Cloudflare
//     enforces; the name has the grammar of the Forgejo tokens, and Reap deletes ended tokens of that grammar.
//
// GitHub installation tokens and OAuth 2.0 access tokens cannot be shortened or (in general) revoked by the
// broker: they stay valid at the service until the service's own expiry. Proxmox and Cloudflare tokens end at the
// service at the end of the broker's window (rounded up to a second) and are deleted afterwards. Issued.Expires is
// the end of the broker's window (the earlier of the two), after which the proxy stops using the token.
//
// Every adapter uses an http.Client built by NewClient: TLS 1.2 or later, no proxy from the environment, no
// redirects, no cookies and fixed timeouts. Configuration is validated before any request (ErrConfig), every
// response body is bounded (MaxBody) and must be application/json, and errors never carry a token, password,
// secret, JWT or response body. The context of Issue and Reap must not be nil (a caller's bug: it panics).
package tokens

// Error is the type of the sentinel errors of this package. Messages never contain secret material.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors of this package.
const (
	// ErrConfig reports an invalid adapter configuration or argument (including a ttl that is not positive).
	ErrConfig Error = "tokens: invalid configuration"
	// ErrUpstream reports a service that is unreachable, too slow, or answers with an unexpected status or a
	// redirect.
	ErrUpstream Error = "tokens: upstream failure"
	// ErrResponse reports a malformed or out-of-range response: wrong content type, oversized body, invalid JSON,
	// missing members, members of the wrong type or values outside their range.
	ErrResponse Error = "tokens: invalid response"
)
