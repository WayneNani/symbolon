// Package eso is symbolon-eso (spec/21-kubernetes.md, AP 4.5): a Symbolon machine (spec/05 §10) inside a Kubernetes
// cluster that answers the External Secrets Operator's webhook provider with single values.
//
// The machine is seeded from a read-only Kubernetes Secret into a writable directory (Seed, KE-1…KE-3) and opened
// with core/machine, which validates everything the server sends (MS-1…MS-5). Handler serves the only endpoint,
// GET /v1/secret?ref=symbolon://<vault>/<item>[/<field>] (KE-5): a global rate limit before authentication
// (KE-13), a bearer token compared by its SHA-256 against every configured client (KE-6), the strict reference
// grammar (ParseRef, KE-7), the client's allow-list before any fetch (Rule, KE-8), the resolution of the CLI's
// `symbolon read` (KE-9) and fixed status codes in which 404 means only "verified absent" (KE-11). MachineSource
// serialises the machine's fetches, falls back to the machine cache only when the server is unreachable and reuses
// a live fetch for a short window (KE-10). Main runs the service with TLS, the loopback health listener (KE-15) and
// graceful shutdown, and the subcommands "healthcheck" and "hash-token".
//
// No value, token or token hash is ever logged or put into an error body (KE-14).
package eso

// Error is the type of the sentinel errors of this package. Messages never contain secret material.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors of this package.
const (
	// ErrRef reports a reference or an allow-list rule outside the grammar of KE-7 and KE-8.
	ErrRef Error = "eso: invalid reference"
	// ErrConfig reports an invalid configuration file (KE-13).
	ErrConfig Error = "eso: invalid configuration"
	// ErrSeed reports a seed file that is missing, too large or of the wrong size (KE-2, KE-3).
	ErrSeed Error = "eso: invalid machine seed"
	// ErrToken reports a token outside the grammar of KE-6.
	ErrToken Error = "eso: invalid token" //nolint:gosec // G101: an error message, not a credential
	// ErrSetup reports an invalid setting of the environment (listen addresses, durations, TLS).
	ErrSetup Error = "eso: invalid setting"
)
