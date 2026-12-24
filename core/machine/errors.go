package machine

// Error is the type of the sentinel errors of this package. Values are constants; compare them with errors.Is.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Sentinel errors.
const (
	// ErrState: a stored machine file (identity, state, cache) does not open, decode or belong to this machine.
	ErrState Error = "machine: invalid machine state"
	// ErrMalformed: a machine request or grant line does not decode strictly.
	ErrMalformed Error = "machine: malformed request or grant"
	// ErrTrust: the account log or the vault owner does not match the machine's trust anchor (MS-1).
	ErrTrust Error = "machine: does not match the trust anchor"
	// ErrFingerprint: a typed fingerprint is not 28 Crockford Base32 symbols.
	ErrFingerprint Error = "machine: invalid fingerprint"
	// ErrTTL: a cache TTL outside 1 second … 30 days (MS-3).
	ErrTTL Error = "machine: invalid cache TTL"
	// ErrUnknownVault: the machine holds no grant for the vault.
	ErrUnknownVault Error = "machine: no grant for this vault"
	// ErrRevoked: the vault log says that the machine's access to the vault was revoked.
	ErrRevoked Error = "machine: access to this vault was revoked"
	// ErrNoEnvelope: the vault was rotated, and the server does not deliver the machine's envelope with the new key.
	ErrNoEnvelope Error = "machine: the vault has a new key, and the server did not deliver it to this machine"
	// ErrNoCache: the server is unreachable and no cache entry exists for the vault (MS-3, fail closed).
	ErrNoCache Error = "machine: server unreachable and no cached secrets"
	// ErrExpired: the server is unreachable and the cache entry has expired (MS-3, fail closed).
	ErrExpired Error = "machine: server unreachable and the cached secrets expired"
	// ErrUnreachable: the server could not be reached. Transports wrap network failures in it; only this error lets
	// the machine fall back to its cache.
	ErrUnreachable Error = "machine: server unreachable"
	// ErrShared: the vault is not owned by one account alone (another account is or was a principal, or an org owns
	// it); a machine reads only its owner's account log and could not validate it (05 MA-6).
	ErrShared Error = "machine: a machine reads only vaults of its owner account alone (MA-6)"
	// ErrRef: a reference outside the grammar of 21 KE-7.
	ErrRef Error = "machine: invalid reference"
	// ErrInvalid: invalid input from the caller.
	ErrInvalid Error = "machine: invalid input"
)

// must panics on errors that can only come from programming mistakes (encoding of values built here).
func must[T any](v T, err error) T {
	if err != nil {
		panic("machine: internal invariant violated")
	}
	return v
}
