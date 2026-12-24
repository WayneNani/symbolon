// Package machine implements the machine side of Symbolon's secret store (spec/05-protocols.md §10,
// spec/07-client-state.md §6, spec/02-keys.md §8): the machine identity (MK-1, MK-2), its trust anchor (MS-1), the
// persistent machine state (MachineState), and the encrypted secrets cache with a TTL (MS-2…MS-4).
//
// A machine is a read-only principal of vault logs (MK-3). It never writes to the server: it fetches the trusted
// owner's account log, the vault log, the head chain and the blobs through a sync.Engine, opens the TK envelopes of
// its grant and of later rotations and decrypts the secrets locally. After every successful live fetch it seals the
// decrypted secrets of the accepted head under its state key (CAEAD "secrets-cache"). It uses that cache only if the
// server is unreachable (an error that matches ErrUnreachable) and the entry has not expired by its own clock;
// otherwise it fails closed (MS-3). A live response older than the cached head is a rollback (MS-4).
//
// The server is an adversary. Every decoder in this package (Local, State, Request, Grant, cache files) is strict:
// canonical CBOR without unknown keys, size limits before decoding, sorted lists, and it never panics.
//
// ParseRef and Select are the references of the machine services (21 KE-7, KE-9; 22 BR-2).
//
// Errors: ErrState (a stored file that does not open or decode), ErrMalformed (a request or grant line that does
// not decode), ErrTrust (an account or vault owner that does not match the trust anchor), ErrFingerprint (a typed
// fingerprint that is not 28 Crockford Base32 symbols), ErrTTL (a TTL outside 1 s … 30 days), ErrUnknownVault (no
// grant for the vault), ErrRevoked (the vault log ended the machine's access), ErrNoEnvelope (the server withholds the
// key of a rotation), ErrNoCache and ErrExpired (the server is unreachable and no usable cache entry exists),
// ErrUnreachable (wrapped by transports for network failures), and sync.ErrRollback / sync.ErrFork for MS-4;
// ErrRef (a reference outside the grammar).
package machine
