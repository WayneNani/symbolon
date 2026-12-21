// Package sync implements the client side of Symbolon's sync (spec/04-items-and-sync.md §3) and the persistent
// client state (spec/07-client-state.md): the Transport interface through which every client reaches a server
// (spec/harness.md), the adapters from core/logs to core/items (Authority, Keyring), and the Engine that fetches
// and validates the account log, vault logs, heads and blobs of one account, keeps high-water marks, heads, pins and
// gossip counters in a ClientState encrypted under the state key (CS-2), and detects rollbacks, forks and withheld
// objects. It also cross-checks heads between the account's own devices (07 §7), merges handovers (07 §5), runs
// the transport side of pairing and head confirmation (05 §3, §3.1) around core/account, and shares vaults between
// accounts (05 §8, §9): contacts and pins of other accounts (PN-1…PN-3), org logs with invitations (03 §6, PN-4),
// grants with signcrypted TK envelopes (also to the expanded members of a group, OL-3, OL-4), revocation with
// rotation, re-anchoring after an own rotation (AN-2) and the keys of shared vaults (TK-2, VL-6).
//
// The server is an adversary: everything a Transport returns is decoded strictly and validated by core/logs and
// core/items before it changes any state. Every public Engine operation either succeeds as a whole and persists the
// new state, or fails and leaves the persisted high-water marks unchanged.
//
// # Errors
//
// Errors of core/logs and core/items are passed through wrapped; those that mean a rollback, fork or withheld object
// also match the freshness errors of this package:
//
//   - ErrRollback: logs.ErrRollback or items.ErrRollback, a head chain that the server truncated, or a position from
//     gossip or a handover that the server does not serve (FR-2, HD-2, HO-1, XC-2).
//   - ErrFork: logs.ErrFork or items.ErrFork, or the same head position with another hash in gossip (FR-2, HD-2).
//   - ErrMissing: items.ErrMissing, a blob or head the server withholds (HD-7, R14).
//
// A head chain with an unanchored head (items.ErrAnchorPending) also matches logs.ErrAnchorPending (AN-1).
//
// ErrRollback, ErrFork and ErrMissing also match items.ErrRollback, items.ErrFork and items.ErrMissing, the
// stand-ins core/items used before this package existed. Further errors: ErrState (a stored state that does not open
// or belongs to another holder, account or server), ErrMalformed (a record from the server that does not decode),
// ErrNoKey, ErrNotReady, ErrNoPairingWindow (05 PR-11), ErrDeclined, ErrInvalid, ErrMismatch (a safety number that
// does not match), ErrGap (a log that a re-upload after a server restore cannot reconnect, 28 RU-2), and the
// transport errors ErrConflict, ErrSequence, ErrNotFound,
// ErrForbidden, ErrRateLimited and ErrTooLarge that Transport implementations return for the server's refusals.
package sync
