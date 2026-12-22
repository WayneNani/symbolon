// Package tlog implements the transparency log of account logs (spec/20-transparency.md): the Merkle tree of RFC
// 9162 §2.1 over SHA-256 (leaf and node hashing, the root of a list of leaves, the compact range of a growing tree),
// the generation and verification of inclusion and consistency proofs, the leaf format with the account tag, tree
// heads and witness co-signatures, the witness's append-only decision (WI-2, WI-3) and the client's view of the tree
// with its per-account sequences, conflicts and monitoring checks (TL-3…TL-8). It does no I/O.
//
// The C2SP formats of spec 20 §9 live next to today's heads and co-signatures and are not used yet (OI-303, P2 to P4):
// checkpoints as signed notes (note.go: strict parser and encoder, the computed origin, verifier keys), and co-signers
// with their quorum and the witness's decision on checkpoints (cosigner.go). The signatures are core/crypto's.
//
// The tree and proof arithmetic (compact ranges, which nodes a proof holds, the verification of inclusion and
// consistency proofs) is github.com/transparency-dev/merkle's, with this package's hashing (docs/entscheidungen.md
// 2026-12-21); the tests compare it with RFC 9162's algorithms written out from the text (reference_test.go).
// Only this package imports the library (depguard).
//
// The server is an adversary: every leaf, head, proof and co-signature it serves is decoded strictly and verified
// here; nothing it claims is trusted. Proof verifiers refuse a proof longer than MaxProof hashes before they look at
// it, and any proof whose length is not the one the sizes determine before they hash.
//
// Errors: ErrMalformed (an encoding that does not decode strictly), ErrProof (a proof that does not verify),
// ErrRollback (a head smaller than one seen before), ErrSplit (a head that is not an extension of one seen before),
// ErrOrigin (a head of another server), ErrSignature (a co-signature that does not verify), ErrTooLarge (a view
// beyond MaxViewLeaves), ErrUnlogged (validated entries that the tree does not hold), ErrMismatch (validated entries
// that differ from the logged ones), ErrConflict (a conflict of a monitored account), ErrUnwitnessed (entries not yet
// covered by enough co-signatures). A co-signer of a checkpoint does not count with ErrUncosigned (a line is missing),
// ErrSignature (a line does not verify), ErrAhead (TL-15) or ErrSpread (CO-2).
package tlog
