// Package items implements item revisions, padding, vault heads and attachments of Symbolon
// (spec/04-items-and-sync.md, rules IT-*, HD-*, AT-*).
//
// A revision is one CAEAD ciphertext of the padded item plaintext under a fresh item key IK, with the revision
// Header as associated data. IK is wrapped under the vault key TK of the epoch named in the header, and the author's
// identity signs the header together with the hashes of the wrapped key and the body. A vault head commits to the
// latest revision of every item through the flat hash; heads form a chain that a client extends only from the last
// head it accepted.
//
// Authorisation and key material come from other layers through two small interfaces: WriteAuthority (satisfied by
// the vault and account logs in core/logs) and KeySource (the TK keyring and grants). This package never fetches
// anything and never issues network requests; Plain.NetworkURLs is the only accessor that yields values a client may
// use for network actions (IT-8).
//
// # Errors
//
// Every error returned by this package is, or wraps, one of the Error constants below; errors reported by a
// WriteAuthority or KeySource (for example logs.ErrUnauthorised) are passed through wrapped, so errors.Is works for
// them too. Integrity failures caused by the crypto layer wrap both ErrIntegrity and the crypto error
// (crypto.ErrAuth, crypto.ErrSignature).
//
//   - ErrIntegrity: a blob, head, chunk or padding fails a check (CAEAD, signature, hash, structure, IT-1, IT-2,
//     IT-5, HD-1, HD-5, HD-7 mismatch).
//   - ErrEpoch: a revision names a TK epoch other than the one current at its vault-log position (IT-6).
//   - ErrUnknownFormat: an object is well-formed CBOR but not a known v1 shape (other version, missing item key,
//     extra or missing top-level keys), or an authenticated item plaintext does not match the item schema (IT-9).
//   - ErrRollback: a head is older than the last accepted head, or its vault-log or author position goes backwards
//     (HD-2, HD-4, HD-6). Stand-in for sync.ErrRollback until core/sync exists.
//   - ErrFork: a head at the position of the last accepted head, or one that does not link to it (HD-2). Stand-in for
//     sync.ErrFork.
//   - ErrMissing: a blob referenced by a head or a head of the chain is not available (HD-7, R14). Stand-in for
//     sync.ErrMissing.
//   - ErrAnchorPending: a head chain contains a head signed by a superseded identity and no later head of the same
//     author with an account-log position at or after the rotation (AN-1).
//   - ErrInvalid: the caller passed invalid input when writing (schema violation, oversized plaintext, misuse of a
//     revision key).
package items
