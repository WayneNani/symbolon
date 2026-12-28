// Package crypto is the only place in Symbolon that touches cryptographic primitives. It implements the binding
// decisions A1–A11, A13 and A14 of spec/review-draft0.md section A:
//
//   - labels, SHA-256, HKDF-SHA-256, len16 and the labelled HMAC-SHA-256 MAC (A1, spec 01 §2),
//   - the context-committing AEAD CAEAD and key wrapping (A2, A3),
//   - hybrid Ed25519 + ML-DSA-87 signatures with strict Ed25519 verification (A4, A5),
//   - the C2SP checkpoint signatures of the transparency log: Ed25519 and ML-DSA-44 (spec 20 §2.2–§2.4),
//   - key bundles and their 32-byte identifiers (A6),
//   - HPKE with MLKEM1024-P384 and signcryption (A7, A8),
//   - deterministic and random authority keys (A9),
//   - recovery and pairing codes (A10), safety numbers (A11) and fingerprints (A14),
//   - CAEAD-GCM and PBKDF2-HMAC-SHA-256 for share links (A13, spec 01 §4, spec 08 §3),
//   - Shamir secret sharing over GF(2^8) for emergency access (spec 12 §3),
//   - SHA-1 only as the index of the k-anonymous breach lookup (PwnedDigest, spec 10 HE-15).
//
// Every function that consumes untrusted bytes validates sizes before it allocates, never panics and returns one
// of the typed errors in errors.go. Error strings never contain key material. Secret byte strings use the Secret
// type, which refuses to be printed.
//
// A few calls into the standard library can only fail on programming errors (for example a fixed-size key of the
// wrong size). Those go through must, which panics; they are never reachable from untrusted input because the
// input has been validated before.
package crypto
