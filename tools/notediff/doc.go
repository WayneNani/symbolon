// Package notediff compares Symbolon's own C2SP checkpoint code (core/tlog note.go and cosigner.go over core/crypto
// note.go, spec/20 §9.2 and §9.4) with golang.org/x/mod/sumdb/note and github.com/transparency-dev/formats
// (docs/entscheidungen.md 2026-12-22, E7): the note and checkpoint parser, verifier keys with their key IDs, and the
// verifiers and signers of the types 0x01 (x/mod), 0x04 (formats) and 0x06 (both; formats brings an ML-DSA of its own,
// filippo.io/mldsa, x/mod uses crypto/mldsa), each in both directions, so that the empty ML-DSA context of CO-3 is
// pinned by both.
//
// Symbolon may be stricter, never laxer: everything it accepts the references accept with the same meaning, and whatever
// they accept and it refuses must fall under one of the rules of expected (rules_test.go). FuzzNote and FuzzVerifierKey
// check both directions on mutated input.
//
// It is its own module so that the libraries never enter the go.mod of a Symbolon binary. Run it with make notediff;
// nightly.yml runs it with a longer fuzzing time.
package notediff
