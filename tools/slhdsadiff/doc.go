// Package slhdsadiff compares core/crypto/slhdsa with github.com/cloudflare/circl/sign/slhdsa, the code it was
// adapted from (spec/16 §10.1): key generation from seeds, deterministic signatures and the verdict of Verify on
// mutated signatures, messages, contexts and keys, also under fuzzing (FuzzVerify). It is its own module so that
// circl never enters the client's go.mod. Run it with make slhdsa-diff; nightly.yml runs it with the full ACVP set.
package slhdsadiff
