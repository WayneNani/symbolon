//go:build symbolon_testgen

package sync_test

import "github.com/WayneNani/symbolon/core/crypto"

// testGeneration: with the tag symbolon_testgen every test of this package runs on accounts of the test generation
// (28 CM-17), so that every length, label and type that hard-wires generation 1 fails a test.
const testGeneration = crypto.GenerationTest
