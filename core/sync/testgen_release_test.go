//go:build !symbolon_testgen

package sync_test

// testGeneration is the generation of the accounts the tests create: generation 1 (0) without the tag
// symbolon_testgen; with it, every test runs on accounts of the test generation (28 CM-17).
const testGeneration = 0
