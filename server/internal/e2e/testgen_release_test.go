//go:build !symbolon_testgen

package e2e_test

// testGeneration is the generation of the accounts the tests create: generation 1 (0) without the tag
// symbolon_testgen; with it, the end-to-end tests run on accounts of the test generation against the real server
// and Postgres (28 CM-17), so that every limit of the API contract and the schema that hard-wires generation 1 fails.
const testGeneration = 0
