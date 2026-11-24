package harness_test

import "testing"

// Rows of spec/06-attack-matrix.md that no package decides yet. Each stub skips with the row's phase; the meta-test
// (matrix_test.go) checks the reason. Whoever implements a row deletes its stub here and adds the real test.

// TestRule_KE_MaliciousServer: spec/21 KE-10, KE-11 (symbolon-eso behind a malicious or unreachable server).
func TestRule_KE_MaliciousServer(t *testing.T) {
	t.Skip("phase 4")
}
