package harness_test

// Rows of spec/06-attack-matrix.md that no package decides yet. Each stub skips with the row's phase; the meta-test
// (matrix_test.go) checks the reason. Whoever implements a row deletes its stub here and adds the real test.

import "testing"

// TestRule_BR_MaliciousServer: spec/22 BR-3, BR-5…BR-7 (AP 4.1).
func TestRule_BR_MaliciousServer(t *testing.T) { t.Skip("phase 4") }

// TestRule_BR_ForgedTokens: spec/22 BR-14…BR-23 (AP 4.1).
func TestRule_BR_ForgedTokens(t *testing.T) { t.Skip("phase 4") }
