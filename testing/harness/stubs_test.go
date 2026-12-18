package harness_test

// Rows of spec/06-attack-matrix.md that no package decides yet. Each stub skips with the row's phase; the meta-test
// (matrix_test.go) checks the reason. Whoever implements a row deletes its stub here and adds the real test.

import "testing"

func TestRule_KS13_SubstitutedLockCredential(t *testing.T) {
	t.Skip("phase 5") // spec/07 KS-13b, docs/entwurf-security-key-standard.md
}
