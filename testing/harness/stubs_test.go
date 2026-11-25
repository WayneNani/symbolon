package harness_test

// Rows of spec/06-attack-matrix.md that no package decides yet. Each stub skips with the row's phase; the meta-test
// (matrix_test.go) checks the reason. Whoever implements a row deletes its stub here and adds the real test.
// AP 4.4 (spec/24): the IdP rows until the gate is implemented.

import "testing"

func TestRule_IP_StaleLogin(t *testing.T) { t.Skip("phase 4") }

func TestRule_IP_ForgedAssertion(t *testing.T) { t.Skip("phase 4") }

func TestRule_IP_PolicyDowngrade(t *testing.T) { t.Skip("phase 4") }
