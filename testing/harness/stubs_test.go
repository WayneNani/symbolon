package harness_test

// Rows of spec/06-attack-matrix.md that no package decides yet. Each stub skips with the row's phase; the meta-test
// (matrix_test.go) checks the reason. Whoever implements a row deletes its stub here and adds the real test.

import "testing"

func TestRule_G7_RemovedMember(t *testing.T) { t.Skip("phase 2") }
func TestRule_AN_StaleIdentity(t *testing.T) { t.Skip("phase 2") }
func TestRule_A13_ShareLink(t *testing.T)    { t.Skip("phase 2") }
func TestRule_M3_RequestLink(t *testing.T)   { t.Skip("phase 3") }
func TestRule_M1_Quorum(t *testing.T)        { t.Skip("phase 3") }
func TestRule_MS_CacheTTL(t *testing.T)      { t.Skip("phase 1") }
