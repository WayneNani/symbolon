package harness_test

// Rows of spec/06-attack-matrix.md that no package decides yet. Each stub skips with the row's phase; the meta-test
// (matrix_test.go) checks the reason. Whoever implements a row deletes its stub here and adds the real test.

import "testing"

func TestAttack_BW03_KeyConnector(t *testing.T) { t.Skip("phase 1") }
func TestAttack_LP01_AdminReset(t *testing.T)   { t.Skip("phase 1") }
func TestAttack_BW07_KDFParams(t *testing.T)    { t.Skip("phase 1") }
func TestAttack_LP04_KDFParams(t *testing.T)    { t.Skip("phase 1") }
func TestAttack_BW11_CBCKey(t *testing.T)       { t.Skip("phase 1") }
func TestAttack_DL03_CBCInjection(t *testing.T) { t.Skip("phase 1") }
func TestAttack_DL04_KDFParams(t *testing.T)    { t.Skip("phase 1") }
func TestAttack_DL05_CBCDowngrade(t *testing.T) { t.Skip("phase 1") }
func TestAttack_DL06_Timing(t *testing.T)       { t.Skip("phase 1") }
func TestRule_R11_Signcryption(t *testing.T)    { t.Skip("phase 1") }
func TestRule_R12_NoSelfPKE(t *testing.T)       { t.Skip("phase 1") }
func TestRule_G9_NewAuthority(t *testing.T)     { t.Skip("phase 1") }
func TestRule_G7_RemovedMember(t *testing.T)    { t.Skip("phase 2") }
func TestRule_G5_MinVersion(t *testing.T)       { t.Skip("phase 1") }
func TestRule_A5_StrictEd25519(t *testing.T)    { t.Skip("phase 1") }
func TestRule_A12_NonNFC(t *testing.T)          { t.Skip("phase 1") }
func TestRule_AN_StaleIdentity(t *testing.T)    { t.Skip("phase 2") }
func TestRule_A13_ShareLink(t *testing.T)       { t.Skip("phase 2") }
func TestRule_M3_RequestLink(t *testing.T)      { t.Skip("phase 3") }
func TestRule_M1_Quorum(t *testing.T)           { t.Skip("phase 3") }
func TestRule_MS_CacheTTL(t *testing.T)         { t.Skip("phase 1") }
