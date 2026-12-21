package tuftest

import "testing"

// SkipRealSLHUnderRace skips a test whose run is dominated by real SLH-DSA signing in a race-detector build. circl
// computes Keccak in Go, which the race detector instruments (about 25 times slower; the copy before used the
// assembly of crypto/sha3), while the flows of these tests run in one goroutine and find no race. The normal test
// jobs run them in full.
func SkipRealSLHUnderRace(t testing.TB) {
	t.Helper()
	if raceEnabled {
		t.Skip("real SLH-DSA under the race detector; covered by the normal test run")
	}
}
