//go:build race

package harness_test

// The simulation runs in one goroutine: under the race detector, which makes it about eight times slower, one run per
// group only shows that it works there.
func init() { simChecks, simBarrierChecks = 1, 1 }
