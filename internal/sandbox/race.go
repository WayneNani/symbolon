//go:build race

package sandbox

// raceEnabled: the race detector reserves terabytes of address space, so RLIMIT_AS is not set in race builds.
const raceEnabled = true
