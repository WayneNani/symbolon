//go:build race

package sandbox

// raceEnabled: the race detector maps large writable shadow memory, so RLIMIT_DATA is not set in race builds.
const raceEnabled = true
