//go:build race

package importer

// raceEnabled: the race detector slows the parser down several times over (TestHostileVolume).
const raceEnabled = true
