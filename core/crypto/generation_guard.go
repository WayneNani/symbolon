//go:build symbolon_testgen && production

package crypto

// A build with both the tag symbolon_testgen and the tag production (the release build of the desktop app, Wails)
// fails here: the test generation of spec/28 CM-17 is never part of a release. scripts/build-release.sh refuses
// tags and checks every release binary for TestGenerationMarker.
var _ = theTestGenerationMustNotBeInAProductionBuild
