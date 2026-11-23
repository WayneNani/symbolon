// Package version holds the version of a release build: scripts/build-release.sh sets Version with
// -X github.com/WayneNani/symbolon/internal/version.Version=<major>.<minor>.<patch> from the release tag (only for
// the client binaries, so the server binaries stay byte-identical to the image's). Source builds say "dev".
package version

// Version is the release version without "v", or "dev".
var Version = "dev"

// Dev is the version of builds that are not releases.
const Dev = "dev"
