// Package version holds the version and commit of a release build: scripts/build-release.sh sets Version with
// -X github.com/WayneNani/symbolon/internal/version.Version=<major>.<minor>.<patch> from the release tag and Commit
// with -X ...Commit=<commit hash> when SYMBOLON_VERSION and SYMBOLON_COMMIT are set. The release workflow sets both
// for the release binaries and for the image build alike, so the server binaries of the image stay byte-identical
// to the release binaries. Source builds say "dev" and an empty commit.
package version

// Version is the release version without "v", or "dev".
var Version = "dev"

// Commit is the hash of the commit the binary was built from, or "" when the build did not say.
var Commit = ""

// Dev is the version of builds that are not releases.
const Dev = "dev"

// Describe returns Version and, if known, Commit, e.g. "1.2.3 (commit 0123abcd…)" or "dev (commit unknown)". For
// logs and operator output only: it is never sent to clients.
func Describe() string {
	c := Commit
	if c == "" {
		c = "unknown"
	}
	return Version + " (commit " + c + ")"
}
