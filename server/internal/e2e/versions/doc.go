// Package versions tests Symbolon across its own versions (docs/release.md "Versionstests"): the programs of older
// states (release tags and other commits) against the programs of this tree. Every program runs as its own process,
// as users run it: symbolon, the app's backend (appdriver), symbolon-server and symbolon-admin.
//
//   - Frozen states (TestFrozen, every pull request): testdata/<state> holds the data directories and the database
//     that the programs of that state wrote. The current symbolon-admin migrates the database, the current clients
//     open the directories, read everything, write and open them again; they are also killed at every request to the
//     server, and the directory must still open.
//   - Matrix (TestMatrix, every night): programs built from the old state against the current ones, in both directions.
//   - TestFreeze writes testdata/<state> (scripts/versions.sh freeze).
//
// The tests run only with SYMBOLON_TEST_VERSIONS=1 (make test-versions) and then need SYMBOLON_TEST_DATABASE_URL: they
// build the programs, which would slow down every other run of the server tests.
package versions
