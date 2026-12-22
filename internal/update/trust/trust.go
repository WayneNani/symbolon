// Package trust holds the trusted root built into the programs (spec/16 UP-5): the updater verifies the published
// metadata with it, the repository tooling (symbolon-tuf, symbolon-release) the files it builds on (UP-17).
package trust

import _ "embed" // the root

// Root is release/tuf/1.root.json of the root ceremony (docs/release.md). Later roots reach a client through the
// chain of signed roots.
//
//go:embed root.json
var Root []byte
