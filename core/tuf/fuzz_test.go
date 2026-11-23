package tuf

import (
	"testing"
)

// FuzzParse: no input makes parse panic, and every accepted file re-encodes to a signed part that parses again.
func FuzzParse(f *testing.F) {
	w := newWorld(f)
	for _, b := range [][]byte{w.shipped, w.timestamp, w.snapshot, w.targets, []byte(`{"signatures":[],"signed":{}}`)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, role := range []string{RoleRoot, RoleTimestamp, RoleSnapshot, RoleTargets} {
			m, err := parse(b, role)
			if err != nil {
				continue
			}
			if _, err := parse(wrap(t, rawJSON(m.msg)), role); err != nil {
				t.Fatalf("canonical form of an accepted %s does not parse: %v", role, err)
			}
		}
	})
}

type rawJSON []byte

func (r rawJSON) MarshalJSON() ([]byte, error) { return r, nil }

// FuzzSums: SHA256SUMS never panics the parser, and every accepted name is a valid path segment (the armored
// signature is fuzzed in core/crypto, FuzzSSHSIG).
func FuzzSums(f *testing.F) {
	w := newWorld(f)
	f.Add(w.files["v1.0.0/SHA256SUMS"])
	f.Fuzz(func(t *testing.T, sums []byte) {
		list, err := ParseSums(sums)
		if err != nil {
			return
		}
		for name := range list {
			if !TargetPathOK(name) {
				t.Fatalf("accepted name %q", name)
			}
		}
	})
}
