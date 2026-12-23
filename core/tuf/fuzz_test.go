package tuf

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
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

// FuzzSums: SHA256SUMS never panics the parser, and every accepted name is a valid target path of one segment (the
// armored signature is fuzzed in core/crypto, FuzzSSHSIG).
func FuzzSums(f *testing.F) {
	w := newWorld(f)
	f.Add(w.files["v1.0.0/SHA256SUMS"])
	f.Fuzz(func(t *testing.T, sums []byte) {
		list, err := ParseSums(sums)
		if err != nil {
			return
		}
		for name := range list {
			if !TargetPathOK(name) || strings.Contains(name, "/") {
				t.Fatalf("accepted name %q", name)
			}
		}
	})
}

// FuzzReleaseSignatures: the hybrid signature file of a release (SHA256SUMS.sigs, PQ-4) never panics the check, and
// a file that passes names at least the threshold of distinct release keys.
func FuzzReleaseSignatures(f *testing.F) {
	w := newHybridWorld(f)
	sums := w.files["v1.0.0/"+SumsName]
	f.Add(w.releaseSigs(sums, w.relKey...))
	f.Add(w.releaseSigs(sums, w.rootKeys[0]))
	f.Add([]byte(`{"signatures":[]}`))
	f.Fuzz(func(t *testing.T, sig []byte) {
		if VerifyReleaseSignatures(w.shipped, sums, sig) != nil {
			return
		}
		ids := map[string]bool{}
		for _, s := range ParseReleaseSignatures(sig) {
			ids[s.KeyID] = true
		}
		if len(ids) < w.relThr {
			t.Fatalf("accepted with %d distinct keys", len(ids))
		}
	})
}

// FuzzKey: a key entry of a root (UP-4, PQ-2) never panics the parser; an accepted key has an SSH half, a hybrid key
// exactly an SLH half of the right size and a classical one none, and its canonical JSON decodes to the same key id.
func FuzzKey(f *testing.F) {
	for _, k := range []*testKey{newKey(f), newHybridKey(f)} {
		f.Add(canonical(k.key))
	}
	f.Add([]byte(`{"keytype":"x","scheme":"y","keyval":{}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var k Key
		if DecodeStrict(b, &k) != nil {
			return
		}
		if k.Check() != nil {
			return
		}
		if k.SSHBlob() == nil {
			t.Fatal("accepted key without an SSH half")
		}
		if k.IsHybrid() != (len(k.SLHPublic()) == crypto.SLHPublicKeySize) {
			t.Fatalf("hybrid %v with an SLH half of %d bytes", k.IsHybrid(), len(k.SLHPublic()))
		}
		var again Key
		if err := DecodeStrict(canonical(k), &again); err != nil {
			t.Fatal(err)
		}
		if again.ID() != k.ID() {
			t.Fatal("key id changed by the canonical form")
		}
	})
}
