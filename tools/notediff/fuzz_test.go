package notediff

import "testing"

// FuzzNote compares the parsers and, on notes both accept, the verifiers of every known key. The references accept
// more than Symbolon only by the rules of rules_test.go.
func FuzzNote(f *testing.F) {
	log, co := keys(f)
	all := append([]key{log}, co...)
	f.Add(signed(f, checkpoint(20852), 1000, log, co[0]).Encode())
	f.Add(signed(f, checkpoint(1), 0, co[1]).Encode())
	f.Add(signed(f, checkpoint(0), 5, all...).Encode())
	f.Add([]byte(origin + "\n01\nAAAA\next\n\n" + sigLine("w", 1, 1) + sigLine("w", 1, 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, _, ok := compareNote(t, b); ok {
			compareVerify(t, n, all)
		}
	})
}

// FuzzVerifierKey compares the verdicts on verifier keys.
func FuzzVerifierKey(f *testing.F) {
	log, co := keys(f)
	for _, k := range []key{log, co[0], co[1]} {
		f.Add(k.vkey)
	}
	f.Fuzz(func(t *testing.T, s string) { compareKey(t, s) })
}
