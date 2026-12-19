package attestation

import "testing"

// FuzzCheck feeds arbitrary statements to Check, which must never panic (05 SK-4a 4). The seed is a valid
// attestation with an intermediate, so the fuzzer starts from inputs that reach every step.
func FuzzCheck(f *testing.F) {
	l, s := scenario{inter: true}.build(f)
	f.Add(s.Fmt, s.AttStmt, s.AuthData, s.ClientDataHash)
	_, u2f := scenario{fmt: "fido-u2f"}.build(f)
	f.Add(u2f.Fmt, u2f.AttStmt, u2f.AuthData, u2f.ClientDataHash)
	f.Fuzz(func(t *testing.T, format string, attStmt, authData, cdh []byte) {
		r := l.Check(Statement{Fmt: format, AttStmt: attStmt, AuthData: authData, ClientDataHash: cdh}, testNow)
		if r.Confirmed == (r.Reason != "") || r.Confirmed != (r.Model != "") {
			t.Fatalf("inconsistent result %+v", r)
		}
	})
}
