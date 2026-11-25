package testvectors

import (
	"github.com/WayneNani/symbolon/core/oidc"
)

// genIdP returns the derivations of the IdP policy (spec/24): the nonce that binds an ID token to a server session
// key (IP-6), the subject binding (IP-12) and the PKCE S256 challenge (RFC 7636, IP-6).
func genIdP() (*File, error) {
	f := &File{Construction: "idp", Spec: "24 IP-6, IP-12; labels 01 §13",
		Notes: "nonce = base64url(H(LABEL(\"idp-nonce\") || session_key)); subject = H(LABEL(\"idp-subject\") || " +
			"len16(issuer) || issuer || sub); challenge = base64url(SHA-256(verifier)); base64url without padding."}
	for _, k := range []struct {
		name string
		key  []byte
	}{{"nonce of a session key", seq(0x40, 32)}, {"nonce of another session key", seq(0x41, 32)}} {
		f.Vectors = append(f.Vectors, Vector{Name: k.name, Input: map[string]string{"session_key": h(k.key)},
			Output: map[string]string{"nonce": oidc.Nonce(k.key)}, Valid: true})
	}
	for _, s := range []struct{ name, issuer, sub string }{
		{"subject", "https://idp.example.org/realms/team", "user-1"},
		{"subject: issuer and sub split differently", "https://idp.example.org/realms/tea", "muser-1"},
	} {
		sub := oidc.Subject(s.issuer, s.sub)
		f.Vectors = append(f.Vectors, Vector{Name: s.name, Input: map[string]string{"issuer": s.issuer, "sub": s.sub},
			Output: map[string]string{"subject": h(sub[:])}, Valid: true})
	}
	v := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // RFC 7636 appendix B
	f.Vectors = append(f.Vectors, Vector{Name: "pkce challenge (RFC 7636 appendix B)",
		Input: map[string]string{"verifier": v}, Output: map[string]string{"challenge": oidc.Challenge(v)}, Valid: true})
	return f, nil
}
