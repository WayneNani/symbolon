package josediff

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/oidc"
)

// Fuzz modes (the low bits of mode).
const (
	modeEC  = 1 << iota // ES256 with the key "ec" instead of RS256 with "rsa2048"
	modeRaw             // header and payload are the segment text itself, not base64url-encoded by the target
	modeAlt             // ES256: an ASN.1 signature; RS256: the signature without its first byte
)

// ignoredClaims are the claims of deviation D3: Symbolon does not read them, the libraries decode them into typed
// fields.
var ignoredClaims = []string{"at_hash", "jti", "_claim_names", "_claim_sources"}

// FuzzVerify signs fuzzed headers and payloads (or fuzzed segment text) with a key of the main set and checks that
// core/oidc or the broker never accept a token the libraries reject (apart from deviation D3, which is re-checked
// without the ignored claims) and that accepted tokens read the same claims.
func FuzzVerify(f *testing.F) {
	w := theMainWorld(f)
	k := allKeys()
	good := claims(nil)
	for _, c := range []struct {
		header, payload string
		mode            uint8
	}{
		{hdr("RS256", "rsa2048", nil), good, 0},
		{hdr("ES256", "ec", map[string]any{"typ": "JWT"}), claims(map[string]any{"aud": []string{clientID}}), modeEC},
		{hdr("ES256", "ec", nil), good, modeEC | modeAlt},
		{hdr("RS256", "rsa2048", nil), good, modeAlt},
		{`{"alg":"none","alg":"RS256","kid":"rsa2048"}`, good, 0},
		{`{"alg":"RS\u0032\u0035\u0036","kid":"rsa2048","x5t":"x"}`, good, 0},
		{hdr("RS256", "rsa2048", map[string]any{"crit": []string{"b64"}, "b64": true}), good, 0},
		{hdr("RS256", "rsa2048", nil), claims(map[string]any{"at_hash": 1, "nbf": now + skew}), 0},
		{hdr("RS256", "rsa2048", nil), strings.Replace(good, `"iss":`, `"ISS":"x","iss":`, 1), 0},
		{hdr("RS256", "rsa2048", nil), claims(map[string]any{"exp": now - skew + 1, "iat": now - 100, "sub": "ü\u0000"}), 0},
		{b64([]byte(hdr("RS256", "rsa2048", nil))), b64([]byte(good)), modeRaw},
		{b64([]byte(hdr("ES256", "ec", nil))) + "=", b64([]byte(good)) + "\n", modeRaw | modeEC},
	} {
		f.Add([]byte(c.header), []byte(c.payload), c.mode)
	}
	f.Fuzz(func(t *testing.T, header, payload []byte, mode uint8) {
		s, alg := k.rsa2048, "RS256"
		if mode&modeEC != 0 {
			s, alg = k.ec, "ES256"
		}
		h, p := b64(header), b64(payload)
		if mode&modeRaw != 0 {
			h, p = string(header), string(payload)
		}
		raw := signRaw(s, alg, h, p, mode&modeAlt != 0)
		o, b, l := w.oidcVerdict(raw), w.brokerVerdict(raw), w.libVerdict(raw)
		for _, ours := range []struct {
			name string
			v    verdict
		}{{"core/oidc", o}, {"broker", b}} {
			if !ours.v.ok {
				continue
			}
			lib, d := l, ""
			if reduced, changed := normalize(ours.v.payload); changed {
				// D3, D5: the libraries read the token as if the ignored claims and the case variants were absent
				lib, d = w.libVerdict(signRaw(s, alg, h, b64(reduced), false)), " (re-signed without D3/D5 claims)"
				lib.payload = ours.v.payload
			}
			if !lib.ok {
				t.Fatalf("%s accepts a token the libraries reject%s (%s): %q", ours.name, d, lib.err, raw)
			}
			if !sameClaims(ours.v, lib) {
				t.Fatalf("%s and the libraries read different claims%s: %#v vs %#v", ours.name, d, ours.v, lib)
			}
		}
	})
}

// signRaw signs the segments h and p as they are; alt selects the ASN.1 form (ES256) or a truncated signature.
func signRaw(s *signer, alg, h, p string, alt bool) string {
	in := h + "." + p
	switch {
	case alt && alg == "ES256":
		return in + "." + b64(s.sign("ES256-DER", in))
	case alt:
		return in + "." + b64(s.sign(alg, in)[1:])
	}
	return in + "." + b64(s.sign(alg, in))
}

// libClaims are the claims that go-oidc and go-jose's jwt package decode; encoding/json matches their names
// case-insensitively.
var libClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "at_hash", "jti", "_claim_names",
	"_claim_sources"}

// jsonFold folds a member name like encoding/json: every rune upper-cased after lower-casing (ſ is S, ı is I).
func jsonFold(s string) string { return strings.ToUpper(strings.ToLower(s)) }

// normalize removes from a payload that Symbolon accepted the claims of deviation D3 (ignoredClaims) and of D5
// (names that equal a claim of libClaims only under case folding, which Symbolon treats as other claims, RFC 7519
// §4). changed is false if there is nothing to remove.
func normalize(payload string) (reduced []byte, changed bool) {
	m, err := oidc.JSONObject([]byte(payload))
	if err != nil {
		return nil, false
	}
	for name := range m {
		variant := slices.ContainsFunc(libClaims, func(c string) bool { return c != name && jsonFold(c) == jsonFold(name) })
		if variant || slices.Contains(ignoredClaims, name) {
			delete(m, name)
			changed = true
		}
	}
	if !changed {
		return nil, false
	}
	reduced, err = json.Marshal(m)
	if err != nil {
		return nil, false
	}
	return reduced, true
}
