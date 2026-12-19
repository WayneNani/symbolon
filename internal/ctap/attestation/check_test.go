package attestation

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func TestCheck(t *testing.T) {
	k := testKeys()
	noExt := func(c *x509.Certificate) { c.ExtraExtensions = nil }
	ext := func(v []byte) func(*x509.Certificate) {
		return func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{aaguidExt(v)} }
	}
	ou := func(v ...string) func(*x509.Certificate) {
		return func(c *x509.Certificate) { c.Subject.OrganizationalUnit = v }
	}
	expired := func(c *x509.Certificate) { c.NotAfter = testNow.Add(-time.Hour) }
	notYet := func(c *x509.Certificate) { c.NotBefore = testNow.Add(time.Hour) }
	flip := func(b []byte) []byte { b[len(b)-1] ^= 1; return b }
	repeat := func(n int) func(*fixture) [][]byte {
		return func(f *fixture) [][]byte {
			x := make([][]byte, n)
			for i := range x {
				x[i] = f.leaf.Raw
			}
			return x
		}
	}
	otherID := append([]byte{}, testAAGUID...)
	otherID[0] ^= 0xff
	cases := []struct {
		name   string
		sc     scenario
		reason error // nil: confirmed
	}{
		// Valid attestations (SK-4a 1–3).
		{"ES256", scenario{}, nil},
		{"ES256 with intermediate", scenario{inter: true}, nil},
		{"ES384", scenario{alg: -35, leafKey: k.p384, inter: true}, nil},
		{"Ed25519", scenario{alg: -8, leafKey: k.ed25519}, nil},
		{"RS256 2048 bits", scenario{alg: -257, leafKey: k.rsa2048}, nil},
		{"RS256 4096 bits", scenario{alg: -257, leafKey: k.rsa4096}, nil},
		{"no AAGUID extension", scenario{leafTmpl: noExt}, nil},
		{"root also in x5c", scenario{x5c: func(f *fixture) [][]byte { return [][]byte{f.leaf.Raw, f.root.Raw} }}, nil},
		{"four certificates", scenario{inter: true, x5c: func(f *fixture) [][]byte {
			return [][]byte{f.leaf.Raw, f.inter.Raw, f.root.Raw, f.root2.Raw}
		}}, nil},
		{"unknown attStmt key", scenario{stmt: func(m map[string]any) { m["ecdaaKeyId"] = []byte{1} }}, nil},
		{"other flags", scenario{authData: func(b []byte) []byte { b[32] = flagAT; return b }}, nil},

		// SK-4a 1: format.
		{"none", scenario{fmt: "none"}, errFormat},
		{"fido-u2f", scenario{fmt: "fido-u2f"}, errFormat},
		{"tpm", scenario{fmt: "tpm"}, errFormat},
		{"format in other case", scenario{fmt: "Packed"}, errFormat},
		{"packed without x5c", scenario{stmt: func(m map[string]any) { delete(m, "x5c") }}, errSelf},
		{"packed with empty x5c", scenario{x5c: func(*fixture) [][]byte { return [][]byte{} }}, errSelf},

		// SK-4a 4: hostile statements.
		{"attStmt too large", scenario{stmt: func(m map[string]any) { m["pad"] = make([]byte, maxAttStmt) }}, errAttStmtSize},
		{"attStmt at the size limit", scenario{rawStmt: padStmt(maxAttStmt)}, nil},
		{"attStmt not CBOR", scenario{rawStmt: func(*fixture, map[string]any) []byte { return []byte{0xff} }}, errAttStmt},
		{"attStmt empty", scenario{rawStmt: func(*fixture, map[string]any) []byte { return nil }}, errAttStmt},
		{"attStmt trailing byte", scenario{rawStmt: func(_ *fixture, m map[string]any) []byte {
			b, err := cbor.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			return append(b, 0)
		}}, errAttStmt},
		{"attStmt duplicate key", scenario{rawStmt: dupAlgStmt}, errAttStmt},
		{"alg not an integer", scenario{stmt: func(m map[string]any) { m["alg"] = "ES256" }}, errAttStmt},
		{"x5c not certificates", scenario{stmt: func(m map[string]any) { m["x5c"] = []int{1} }}, errAttStmt},
		{"x5c over the CBOR limit", scenario{x5c: repeat(17)}, errAttStmt},
		{"five certificates", scenario{x5c: repeat(5)}, errTooManyCerts},
		{"no alg", scenario{stmt: func(m map[string]any) { delete(m, "alg") }}, errNoAlg},
		{"certificate too large", scenario{x5c: func(f *fixture) [][]byte {
			return [][]byte{f.leaf.Raw, make([]byte, maxCertSize+1)}
		}}, errCertSize},
		{"certificate at the size limit", scenario{x5c: func(f *fixture) [][]byte {
			return [][]byte{f.leaf.Raw, make([]byte, maxCertSize)}
		}}, errCert},
		{"leaf not a certificate", scenario{x5c: func(*fixture) [][]byte { return [][]byte{{0x30, 0x00}} }}, errCert},

		// Authenticator data and client data hash.
		{"authData too short", scenario{authData: func(b []byte) []byte { return b[:authDataMin-1] }}, errAuthData},
		{"authData empty", scenario{authData: func([]byte) []byte { return nil }}, errAuthData},
		{"authData without flags", scenario{authData: func(b []byte) []byte { return b[:32] }}, errAuthData},
		{"authData fixed part without AT", scenario{authData: func(b []byte) []byte { b[32] &^= flagAT; return b[:authDataMin] }}, errNoAT},
		{"authData without AAGUID", scenario{authData: func(b []byte) []byte { return b[:authDataMin+aaguidSize-1] }}, errAuthData},
		{"authData with AAGUID only", scenario{authData: func(b []byte) []byte { return b[:authDataMin+aaguidSize] }}, nil},
		{"AT flag missing", scenario{authData: func(b []byte) []byte { b[32] &^= flagAT; return b }}, errNoAT},
		{"clientDataHash short", scenario{cdh: make([]byte, 31)}, errClientDataHash},

		// SK-4a 2: leaf.
		{"leaf v1", scenario{x5c: func(f *fixture) [][]byte { return [][]byte{v1Leaf(t, f)} }}, errLeafVersion},
		{"leaf CA", scenario{leafTmpl: func(c *x509.Certificate) { c.IsCA = true }}, errLeafCA},
		{"leaf without basic constraints", scenario{leafTmpl: func(c *x509.Certificate) { c.BasicConstraintsValid = false }}, errLeafCA},
		{"leaf OU wrong", scenario{leafTmpl: ou("Authenticator attestation")}, errLeafOU},
		{"leaf OU missing", scenario{leafTmpl: ou()}, errLeafOU},
		{"leaf OU twice", scenario{leafTmpl: ou(leafOU, leafOU)}, errLeafOU},
		{"AAGUID extension differs", scenario{leafTmpl: ext(octets(otherID))}, errAAGUIDMismatch},
		{"AAGUID extension not DER", scenario{leafTmpl: ext([]byte{0x04, 0x10})}, errAAGUIDExt},
		{"AAGUID extension trailing data", scenario{leafTmpl: ext(append(octets(testAAGUID), 0))}, errAAGUIDExt},
		{"AAGUID extension 15 bytes", scenario{leafTmpl: ext(octets(testAAGUID[:15]))}, errAAGUIDExt},
		{"AAGUID extension 17 bytes", scenario{leafTmpl: ext(octets(append(testAAGUID[:16:16], 0)))}, errAAGUIDExt},

		// SK-4a 2, 4: signature and algorithm.
		{"signature wrong", scenario{sig: flip}, errSig},
		{"signature empty", scenario{sig: func([]byte) []byte { return nil }}, errSig},
		{"signed by another key", scenario{signKey: k.root2}, errSig},
		{"alg unknown", scenario{alg: -999}, errAlg},
		{"alg ES512", scenario{alg: -36}, errAlg},
		{"alg RS1", scenario{alg: -65535, leafKey: k.rsa4096}, errAlg},
		{"ES384 with P-256 key", scenario{alg: -35}, errKey},
		{"ES256 with P-384 key", scenario{leafKey: k.p384}, errKey},
		{"EdDSA with P-256 key", scenario{alg: -8}, errKey},
		{"RS256 with P-256 key", scenario{alg: -257}, errKey},
		{"ES256 with Ed25519 key", scenario{leafKey: k.ed25519}, errSig},
		{"ES256 with RSA key", scenario{leafKey: k.rsa4096}, errSig},
		{"EdDSA with RSA key", scenario{alg: -8, leafKey: k.rsa4096}, errSig},
		{"RS256 with Ed25519 key", scenario{alg: -257, leafKey: k.ed25519}, errSig},
		{"RS256 4104 bits", scenario{alg: -257, leafKey: k.rsa4104}, errKey},

		// SK-4a 3: chain and list.
		{"AAGUID not in list", scenario{listID: otherID}, errUnknownAAGUID},
		{"root foreign", scenario{listRoot: func(f *fixture) *x509.Certificate { return f.root2 }}, errChain},
		{"root only in x5c", scenario{
			x5c:      func(f *fixture) [][]byte { return [][]byte{f.leaf.Raw, f.root.Raw} },
			listRoot: func(f *fixture) *x509.Certificate { return f.root2 },
		}, errChain},
		{"intermediate missing", scenario{inter: true, x5c: func(f *fixture) [][]byte { return [][]byte{f.leaf.Raw} }}, errChain},
		{"intermediate garbage", scenario{x5c: func(f *fixture) [][]byte { return [][]byte{f.leaf.Raw, {1}} }}, errCert},
		{"leaf expired", scenario{leafTmpl: expired}, errChain},
		{"leaf not yet valid", scenario{leafTmpl: notYet}, errChain},
		{"intermediate expired", scenario{inter: true, interTmpl: expired}, errChain},
		{"intermediate not yet valid", scenario{inter: true, interTmpl: notYet}, errChain},
		{"root expired", scenario{rootTmpl: expired}, errChain},
		{"root not yet valid", scenario{rootTmpl: notYet}, errChain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, s := tc.sc.build(t)
			got := l.Check(s, testNow)
			want := Result{Confirmed: true, Model: testModel}
			if tc.reason != nil {
				want = Result{Reason: tc.reason.Error()}
			}
			if got != want {
				t.Fatalf("Check = %+v, want %+v", got, want)
			}
		})
	}
}

// TestCheckInputsUntouched checks that Check does not write into the caller's slices (signedData copies).
func TestCheckInputsUntouched(t *testing.T) {
	l, s := scenario{}.build(t)
	ad := append(make([]byte, 0, len(s.AuthData)+64), s.AuthData...)
	s.AuthData = ad
	spare := ad[len(ad):cap(ad)]
	before := append([]byte{}, spare...)
	if r := l.Check(s, testNow); !r.Confirmed {
		t.Fatalf("Check = %+v", r)
	}
	if !bytes.Equal(spare, before) {
		t.Fatal("Check wrote past the end of AuthData")
	}
}

func TestCheckNilAndEmptyList(t *testing.T) {
	_, s := scenario{}.build(t)
	for name, l := range map[string]*List{"nil": nil, "zero": {}} {
		if r := l.Check(s, testNow); r != (Result{Reason: errUnknownAAGUID.Error()}) {
			t.Errorf("%s: Check = %+v", name, r)
		}
	}
}

// TestCheckTime checks the validity window at its edges: the leaf is valid from NotBefore to NotAfter inclusive.
func TestCheckTime(t *testing.T) {
	l, s := scenario{}.build(t)
	leafNotBefore, leafNotAfter := testNow.AddDate(-1, 0, 0), testNow.AddDate(5, 0, 0)
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{testNow, true},
		{leafNotAfter, true},
		{leafNotAfter.Add(time.Second), false},
		{leafNotBefore, true},
		{leafNotBefore.Add(-time.Second), false},
	} {
		if r := l.Check(s, tc.at); r.Confirmed != tc.want {
			t.Errorf("Check at %v = %+v, want confirmed %v", tc.at, r, tc.want)
		}
	}
}

func TestKeyFits(t *testing.T) {
	k := testKeys()
	for _, tc := range []struct {
		name  string
		pub   any
		curve string
		want  bool
	}{
		{"P-256", k.p256.Public(), "P-256", true},
		{"P-384 as P-256", k.p384.Public(), "P-256", false},
		{"RSA 4096", k.rsa4096.Public(), "", true},
		{"RSA 4104", k.rsa4104.Public(), "", false},
		{"Ed25519", k.ed25519.Public(), "", true},
		{"nil", nil, "", true},
	} {
		if got := keyFits(tc.pub, tc.curve); got != tc.want {
			t.Errorf("%s: keyFits = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// padStmt encodes the statement with an unknown key "pad" so that it has exactly n bytes.
func padStmt(n int) func(*fixture, map[string]any) []byte {
	return func(_ *fixture, m map[string]any) []byte {
		pad := 0
		for {
			m["pad"] = make([]byte, pad)
			b, err := cbor.Marshal(m)
			if err != nil {
				panic(err)
			}
			if len(b) == n {
				return b
			}
			pad += n - len(b) // converges once the length header of pad stops growing
		}
	}
}
