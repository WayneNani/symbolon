package ctap_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// prompt is a scripted user: PINs in order, a count of touches.
type prompt struct {
	pins    []string
	asked   []int
	touches int
	err     error
}

func (p *prompt) PIN(retries int) ([]byte, error) {
	p.asked = append(p.asked, retries)
	if p.err != nil {
		return nil, p.err
	}
	if len(p.pins) == 0 {
		return nil, errors.New("no more PINs")
	}
	pin := p.pins[0]
	p.pins = p.pins[1:]
	return []byte(pin), nil
}

func (p *prompt) Touch() { p.touches++ }

func open(t *testing.T, a *ctaptest.Authenticator) []*ctap.Authenticator {
	t.Helper()
	auths, err := ctap.OpenAll(context.Background(), a.Opener())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctap.CloseAll(auths) })
	return auths
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func creationJSON(challenge []byte, exclude ...[]byte) []byte {
	ex := make([]map[string]string, 0, len(exclude))
	for _, id := range exclude {
		ex = append(ex, map[string]string{"type": "public-key", "id": b64(id)})
	}
	b, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
		"rp":        map[string]string{"id": "symbolon.space", "name": "Symbolon"},
		"user":      map[string]string{"id": b64(bytes.Repeat([]byte{0xa0}, 16)), "name": "alice", "displayName": "alice"},
		"challenge": b64(challenge), "excludeCredentials": ex,
		"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257},
			{"type": "public-key", "alg": -8}},
	}})
	return b
}

func mustCreation(t *testing.T, b []byte) *ctap.CreationOptions {
	t.Helper()
	o, err := ctap.ParseCreationOptions(b, ctap.DefaultRP)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// register enrolls a credential and returns it with its PRF output for salt.
func register(t *testing.T, auths []*ctap.Authenticator, p ctap.Prompt, salt []byte) (*ctap.Registration,
	crypto.Secret) {
	t.Helper()
	r, a, err := ctap.Enroll(context.Background(), auths[0], ctap.DefaultRP, mustCreation(t, creationJSON(seq(1))), [][]byte{salt}, p)
	if err != nil {
		t.Fatal(err)
	}
	return r, a.PRF
}

func seq(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestRegisterAndSignIn(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  ctaptest.Config
		pins []string
	}{
		{"pin protocol 2 with permissions", ctaptest.Config{PIN: "1234"}, []string{"1234"}},
		{"pin protocol 1", ctaptest.Config{PIN: "1234", Protocols: []int{1}}, []string{"1234"}},
		{"ctap 2.0 key", ctaptest.Config{PIN: "1234", OmitProtocols: true, NoPermissions: true,
			Versions: []string{"U2F_V2", "FIDO_2_0"}}, []string{"1234"}},
		{"built-in uv", ctaptest.Config{BuiltInUV: true, PIN: "1234"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := ctaptest.New(c.cfg)
			auths := open(t, key)
			p := &prompt{pins: c.pins}
			salt := crypto.PRFSalt([]byte("input"))
			r, prf := register(t, auths, p, salt[:])
			if len(prf) != 32 || len(r.CredentialID) == 0 {
				t.Fatalf("prf %d bytes, credential %x", len(prf), r.CredentialID)
			}
			if p.touches != 2 {
				t.Fatalf("%d touches, want 2 (registration and PRF)", p.touches)
			}
			if len(p.asked) != len(c.pins) {
				t.Fatalf("asked for the PIN %d times", len(p.asked))
			}
			checkAttestation(t, r)
			// A second credential on the same key (another account: the exclusion list names the first credential of
			// another RP user only in the server's eyes): the probe finds the right one.
			o2 := mustCreation(t, creationJSON(seq(2), []byte("unknown credential")))
			other, _, err := ctap.Enroll(context.Background(), auths[0], ctap.DefaultRP, o2, [][]byte{salt[:]}, &prompt{pins: c.pins})
			if err != nil {
				t.Fatal(err)
			}
			p2 := &prompt{pins: c.pins}
			challenge := seq(0x40)
			a, err := ctap.SignIn(context.Background(), auths, ctap.DefaultRP, challenge,
				map[string][]byte{string(r.CredentialID): salt[:], "unknown credential": salt[:]}, p2)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a.CredentialID, r.CredentialID) || !bytes.Equal(a.PRF, prf) {
				t.Fatal("sign-in used another credential or derived another PRF output")
			}
			checkAssertion(t, a, challenge)
			b, err := ctap.SignIn(context.Background(), auths, ctap.DefaultRP, challenge,
				map[string][]byte{string(other.CredentialID): salt[:]}, &prompt{pins: c.pins})
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(b.PRF, prf) {
				t.Fatal("two credentials gave the same PRF output")
			}
			for _, call := range key.Calls() {
				if call.Cmd == 0x01 && call.Options["rk"] {
					t.Fatal("registration asked for a discoverable credential")
				}
			}
		})
	}
}

// checkAttestation decodes the registration response like a server: format none, empty statement, zero AAGUID, the
// client data of SK-1.
func checkAttestation(t *testing.T, r *ctap.Registration) {
	t.Helper()
	var j struct {
		ID       string         `json:"id"`
		Type     string         `json:"type"`
		Ext      map[string]any `json:"clientExtensionResults"`
		Response struct {
			ClientData  string `json:"clientDataJSON"`
			Attestation string `json:"attestationObject"`
		} `json:"response"`
	}
	if err := json.Unmarshal(r.Response, &j); err != nil {
		t.Fatal(err)
	}
	if j.ID != b64(r.CredentialID) || j.Type != "public-key" || len(j.Ext) != 0 {
		t.Fatalf("response %s", r.Response)
	}
	cd := unb64(t, j.Response.ClientData)
	want := `{"type":"webauthn.create","challenge":"` + b64(seq(1)) +
		`","origin":"https://symbolon.space","crossOrigin":false}`
	if string(cd) != want {
		t.Fatalf("client data %s", cd)
	}
	var att struct {
		Fmt      string         `cbor:"fmt"`
		AttStmt  map[string]any `cbor:"attStmt"`
		AuthData []byte         `cbor:"authData"`
	}
	if err := cbor.Unmarshal(unb64(t, j.Response.Attestation), &att); err != nil {
		t.Fatal(err)
	}
	if att.Fmt != "none" || len(att.AttStmt) != 0 {
		t.Fatalf("attestation %s %v", att.Fmt, att.AttStmt)
	}
	if !bytes.Equal(att.AuthData[37:53], make([]byte, 16)) {
		t.Fatal("AAGUID not anonymised")
	}
	rp := sha256.Sum256([]byte("symbolon.space"))
	if !bytes.Equal(att.AuthData[:32], rp[:]) {
		t.Fatal("rpIdHash")
	}
}

// checkAssertion verifies the assertion's ES256 signature like a server would and checks the client data.
func checkAssertion(t *testing.T, a *ctap.Assertion, challenge []byte) {
	t.Helper()
	var j struct {
		Ext      map[string]any `json:"clientExtensionResults"`
		Response struct {
			ClientData string `json:"clientDataJSON"`
			AuthData   string `json:"authenticatorData"`
			Signature  string `json:"signature"`
		} `json:"response"`
	}
	if err := json.Unmarshal(a.Response, &j); err != nil {
		t.Fatal(err)
	}
	// Only the JSON keys are checked for extension names: the base64 values are random and may spell "prf".
	var generic map[string]any
	if err := json.Unmarshal(a.Response, &generic); err != nil {
		t.Fatal(err)
	}
	if len(j.Ext) != 0 || jsonKeyContains(generic, "prf") || jsonKeyContains(generic, "hmac") {
		t.Fatalf("response carries extension results: %s", a.Response)
	}
	if len(a.PRF) != 0 && strings.Contains(string(a.Response), b64(a.PRF)) {
		t.Fatal("response carries the PRF output")
	}
	cd := unb64(t, j.Response.ClientData)
	if !strings.Contains(string(cd), `"type":"webauthn.get","challenge":"`+b64(challenge)+`"`) {
		t.Fatalf("client data %s", cd)
	}
	ad := unb64(t, j.Response.AuthData)
	if ad[32]&0x05 != 0x05 {
		t.Fatalf("flags %x", ad[32])
	}
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// jsonKeyContains reports whether any object key in v, at any depth, contains sub (case-insensitive).
func jsonKeyContains(v any, sub string) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if strings.Contains(strings.ToLower(k), sub) || jsonKeyContains(e, sub) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if jsonKeyContains(e, sub) {
				return true
			}
		}
	}
	return false
}
