package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/rpid"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func site(t *testing.T, origin, id string) Site {
	t.Helper()
	s, err := NewSite(origin, id)
	check(t, err)
	return s
}

// hexBytes is a byte string, hex in the vector file.
type hexBytes []byte

func (h *hexBytes) UnmarshalText(b []byte) (err error) {
	*h, err = hex.AppendDecode(nil, b)
	return err
}

type vector struct {
	Name         string   `json:"name"`
	PrivateKey   hexBytes `json:"private_key"`
	CredentialID hexBytes `json:"credential_id"`
	Registration struct {
		Challenge         hexBytes `json:"challenge"`
		ClientData        hexBytes `json:"client_data"`
		AttestationObject hexBytes `json:"attestation_object"`
	} `json:"registration"`
	Authentication struct {
		Challenge         hexBytes `json:"challenge"`
		ClientData        hexBytes `json:"client_data"`
		AuthenticatorData hexBytes `json:"authenticator_data"`
		Signature         hexBytes `json:"signature"`
	} `json:"authentication"`
}

// key returns the private key as an item holds it.
func (v *vector) key(t *testing.T) (der, public []byte) {
	t.Helper()
	if strings.Contains(v.Name, "Ed25519") {
		prefix, _ := hex.DecodeString("302e020100300506032b657004220420") // RFC 8410 §7
		return append(prefix, v.PrivateKey...), nil
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), v.PrivateKey)
	check(t, err)
	der, err = x509.MarshalPKCS8PrivateKey(k)
	check(t, err)
	public, err = x509.MarshalPKIXPublicKey(k.Public())
	check(t, err)
	return der, public
}

func vectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile("../../spec/test-vectors/external/w3c/webauthn-l3.json")
	check(t, err)
	var f struct {
		Vectors []vector `json:"vectors"`
	}
	check(t, json.Unmarshal(b, &f))
	if len(f.Vectors) != 3 {
		t.Fatalf("%d vectors", len(f.Vectors))
	}
	return f.Vectors
}

type attestationJSON struct {
	ID         string `json:"id"`
	RawID      string `json:"rawId"`
	Type       string `json:"type"`
	Attachment string `json:"authenticatorAttachment"`
	Response   struct {
		ClientData  b64url `json:"clientDataJSON"`
		AuthData    b64url `json:"authenticatorData"`
		Attestation b64url `json:"attestationObject"`
		PublicKey   b64url `json:"publicKey"`
		Signature   b64url `json:"signature"`
		UserHandle  b64url `json:"userHandle"`
	} `json:"response"`
	Extensions json.RawMessage `json:"clientExtensionResults"`
}

func parse(t *testing.T, b []byte) attestationJSON {
	t.Helper()
	var r attestationJSON
	check(t, json.Unmarshal(b, &r))
	if r.ID != r.RawID || r.Type != "public-key" || r.Attachment != "platform" {
		t.Fatalf("response %s", b)
	}
	return r
}

// TestVectorsWebAuthn runs the examples of WebAuthn Level 3 §16: the client data are equal byte for byte, and so is
// everything else our fixed choices (flags, no AAGUID, no attestation) allow.
func TestVectorsWebAuthn(t *testing.T) {
	s := site(t, "https://example.org", "")
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			der, public := v.key(t)
			if public != nil {
				c := &Creation{Challenge: v.Registration.Challenge}
				cd := c.ClientData(s)
				want, _, extended := strings.Cut(string(v.Registration.ClientData), `,"extraData"`)
				if extended {
					want += "}"
				}
				if string(cd.json) != want {
					t.Fatalf("client data %s, want %s", cd.json, want)
				}
				r := parse(t, c.Response(cd, s.RPID, v.CredentialID, public, false))
				if !bytes.Equal(r.Response.Attestation, ourFlags(v.Registration.AttestationObject)) {
					t.Fatalf("attestation %x", r.Response.Attestation)
				}
			}
			q := &Request{Challenge: v.Authentication.Challenge}
			cd := q.ClientData(s)
			if !bytes.Equal(cd.json, v.Authentication.ClientData) {
				t.Fatalf("client data %s", cd.json)
			}
			flags := v.Authentication.AuthenticatorData[32]
			k := &items.Passkey{CredentialID: v.CredentialID, RPID: s.RPID, UserHandle: []byte{1}, PrivateKey: der,
				DeviceBound: flags&flagBackedUp == 0}
			b, err := Sign(cd, k, flags&flagUserVerified != 0, 0)
			check(t, err)
			r := parse(t, b)
			if flags&flagBackupEligible == 0 || flags&flagBackedUp != 0 { // eligible without a backup is never ours
				if !bytes.Equal(r.Response.AuthData, v.Authentication.AuthenticatorData) {
					t.Fatalf("authenticator data %x", r.Response.AuthData)
				}
			}
			if public == nil && !bytes.Equal(r.Response.Signature, v.Authentication.Signature) { // EdDSA is deterministic
				t.Fatalf("signature %x", r.Response.Signature)
			}
		})
	}
}

// ourFlags rewrites an attestation object of the vectors to what PA-4 fixes: no AAGUID, and UP, BE, BS, AT.
func ourFlags(object []byte) []byte {
	b := bytes.Clone(object)
	h := sha256.Sum256([]byte("example.org"))
	i := bytes.Index(b, h[:]) + len(h)
	b[i] = flagUserPresent | flagBackupEligible | flagBackedUp | flagAttested
	clear(b[i+5 : i+5+aaguidSize])
	return b
}

// user is the account at the relying party of the tests.
type user struct{ creds []webauthn.Credential }

func (*user) WebAuthnID() []byte                           { return []byte{1, 2, 3} }
func (*user) WebAuthnName() string                         { return "kim@example.org" }
func (*user) WebAuthnDisplayName() string                  { return "Kim" }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func relyingParty(t *testing.T) *webauthn.WebAuthn {
	t.Helper()
	w, err := webauthn.New(&webauthn.Config{RPID: "example.org", RPDisplayName: "Example",
		RPOrigins: []string{"https://login.example.org:8443"}})
	check(t, err)
	return w
}

func optionsJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return b
}

// register creates a passkey at w and returns it with the error of the relying party.
func register(t *testing.T, w *webauthn.WebAuthn, u *user, uv protocol.UserVerificationRequirement, verified bool) (*items.Passkey, error) {
	t.Helper()
	o, session, err := w.BeginRegistration(u, webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
		ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: uv}),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()))
	check(t, err)
	c, err := ParseCreation(optionsJSON(t, o.Response))
	check(t, err)
	s := site(t, "https://login.example.org:8443", c.RPID)
	check(t, s.CheckRPID())
	key, public := crypto.GeneratePasskey()
	k := &items.Passkey{CredentialID: bytes.Repeat([]byte{7}, IDSize), RPID: s.RPID, UserHandle: c.UserHandle,
		UserName: c.UserName, PrivateKey: key}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(c.Response(c.ClientData(s), s.RPID, k.CredentialID, public, verified))
	check(t, err)
	if p := parsed.ClientExtensionResults.CredProps; p == nil || p.RK == nil || !*p.RK {
		t.Fatalf("extensions %v", parsed.ClientExtensionResults)
	}
	cred, err := w.CreateCredential(u, *session, parsed)
	if err == nil {
		u.creds = []webauthn.Credential{*cred}
	}
	return k, err
}

// signIn signs in at w with k at the time now.
func signIn(t *testing.T, w *webauthn.WebAuthn, u *user, k *items.Passkey, uv protocol.UserVerificationRequirement, verified bool, now uint64) (*webauthn.Credential, error) {
	t.Helper()
	o, session, err := w.BeginLogin(u, webauthn.WithUserVerification(uv))
	check(t, err)
	q, err := ParseRequest(optionsJSON(t, o.Response))
	check(t, err)
	if len(q.Allow) != 1 || !bytes.Equal(q.Allow[0], k.CredentialID) {
		t.Fatalf("allow %x", q.Allow)
	}
	s := site(t, "https://login.example.org:8443", q.RPID)
	check(t, s.CheckRPID())
	b, err := Sign(q.ClientData(s), k, verified, now)
	check(t, err)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(b)
	check(t, err)
	cred, err := w.ValidateLogin(u, *session, parsed)
	if err == nil {
		u.creds = []webauthn.Credential{*cred}
	}
	return cred, err
}

// TestRelyingParty registers and signs in at an independent relying party (go-webauthn).
func TestRelyingParty(t *testing.T) {
	for _, c := range []struct {
		uv       protocol.UserVerificationRequirement
		verified bool
		ok       bool
	}{
		{protocol.VerificationRequired, true, true},
		{protocol.VerificationRequired, false, false},
		{protocol.VerificationPreferred, true, true},
		{protocol.VerificationPreferred, false, true},
		{protocol.VerificationDiscouraged, false, true},
	} {
		w, u := relyingParty(t), &user{}
		if _, err := register(t, w, u, c.uv, c.verified); (err == nil) != c.ok {
			t.Fatalf("%s, verified %v: registration %v", c.uv, c.verified, err)
		}
		k, err := register(t, w, u, c.uv, true)
		check(t, err)
		if f := u.creds[0].Flags; !f.BackupEligible || !f.BackupState || !f.UserPresent || !f.UserVerified {
			t.Fatalf("flags %+v", f)
		}
		if _, err := signIn(t, w, u, k, c.uv, c.verified, 5); (err == nil) != c.ok {
			t.Fatalf("%s, verified %v: sign-in %v", c.uv, c.verified, err)
		}
	}
}

// TestRule_PA_4_DeviceBound: an imported credential registered as not backup-eligible keeps signing in, and with the
// flags of a new one the relying party refuses it.
func TestRule_PA_4_DeviceBound(t *testing.T) {
	w, u := relyingParty(t), &user{}
	k, err := register(t, w, u, protocol.VerificationPreferred, true)
	check(t, err)
	u.creds[0].Flags.BackupEligible, u.creds[0].Flags.BackupState = false, false // as KeePassXC registered it
	if _, err := signIn(t, w, u, k, protocol.VerificationPreferred, true, 5); err == nil {
		t.Fatal("the backup eligibility changed and nobody noticed")
	}
	k.DeviceBound = true
	_, err = signIn(t, w, u, k, protocol.VerificationPreferred, true, 5)
	check(t, err)
}

// TestRule_PA_6_Counter: 0 stays 0; an imported counter goes on with the clock, and repeats or falls with it.
func TestRule_PA_6_Counter(t *testing.T) {
	for _, c := range []struct {
		stored, now uint64
		want        uint32
	}{{0, 99, 0}, {5, 99, 99}, {99, 5, 99}, {99, 99, 99}, {1, 1 << 40, math.MaxUint32}, {1 << 40, 1, math.MaxUint32}} {
		if got := counter(c.stored, c.now); got != c.want {
			t.Fatalf("stored %d at %d: %d, want %d", c.stored, c.now, got, c.want)
		}
	}
	w, u := relyingParty(t), &user{}
	k, err := register(t, w, u, protocol.VerificationPreferred, true)
	check(t, err)
	k.Counter = 7
	for _, c := range []struct {
		now    uint64
		cloned bool
	}{{1000, false}, {1001, false}, {1001, true}, {900, true}, {1002, false}} {
		cred, err := signIn(t, w, u, k, protocol.VerificationPreferred, true, c.now)
		check(t, err)
		if cred.Authenticator.CloneWarning != c.cloned {
			t.Fatalf("at %d: warning %v", c.now, cred.Authenticator.CloneWarning)
		}
		u.creds[0].Authenticator.CloneWarning = false // the library keeps it
	}
	if k.Counter != 7 {
		t.Fatal("signing in changed the stored passkey")
	}
}

// TestResponseFields pins the parts of the responses the relying party of the tests does not look at.
func TestResponseFields(t *testing.T) {
	key, public := crypto.GeneratePasskey()
	cd, err := HashedClientData(make([]byte, 32))
	check(t, err)
	r := parse(t, (&Creation{}).Response(cd, "example.org", []byte{1}, public, true))
	if string(r.Response.ClientData) != "{}" || !bytes.Equal(r.Response.PublicKey, public) || string(r.Extensions) != "{}" {
		t.Fatalf("%+v", r)
	}
	var object struct {
		AuthData []byte `cbor:"authData"`
	}
	check(t, webauthncbor.Unmarshal(r.Response.Attestation, &object))
	if !bytes.Equal(object.AuthData, r.Response.AuthData) || r.Response.AuthData[32] != 0x5d {
		t.Fatalf("authenticator data %x", r.Response.AuthData)
	}
	raw := string((&Creation{}).Response(cd, "example.org", []byte{1}, public, true))
	for _, want := range []string{`"transports":["internal"]`, `"publicKeyAlgorithm":-7`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("%s without %s", raw, want)
		}
	}
	b, err := Sign(cd, &items.Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: key}, false, 0)
	check(t, err)
	if a := parse(t, b); string(a.Response.ClientData) != "{}" || !bytes.Equal(a.Response.UserHandle, []byte{2}) || string(a.Extensions) != "{}" {
		t.Fatalf("%+v", a)
	}
	if _, err := Sign(cd, &items.Passkey{PrivateKey: []byte("junk")}, false, 0); !errors.Is(err, crypto.ErrPasskeyKey) {
		t.Fatal(err)
	}
	for _, n := range []int{0, 31, 33} {
		if _, err := HashedClientData(make([]byte, n)); !errors.Is(err, ErrOptions) {
			t.Fatalf("hash of %d bytes: %v", n, err)
		}
	}
}

// TestHashedClientData: the signature covers the hash the browser gave, and nothing of our own client data.
func TestHashedClientData(t *testing.T) {
	s := site(t, "https://example.org", "")
	v := vectors(t)[2] // EdDSA: deterministic
	der, _ := v.key(t)
	h := sha256.Sum256(v.Authentication.ClientData)
	cd, err := HashedClientData(h[:])
	check(t, err)
	b, err := Sign(cd, &items.Passkey{RPID: s.RPID, PrivateKey: der, DeviceBound: true}, false, 0)
	check(t, err)
	if r := parse(t, b); !bytes.Equal(r.Response.Signature, v.Authentication.Signature) {
		t.Fatalf("signature %x", r.Response.Signature)
	}
}

// creation returns valid creation options, with the members of extra added or replacing others.
func creation(extra map[string]any) []byte {
	m := map[string]any{"rp": map[string]any{"name": "Example"}, "user": map[string]any{"id": "AQ", "name": "kim", "displayName": "Kim"},
		"challenge": "AAEC", "pubKeyCredParams": []any{map[string]any{"type": "public-key", "alg": -7}}}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func params(list ...any) map[string]any {
	out := []any{}
	for i := 0; i < len(list); i += 2 {
		out = append(out, map[string]any{"type": list[i], "alg": list[i+1]})
	}
	return map[string]any{"pubKeyCredParams": out}
}

// TestRule_PA_2_Elsewhere: requests for another authenticator are not handled, at creation and (hints) at sign-in.
func TestRule_PA_2_Elsewhere(t *testing.T) {
	ext := func(name string, v any) map[string]any {
		return map[string]any{"extensions": map[string]any{name: v}}
	}
	attachment := func(a string, hints ...string) map[string]any {
		return map[string]any{"authenticatorSelection": map[string]any{"authenticatorAttachment": a}, "hints": hints}
	}
	for _, c := range []struct {
		name  string
		extra map[string]any
		want  error
	}{
		{"defaults", nil, nil},
		{"no algorithms", params(), nil},
		{"ES256 later", params("public-key", -257, "public-key", -7), nil},
		{"only RS256", params("public-key", -257), ErrElsewhere},
		{"ES256 of another type", params("other", -7), ErrElsewhere},
		{"prf", ext("prf", map[string]any{}), ErrElsewhere},
		{"large blob", ext("largeBlob", map[string]any{"support": "required"}), ErrElsewhere},
		{"large blob preferred", ext("largeBlob", map[string]any{"support": "preferred"}), nil},
		{"cross-platform", attachment("cross-platform"), ErrElsewhere},
		{"platform", attachment("platform"), nil},
		{"security key", attachment("platform", "security-key"), ErrElsewhere},
		{"hybrid", attachment("", "unknown", "hybrid", "client-device"), ErrElsewhere},
		{"client device", attachment("cross-platform", "client-device", "hybrid"), nil},
		{"unknown hint", attachment("cross-platform", "unknown"), ErrElsewhere},
	} {
		if _, err := ParseCreation(creation(c.extra)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for hints, want := range map[string]error{`[]`: nil, `["client-device"]`: nil, `["hybrid"]`: ErrElsewhere, `["security-key"]`: ErrElsewhere} {
		if _, err := ParseRequest([]byte(`{"challenge":"AA","extensions":{"prf":{}},"hints":` + hints + `}`)); !errors.Is(err, want) {
			t.Errorf("%s: %v", hints, err)
		}
	}
}

func TestParseCreation(t *testing.T) {
	descriptors := []any{map[string]any{"type": "public-key", "id": "BQ", "transports": []string{"usb"}}, map[string]any{"type": "other", "id": "Bg"}}
	c, err := ParseCreation(creation(map[string]any{"rp": map[string]any{"id": "example.org"}, "excludeCredentials": descriptors,
		"authenticatorSelection": map[string]any{"userVerification": "required"}}))
	check(t, err)
	if c.RPID != "example.org" || !bytes.Equal(c.Challenge, []byte{0, 1, 2}) || !bytes.Equal(c.UserHandle, []byte{1}) ||
		c.UserName != "kim" || c.Verification != Required || len(c.Exclude) != 1 || !bytes.Equal(c.Exclude[0], []byte{5}) {
		t.Fatalf("%+v", c)
	}
	name := func(s string) string {
		c, err := ParseCreation(creation(map[string]any{"user": map[string]any{"id": "AQ", "name": s}}))
		check(t, err)
		return c.UserName
	}
	long := strings.Repeat("x", items.MaxUserName)
	for in, want := range map[string]string{"e\u0301": "é", long: long, long + "y": long, long[1:] + "é": long[1:], long[2:] + "é": long[2:] + "é"} {
		if got := name(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	handle := func(n int) []byte {
		return creation(map[string]any{"user": map[string]any{"id": b64url(make([]byte, n)), "name": "kim"}})
	}
	if _, err := ParseCreation(handle(items.MaxUserHandle)); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"no handle": handle(0), "long handle": handle(items.MaxUserHandle + 1), "no challenge": creation(map[string]any{"challenge": ""}),
		"padded": creation(map[string]any{"challenge": "AAAA="}), "duplicate": append(bytes.TrimSuffix(creation(nil), []byte("}")), `,"rp":{}}`...), "no JSON": []byte("x"),
	} {
		if _, err := ParseCreation(b); !errors.Is(err, ErrOptions) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseRequest(t *testing.T) {
	r, err := ParseRequest([]byte(`{"challenge":"AA","rpId":"example.org","allowCredentials":[{"type":"public-key","id":"BQ"}],"userVerification":"discouraged","RPID":1}`))
	check(t, err)
	if r.RPID != "example.org" || !bytes.Equal(r.Challenge, []byte{0}) || len(r.Allow) != 1 || r.Verification != Discouraged {
		t.Fatalf("%+v", r)
	}
	if r, err = ParseRequest([]byte(`{"challenge":"AA","userVerification":"new"}`)); err != nil || r.Verification != Preferred {
		t.Fatalf("%+v %v", r, err)
	}
	full := []byte(`{"challenge":"AA"}` + strings.Repeat(" ", MaxOptions-len(`{"challenge":"AA"}`)))
	if _, err := ParseRequest(full); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{``, `{}`, `{"challenge":"AA","challenge":"AA"}`, string(full) + " "} {
		if _, err := ParseRequest([]byte(b)); !errors.Is(err, ErrOptions) {
			t.Errorf("%.20q: %v", b, err)
		}
	}
}

// TestRule_PA_7_RPID: the RP ID is the host or a suffix at a label boundary that is longer than the public suffix of the host.
func TestRule_PA_7_RPID(t *testing.T) {
	for _, c := range []struct {
		origin, id, want string
	}{
		{"https://login.example.org", "", "login.example.org"},
		{"https://login.example.org:8443", "login.example.org", "login.example.org"},
		{"https://a.login.example.org", "example.org", "example.org"},
		{"https://github.io", "github.io", "github.io"}, // equal to the host, as WebAuthn allows
		{"https://a.github.io", "github.io", ""},
		{"https://example.co.uk", "co.uk", ""},
		// Above the public suffix of the host: no public suffix itself, but the hosts below it belong to many.
		{"https://evil.s3.amazonaws.com", "amazonaws.com", ""},
		{"https://evil.a.run.app", "run.app", ""},
		{"https://evil.lambda-url.us-east-1.on.aws", "on.aws", ""},
		{"https://s3.amazonaws.com", "amazonaws.com", ""}, // the host is a public suffix
		{"https://s3.amazonaws.com", "s3.amazonaws.com", "s3.amazonaws.com"},
		{"https://login.bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com"},
		{"https://console.amazonaws.com", "amazonaws.com", "amazonaws.com"}, // here the public suffix is com
		{"https://notexample.org", "example.org", ""},
		{"https://example.org", "login.example.org", ""},
		{"https://example.org", "example.com", ""},
		{"https://www.zebra.example", "zebra.example", "zebra.example"},
	} {
		s := site(t, c.origin, c.id)
		if err := s.CheckRPID(); (err == nil) != (c.want != "") || (err == nil && s.RPID != c.want) {
			t.Errorf("%s for %q: %v, %q", c.origin, c.id, err, s.RPID)
		}
		if err := s.CheckRPID(); err != nil && !errors.Is(err, ErrSite) {
			t.Error(err)
		}
	}
	for _, c := range [][2]string{
		{"http://example.org", ""}, {"https://localhost", ""}, {"https://127.0.0.1", ""}, {"https://Example.org", ""},
		{"https://example.org/", ""}, {"https://example.org/a:1", ""}, {"https://u@example.org", ""}, {"https://example.org:", ""},
		{"https://example.org:01", ""}, {"https://example.org:65536", ""}, {"https://example.org:1/a", ""},
		{"https://example.org", "org"}, {"https://example.org", "Example.org"}, {"", ""},
		{"example.org", ""}, {"https://localhost", "example.org"}, {"https://example.org:x", ""},
	} {
		if _, err := NewSite(c[0], c[1]); !errors.Is(err, ErrSite) {
			t.Errorf("%q for %q: %v", c[0], c[1], err)
		}
	}
	if s := site(t, "https://login.example.org:8443", ""); s.Host != "login.example.org" || s.Origin != "https://login.example.org:8443" {
		t.Fatalf("%+v", s)
	}
}

func TestErrors(t *testing.T) {
	if ErrSite.Error() != string(ErrSite) {
		t.Fatal("message")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, ErrSite)
}

// FuzzOptions: no input panics, and what is accepted stays within the limits of the item schema.
func FuzzOptions(f *testing.F) {
	f.Add(creation(nil), "https://example.org")
	f.Add([]byte(`{"challenge":"AA","rpId":"example.org","allowCredentials":[{"type":"public-key","id":"BQ"}]}`), "https://a.example.org:1")
	f.Fuzz(func(t *testing.T, b []byte, origin string) {
		id := ""
		if c, err := ParseCreation(b); err == nil {
			id = c.RPID
			if n := len(c.UserHandle); n == 0 || n > items.MaxUserHandle || len(c.UserName) > items.MaxUserName || len(c.Challenge) == 0 {
				t.Fatalf("%+v", c)
			}
		}
		if r, err := ParseRequest(b); err == nil {
			id = r.RPID
		}
		s, err := NewSite(origin, id)
		if err != nil {
			return
		}
		if rpid.Check(s.RPID) != nil || rpid.Check(s.Host) != nil {
			t.Fatalf("%+v", s)
		}
		cd := (&Request{Challenge: b}).ClientData(s)
		var j struct{ Type, Challenge, Origin string }
		if err := json.Unmarshal(cd.json, &j); err != nil || j.Origin != origin || j.Type != "webauthn.get" {
			t.Fatalf("%s: %v", cd.json, err)
		}
	})
}
