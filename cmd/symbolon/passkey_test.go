package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// The memserver has no WebAuthn (server-side verification uses go-webauthn, which belongs to server/), so the CLI
// tests keep the server's WebAuthn state here, per world: the credentials of each account, the open ceremonies, and
// the security keys plugged into the test machine. It verifies what server/internal/auth verifies: the client data
// (type, challenge, origin), the authenticator data (RP id hash, UP, UV, AT), the attestation format none and the
// ES256 signature of assertions. server/internal/e2e runs the same ceremonies against the real server.

type fakeCred struct {
	id        []byte
	authority logs.ID // zero: a login-only credential
	x, y      []byte
}

type fakeCeremony struct {
	account, authority logs.ID
	challenge          []byte
	allow              [][]byte
}

// fakeWA is the WebAuthn state of one world; the tamper hooks make the server lie.
type fakeWA struct {
	mu    stdsync.Mutex
	creds map[logs.ID][]fakeCred
	open  map[string]fakeCeremony
	keys  []*ctaptest.Authenticator
	// tamper hooks
	rpID        string                                                        // options name this RP id
	listTamper  func([]client.WebAuthnCredential) []client.WebAuthnCredential // the login's credential list
	storeOther  bool                                                          // registration reports another id
	finishErr   error                                                         // FinishWebAuthnLogin fails
	beginErr    error                                                         // BeginWebAuthnLogin fails
	registerErr error                                                         // BeginWebAuthnRegistration fails
}

var (
	fakesMu stdsync.Mutex
	fakes   = map[*world]*fakeWA{}
)

// wa returns the WebAuthn state of a world.
func wa(w *world) *fakeWA {
	fakesMu.Lock()
	defer fakesMu.Unlock()
	f, ok := fakes[w]
	if !ok {
		f = &fakeWA{creds: map[logs.ID][]fakeCred{}, open: map[string]fakeCeremony{}, rpID: rpid.Default}
		fakes[w] = f
		w.t.Cleanup(func() {
			fakesMu.Lock()
			defer fakesMu.Unlock()
			delete(fakes, w)
		})
	}
	return f
}

// keysOf is the opener of the security keys plugged into a world's machine.
func keysOf(w *world) ctap.Opener {
	return func() ([]ctap.Conn, error) {
		f := wa(w)
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []ctap.Conn
		for _, k := range f.keys {
			out = append(out, k.Conn())
		}
		return out, nil
	}
}

// plug connects security keys (replacing the ones connected before).
func plug(w *world, keys ...*ctaptest.Authenticator) {
	f := wa(w)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (f *fakeWA) ceremony(c fakeCeremony) string {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	f.open[string(id)] = c
	return string(id)
}

func (c memConn) BeginWebAuthnRegistration(_ context.Context, authority logs.ID) ([]byte, []byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, nil, err
	}
	f := wa(c.w)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.registerErr != nil {
		return nil, nil, f.registerErr
	}
	acct := c.Account()
	challenge := make([]byte, 32)
	_, _ = rand.Read(challenge)
	exclude := []map[string]string{}
	for _, cr := range f.creds[acct] {
		exclude = append(exclude, map[string]string{"type": "public-key", "id": b64u(cr.id)})
	}
	opts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
		"rp":                 map[string]string{"name": "Symbolon", "id": f.rpID},
		"user":               map[string]string{"name": "alice", "displayName": "alice", "id": b64u(acct[:])},
		"challenge":          b64u(challenge),
		"pubKeyCredParams":   []map[string]any{{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}},
		"excludeCredentials": exclude,
		"attestation":        "none",
	}})
	id := f.ceremony(fakeCeremony{account: acct, authority: authority, challenge: challenge})
	return []byte(id), opts, nil
}

func (c memConn) FinishWebAuthnRegistration(_ context.Context, challengeID, attestation []byte) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	f := wa(c.w)
	f.mu.Lock()
	defer f.mu.Unlock()
	cer, ok := f.open[string(challengeID)]
	delete(f.open, string(challengeID))
	if !ok || cer.account != c.Account() {
		return nil, errors.New("fake webauthn: no such ceremony")
	}
	cred, err := verifyAttestation(attestation, cer.challenge, f.rpID)
	if err != nil {
		return nil, err
	}
	cred.authority = cer.authority
	f.creds[cer.account] = append(f.creds[cer.account], cred)
	if f.storeOther {
		return []byte("another credential"), nil
	}
	return cred.id, nil
}

// memLogin is an open WebAuthn sign-in of the fake.
type memLogin struct {
	w       *world
	id      string
	options []byte
	creds   []client.WebAuthnCredential
}

func (m memConnector) BeginWebAuthnLogin(_ context.Context, _ string, account logs.ID) (webauthnLogin, error) {
	if err := m.w.hit(); err != nil {
		return nil, err
	}
	f := wa(m.w)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beginErr != nil {
		return nil, f.beginErr
	}
	if len(f.creds[account]) == 0 {
		return nil, sync.ErrNotFound // as server/: no credential, no login options
	}
	challenge := make([]byte, 32)
	_, _ = rand.Read(challenge)
	var allow [][]byte
	var refs []client.WebAuthnCredential
	list := []map[string]string{}
	for _, cr := range f.creds[account] {
		allow = append(allow, cr.id)
		list = append(list, map[string]string{"type": "public-key", "id": b64u(cr.id)})
		ref := client.WebAuthnCredential{ID: cr.id}
		if cr.authority != (logs.ID{}) {
			a := cr.authority
			ref.Authority = &a
		}
		refs = append(refs, ref)
	}
	if f.listTamper != nil {
		refs = f.listTamper(refs)
	}
	opts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
		"challenge": b64u(challenge), "rpId": f.rpID, "allowCredentials": list, "userVerification": "required"}})
	id := f.ceremony(fakeCeremony{account: account, challenge: challenge, allow: allow})
	return &memLogin{w: m.w, id: id, options: opts, creds: refs}, nil
}

func (l *memLogin) Options() []byte                          { return l.options }
func (l *memLogin) Credentials() []client.WebAuthnCredential { return l.creds }

func (l *memLogin) Finish(_ context.Context, assertion []byte) (Conn, []byte, error) {
	if err := l.w.hit(); err != nil {
		return nil, nil, err
	}
	f := wa(l.w)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finishErr != nil {
		return nil, nil, f.finishErr
	}
	cer, ok := f.open[l.id]
	delete(f.open, l.id)
	if !ok {
		return nil, nil, client.ErrUnauthenticated
	}
	id, err := verifyAssertion(assertion, cer, f.creds[cer.account], f.rpID)
	if err != nil {
		return nil, nil, err
	}
	return memConnector{l.w}.session(cer.account), id, nil
}

type pkcJSON struct {
	ID       string         `json:"id"`
	Ext      map[string]any `json:"clientExtensionResults"`
	Response struct {
		ClientData  string `json:"clientDataJSON"`
		Attestation string `json:"attestationObject"`
		AuthData    string `json:"authenticatorData"`
		Signature   string `json:"signature"`
	} `json:"response"`
}

func checkClientData(raw []byte, typ string, challenge []byte, rp string) error {
	var cd struct {
		Type, Challenge, Origin string
		CrossOrigin             bool
	}
	if err := json.Unmarshal(raw, &cd); err != nil {
		return err
	}
	if cd.Type != typ || cd.Challenge != b64u(challenge) || cd.Origin != "https://"+rp || cd.CrossOrigin {
		return client.ErrUnauthenticated
	}
	return nil
}

func checkAuthData(ad []byte, flags byte, rpID string) error {
	rp := sha256.Sum256([]byte(rpID))
	if len(ad) < 37 || !bytes.Equal(ad[:32], rp[:]) || ad[32]&flags != flags {
		return client.ErrUnauthenticated
	}
	return nil
}

func verifyAttestation(raw, challenge []byte, rp string) (fakeCred, error) {
	var p pkcJSON
	if err := json.Unmarshal(raw, &p); err != nil {
		return fakeCred{}, err
	}
	cd, _ := base64.RawURLEncoding.DecodeString(p.Response.ClientData)
	if err := checkClientData(cd, "webauthn.create", challenge, rp); err != nil {
		return fakeCred{}, err
	}
	att, _ := base64.RawURLEncoding.DecodeString(p.Response.Attestation)
	var obj struct {
		Fmt      string         `cbor:"fmt"`
		AttStmt  map[string]any `cbor:"attStmt"`
		AuthData []byte         `cbor:"authData"`
	}
	if err := cbor.Unmarshal(att, &obj); err != nil {
		return fakeCred{}, err
	}
	if obj.Fmt != "none" || len(obj.AttStmt) != 0 || len(p.Ext) != 0 {
		return fakeCred{}, errors.New("fake webauthn: attestation is not none")
	}
	ad := obj.AuthData
	if err := checkAuthData(ad, 0x45, rp); err != nil {
		return fakeCred{}, err
	}
	n := int(binary.BigEndian.Uint16(ad[53:]))
	id := ad[55 : 55+n]
	var key struct {
		X []byte `cbor:"-2,keyasint"`
		Y []byte `cbor:"-3,keyasint"`
	}
	if _, err := cbor.UnmarshalFirst(ad[55+n:], &key); err != nil {
		return fakeCred{}, err
	}
	return fakeCred{id: bytes.Clone(id), x: key.X, y: key.Y}, nil
}

func verifyAssertion(raw []byte, cer fakeCeremony, creds []fakeCred, rp string) ([]byte, error) {
	var p pkcJSON
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if len(p.Ext) != 0 {
		return nil, errors.New("fake webauthn: extension results sent")
	}
	id, _ := base64.RawURLEncoding.DecodeString(p.ID)
	cd, _ := base64.RawURLEncoding.DecodeString(p.Response.ClientData)
	ad, _ := base64.RawURLEncoding.DecodeString(p.Response.AuthData)
	sig, _ := base64.RawURLEncoding.DecodeString(p.Response.Signature)
	if err := checkClientData(cd, "webauthn.get", cer.challenge, rp); err != nil {
		return nil, err
	}
	if err := checkAuthData(ad, 0x05, rp); err != nil {
		return nil, err
	}
	for _, c := range creds {
		if !bytes.Equal(c.id, id) {
			continue
		}
		cdh := sha256.Sum256(cd)
		h := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, c.x...), c.y...))
		if err != nil || !ecdsa.VerifyASN1(pub, h[:], sig) {
			return nil, client.ErrUnauthenticated
		}
		return id, nil
	}
	return nil, client.ErrUnauthenticated
}

// TestPasskeyAddAndUnlock (05 SK-4, SK-7): alice registers a security key (PIN asked once, two touches), the key
// shows up as a passkey authority, a new installation unlocks with it as an unconfirmed device, reads, is confirmed
// by alice's device and writes.
func TestPasskeyAddAndUnlock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	plug(w, key)
	if out := a.must("", "passkey", "keys"); !strings.Contains(out, "user verification: PIN  usable") {
		t.Fatalf("keys: %s", out)
	}
	a.fail("is not confirmed", "1234\nn\n", "passkey", "add") // the origin of this key is not confirmed (05 SK-4a)
	r := a.run("1234\ny\n", "passkey", "add", "--name", "yubi")
	if r.code != 0 || !strings.Contains(r.out, `("yubi") added`) {
		t.Fatalf("passkey add: %d %s %s", r.code, r.out, r.err)
	}
	if strings.Count(r.err, "Touch the security key") != 2 {
		t.Fatalf("prompts: %s", r.err)
	}
	if out := a.must("", "devices"); !strings.Contains(out, "passkey   yubi") {
		t.Fatalf("devices: %s", out)
	}
	a.fail("already registered", "1234\n", "passkey", "add")
	// Nothing is asked about a key that its manufacturer attests (05 SK-4a).
	leaf, chain, list := ctaptest.Attestation(time.Unix(w.clock, 0))
	w.attested = list
	plug(w, ctaptest.New(ctaptest.Config{PIN: "1234", AttestationKey: leaf, AttestationChain: chain}))
	if r := a.run("1234\n", "passkey", "add", "--name", "attested"); r.code != 0 || strings.Contains(r.err, "is not confirmed") {
		t.Fatalf("passkey add: %d %s %s", r.code, r.out, r.err)
	}
	plug(w, key)

	n := w.cli()
	out := n.must("1234\n", "unlock", "--key", "--server", origin, "--account", "alice", "--name", "laptop")
	if !strings.Contains(out, "UNCONFIRMED") || !strings.Contains(out, "Account fingerprint") {
		t.Fatalf("unlock: %s", out)
	}
	if out := n.must("", "item", "get", "mail", "--field", "password", "--reveal"); out != "pw\n" {
		t.Fatalf("the unlocked device reads %q", out)
	}
	n.fail("unconfirmed", "x\n", "item", "add", "--title", "nope", "--password")
	n.fail("unconfirmed", "1234\n", "passkey", "add")
	w.onSleep = func() bool {
		a.must(lastCode(n.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
		return false
	}
	if out := n.must("", "confirm"); !strings.Contains(out, "This device is confirmed") {
		t.Fatalf("confirm: %s", out)
	}
	n.must("x\n", "item", "add", "--title", "after", "--password")
	n.fail("already holds", "", "unlock", "--key", "--server", origin, "--account", "alice")
}

// TestPasskeyKeys: the key list says which keys fit; without keys the command explains what to do.
func TestPasskeyKeys(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.fail("no FIDO2 security key found", "", "passkey", "keys")
	plug(w, ctaptest.New(ctaptest.Config{}), ctaptest.New(ctaptest.Config{BuiltInUV: true, NoHMACSecret: true}))
	out := a.must("", "passkey", "keys")
	if !strings.Contains(out, "1  FIDO_2_0,FIDO_2_1  user verification: none (set a PIN first)  usable") ||
		!strings.Contains(out, "2  FIDO_2_0,FIDO_2_1  user verification: built-in  NOT usable: no hmac-secret") {
		t.Fatalf("keys: %s", out)
	}
}

// TestPasskeyRefusals: usage errors, keys that do not fit, a wrong PIN, and a device that cannot write.
func TestPasskeyRefusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.cli()
	for _, args := range [][]string{
		{"passkey"}, {"passkey", "frob"}, {"passkey", "add", "extra"}, {"passkey", "add", "--bogus"},
		{"passkey", "add", "--name", ""}, {"passkey", "add", "--name", strings.Repeat("n", account.MaxName+1)},
		{"passkey", "keys", "extra"}, {"passkey", "keys", "--bogus"},
		{"unlock", "--server", origin, "--account", "alice"}, {"unlock", "--key", "--server", origin},
		{"unlock", "--key", "--account", "alice"}, {"unlock", "--key", "x"}, {"unlock", "--bogus"},
	} {
		if r := e.run("", args...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, r.code, r.err)
		}
	}
	e.fail("no Symbolon device", "", "passkey", "add")
	a := w.cli()
	a.initAccount("alice")
	a.fail("no FIDO2 security key found", "", "passkey", "add")
	plug(w, ctaptest.New(ctaptest.Config{PIN: "1234"}), ctaptest.New(ctaptest.Config{PIN: "1234"}))
	a.fail("connect only the security key", "", "passkey", "add")
	plug(w, ctaptest.New(ctaptest.Config{PIN: "1234", NoHMACSecret: true}))
	a.fail("does not support hmac-secret", "1234\n", "passkey", "add")
	plug(w, ctaptest.New(ctaptest.Config{}))
	a.fail("no PIN and no built-in user verification", "", "passkey", "add")
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	plug(w, key)
	a.fail("at least 4 characters", "12\n", "passkey", "add")
	a.fail("no input", "0000\n", "passkey", "add") // a wrong PIN asks again; stdin ends
	if key.Retries() != 7 {
		t.Fatalf("retries %d", key.Retries())
	}
	a.must("0000\n1234\ny\n", "passkey", "add") // a wrong PIN, then the right one
	if out := e.must("", "help"); !strings.Contains(out, "unlock") || !strings.Contains(out, "passkey") {
		t.Fatalf("help: %s", out)
	}
}

// TestUnlockRefusals: unlock needs an empty directory, a known account, a connected key with one of the account's
// credentials and a passkey with PRF.
func TestUnlockRefusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	unlock := []string{"unlock", "--key", "--server", origin, "--account", "alice"}
	n := w.cli()
	n.fail("not found", "", "unlock", "--key", "--server", origin, "--account", "nobody")
	n.fail("no FIDO2 security key found", "", unlock...)
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	plug(w, key)
	n.fail("not found", "", unlock...) // the account has no WebAuthn credential
	a.must("1234\ny\n", "passkey", "add")
	other := ctaptest.New(ctaptest.Config{PIN: "1234"})
	plug(w, other)
	n.fail("no connected security key holds", "", unlock...)
	plug(w, key)
	n.fail("no input", "", unlock...) // the PIN prompt meets the end of stdin
	n.must("1234\n", unlock...)
}

// TestUnlockMaliciousServer (05 SK-1, SK-7, LC-2, PK-4): the server names another RP id, maps the key's credential
// to another authority or to none, ends the ceremony, or claims another credential at registration; the CLI refuses
// and leaves no device behind.
func TestUnlockMaliciousServer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	key, key2 := ctaptest.New(ctaptest.Config{PIN: "1234"}), ctaptest.New(ctaptest.Config{PIN: "1234"})
	plug(w, key)
	a.must("1234\ny\n", "passkey", "add", "--name", "first")
	plug(w, key2)
	a.must("1234\ny\n", "passkey", "add", "--name", "second")
	plug(w, key, key2)
	f := wa(w)
	unlock := []string{"unlock", "--key", "--server", origin, "--account", "alice"}
	n := w.cli()

	f.rpID = "evil.example.org"
	n.fail("another relying party", "", unlock...)
	f.rpID = rpid.Default

	// The credentials swapped: each key credential is mapped to the other passkey authority.
	f.listTamper = func(refs []client.WebAuthnCredential) []client.WebAuthnCredential {
		out := append([]client.WebAuthnCredential(nil), refs...)
		out[0].Authority, out[1].Authority = refs[1].Authority, refs[0].Authority
		return out
	}
	n.fail("lists another credential for this passkey", "1234\n", unlock...)
	// A fresh authority id the log does not know.
	f.listTamper = func(refs []client.WebAuthnCredential) []client.WebAuthnCredential {
		out := append([]client.WebAuthnCredential(nil), refs...)
		for i := range out {
			id := logs.NewID()
			out[i].Authority = &id
		}
		return out
	}
	n.fail("does not list this security key", "1234\n", unlock...)
	// Only login-only credentials.
	f.listTamper = func(refs []client.WebAuthnCredential) []client.WebAuthnCredential {
		out := append([]client.WebAuthnCredential(nil), refs...)
		for i := range out {
			out[i].Authority = nil
		}
		return out
	}
	n.fail("no passkey with PRF", "", unlock...)
	f.listTamper = nil

	f.finishErr = client.ErrUnauthenticated
	n.fail("sign in required", "1234\n", unlock...)
	f.finishErr = nil
	f.beginErr = client.ErrUnavailable
	n.fail("server unavailable", "", unlock...)
	f.beginErr = nil
	if k, err := (&home{dir: n.home}).kind(); err != nil || k != "" {
		t.Fatalf("a refused unlock left %q behind (%v)", k, err)
	}

	plug(w, ctaptest.New(ctaptest.Config{PIN: "1234"}))
	f.rpID = "evil.example.org"
	a.fail("another relying party", "", "passkey", "add")
	f.rpID = rpid.Default
	f.storeOther = true
	a.fail("stored another credential", "1234\ny\n", "passkey", "add")
	f.storeOther = false
	if len(w.revoked) != 1 {
		t.Fatalf("revoked %v, want the authority of the refused registration", w.revoked)
	}
	f.registerErr = client.ErrUnavailable
	a.fail("server unavailable", "", "passkey", "add")
	f.registerErr = nil
	plug(w, key)
	n.must("1234\n", unlock...)
}

// TestPasskeyOwnRPID (02 §13, 07 RI-1…RI-4): an account created with --rp-id pins that RP ID; the CLI shows it on
// the recovery sheet, in status and where a passkey is registered or used; a server configured for another RP ID is
// refused and changes nothing; a paired device gets the RP ID from the pairing handover; a recovered device starts
// with the RP ID the user typed and takes the account's from the confirming device (HO-5).
func TestPasskeyOwnRPID(t *testing.T) {
	t.Parallel()
	const own = "passkey.example.org"
	w := newWorld(t)
	f := wa(w)
	f.rpID = own // the server's SYMBOLON_RP_ID
	a := w.cli()
	r := a.tryInitNamed("alice", "laptop", "--rp-id", own)
	if r.code != 0 || !strings.Contains(r.out, "Passkey RP ID: "+own) {
		t.Fatalf("init: %d %s %s", r.code, r.out, r.err)
	}
	var codes []string
	for _, m := range codeLine.FindAllStringSubmatch(r.out, -1) {
		codes = append(codes, m[1])
	}
	if statusField(a.must("", "status"), "Passkey RP ID") != own {
		t.Fatal("status does not show the pinned RP ID")
	}
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	plug(w, key)
	r = a.run("1234\ny\n", "passkey", "add", "--name", "yubi")
	if r.code != 0 || !strings.Contains(r.out, "added for RP ID "+own) || !strings.Contains(r.err, "for "+own) {
		t.Fatalf("passkey add: %d %s %s", r.code, r.out, r.err)
	}
	for _, c := range key.Calls() {
		if c.RPID != "" && c.RPID != own {
			t.Fatalf("the key was asked for %q", c.RPID)
		}
	}

	// A server that advertises another RP ID is refused before the key is touched; the pin stays.
	f.rpID = rpid.Default
	r = a.run("1234\ny\n", "passkey", "add")
	if r.code == 0 || !strings.Contains(r.err, "the server uses symbolon.space, this account "+own) {
		t.Fatalf("mismatch: %d %s", r.code, r.err)
	}
	if statusField(a.must("", "status"), "Passkey RP ID") != own {
		t.Fatal("the server changed the pinned RP ID")
	}
	f.rpID = own

	// A new device must be told the RP ID: with the default it refuses the server's options.
	unlock := []string{"unlock", "--key", "--server", origin, "--account", "alice"}
	n := w.cli()
	n.fail("this account symbolon.space", "", unlock...)
	out := n.must("1234\n", append(unlock, "--rp-id", own)...)
	if !strings.Contains(out, "UNCONFIRMED") || statusField(n.must("", "status"), "Passkey RP ID") != own {
		t.Fatalf("unlock: %s", out)
	}

	// A paired device takes the RP ID from the authenticated handover and registers passkeys for it.
	p := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(p.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	out = p.must("", "pair", "--server", origin, "--account", "alice", "--name", "phone")
	if !strings.Contains(out, "Passkey RP ID: "+own) {
		t.Fatalf("pair: %s", out)
	}
	plug(w, ctaptest.New(ctaptest.Config{PIN: "1234"}))
	p.must("1234\ny\n", "passkey", "add", "--name", "second")

	// A recovered device starts with what the user typed. The RP ID that the server reports stops a typo before the
	// code is used (02 RI-8). With a server that reports the typed one the device starts with it, and takes the
	// account's RP ID from the confirming device.
	rc := w.cli()
	r = rc.run("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	if r.code == 0 || !strings.Contains(r.err, "the server uses "+own+", this account "+rpid.Default) {
		t.Fatalf("recover with a typo: %+v", r)
	}
	f.rpID = rpid.Default
	r = rc.run("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	f.rpID = own
	if r.code != 0 || !strings.Contains(r.out, "Passkey RP ID: "+rpid.Default) {
		t.Fatalf("recover: %+v", r)
	}
	w.onSleep = func() bool {
		a.must(lastCode(rc.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
		return false
	}
	if out := rc.must("", "confirm"); !strings.Contains(out, "Passkey RP ID: "+own) {
		t.Fatalf("confirm: %s", out)
	}

	// Invalid RP IDs are usage errors.
	for _, args := range [][]string{
		{"init", "--server", origin, "--handle", "x", "--rp-id", "Example.org"},
		{"recover", "--server", origin, "--account", "alice", "--rp-id", "localhost"},
		append(unlock, "--rp-id", "https://"+own),
		{"emergency", "combine", "r", "--into", t.TempDir(), "--rp-id", "1.2.3.4"},
	} {
		if r := w.cli().run("", args...); r.code != 2 || !strings.Contains(r.err, "--rp-id") {
			t.Errorf("%v: exit %d (%s)", args, r.code, r.err)
		}
	}
}

// TestServerRPID (02 RI-8): init and recover compare the RP ID with the one the server reports before anything is
// created or a code is used, and stop with both values; the server's value is never adopted. pair, whose RP ID comes
// from the authenticated handover, only reports a server configured for another one.
func TestServerRPID(t *testing.T) {
	t.Parallel()
	const own = "passkey.example.org"
	w := newWorld(t)
	a := w.cli()
	r := a.tryInitNamed("alice", "laptop", "--rp-id", own)
	if r.code == 0 || !strings.Contains(r.err, "the server uses "+rpid.Default+", this account "+own) {
		t.Fatalf("init with another RP ID: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(a.home, filePlatform)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("init created a platform secret before the check: %v", err)
	}
	f := wa(w)
	f.rpID = "Not A Host"
	if r := a.tryInitNamed("alice", "laptop"); r.code == 0 || !strings.Contains(r.err, "reports no valid RP ID") ||
		strings.Contains(r.err, "Not A Host") {
		t.Fatalf("invalid server value: %+v", r)
	}
	f.rpID = rpid.Default
	w.rpErr = client.ErrUnavailable
	if r := a.tryInitNamed("alice", "laptop"); r.code == 0 {
		t.Fatalf("unreachable: %+v", r)
	}
	w.rpErr = nil
	w.anonErr = client.ErrUnavailable
	if r := a.tryInitNamed("alice", "laptop"); r.code == 0 {
		t.Fatalf("no anonymous session: %+v", r)
	}
	w.anonErr = nil
	a.initAccount("alice")
	w.aheadErr = client.ErrUnavailable // the connection breaks at the first request of a sync
	if r := a.run("", "vault", "list"); r.code == 0 {
		t.Fatalf("no connection: %+v", r)
	}
	w.aheadErr = nil
	// The server is reconfigured: a paired device keeps the account's RP ID and reports the server's.
	f.rpID = own
	b := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	r = b.run("", "pair", "--server", origin, "--account", "alice")
	if r.code != 0 || !strings.Contains(r.out, "Passkey RP ID: "+rpid.Default) ||
		!strings.Contains(r.err, "the server uses "+own+", this account "+rpid.Default) {
		t.Fatalf("pair: %+v", r)
	}
	if statusField(b.must("", "status"), "Passkey RP ID") != rpid.Default {
		t.Fatal("the server's RP ID was adopted")
	}
}
