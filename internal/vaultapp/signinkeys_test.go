package vaultapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
)

// loginHooks make the server's side of the WebAuthn sign-in fail or lie (05 SK-7).
type loginHooks struct {
	beginErr, finishErr, logErr, envErr error
	// creds rewrites the credential list (credential → authority) the server sends.
	creds func([]client.WebAuthnCredential) []client.WebAuthnCredential
	// used is the credential the server reports as signed in (nil: the one of the assertion).
	used []byte
}

type fakeLogin struct {
	n         *memNet
	acct      logs.ID
	challenge []byte
	creds     []client.WebAuthnCredential
}

// BeginWebAuthnLogin hands out options over the registered credentials (memNet implements webauthnConnector).
func (n *memNet) BeginWebAuthnLogin(_ context.Context, _ string, acct logs.ID) (webauthnLogin, error) {
	if n.wl.beginErr != nil {
		return nil, n.wl.beginErr
	}
	l := &fakeLogin{n: n, acct: acct, challenge: make([]byte, 32)}
	_, _ = rand.Read(l.challenge)
	for _, c := range n.wa.creds {
		id := c.authority
		l.creds = append(l.creds, client.WebAuthnCredential{ID: c.id, Authority: &id})
	}
	if n.wl.creds != nil {
		l.creds = n.wl.creds(l.creds)
	}
	return l, nil
}

func (l *fakeLogin) Options() []byte {
	allow := []map[string]string{}
	for _, c := range l.creds {
		allow = append(allow, map[string]string{"type": "public-key", "id": b64u(c.ID)})
	}
	rp := l.n.rpID
	if rp == "" {
		rp = rpid.Default
	}
	b, _ := json.Marshal(map[string]any{"publicKey": map[string]any{"challenge": b64u(l.challenge), "rpId": rp,
		"allowCredentials": allow, "userVerification": "required"}})
	return b
}

func (l *fakeLogin) Credentials() []client.WebAuthnCredential { return l.creds }

// Finish signs in the credential of the assertion as its registered authority.
func (l *fakeLogin) Finish(_ context.Context, assertion []byte) (Conn, []byte, error) {
	h := l.n.wl
	if h.finishErr != nil {
		return nil, nil, h.finishErr
	}
	var p struct {
		RawID string `json:"rawId"`
	}
	if err := json.Unmarshal(assertion, &p); err != nil {
		return nil, nil, err
	}
	id, err := base64.RawURLEncoding.DecodeString(p.RawID)
	if err != nil {
		return nil, nil, err
	}
	var authority logs.ID
	found := false
	for _, c := range l.n.wa.creds {
		if bytes.Equal(c.id, id) {
			authority, found = c.authority, true
		}
	}
	if !found {
		return nil, nil, errors.New("fake webauthn: unknown credential")
	}
	if h.used != nil {
		id = h.used
	}
	return &loginConn{memConn: &memConn{Session: l.n.w.srv.DeviceSession(l.acct, authority), n: l.n}}, id, nil
}

// loginConn is the session of a passkey sign-in; its hooks fail the log or the envelopes.
type loginConn struct{ *memConn }

func (c *loginConn) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if c.n.wl.logErr != nil {
		return nil, c.n.wl.logErr
	}
	return c.memConn.GetLog(ctx, id, from)
}

func (c *loginConn) GetEnvelopes(ctx context.Context, r []byte, after uint64) ([]sync.Envelope, error) {
	if c.n.wl.envErr != nil {
		return nil, c.n.wl.envErr
	}
	return c.memConn.GetEnvelopes(ctx, r, after)
}

// TestKeySignIn (05 SK-7, §1.1, OI-282): a fresh installation anchors its key, signs in with it as a passkey of the
// account and joins unconfirmed with the anchors' authority id and storage, without a key store; it opens with the key
// afterwards and registers nothing until the head confirmation.
func TestKeySignIn(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	wantCode(t, y.b.FinishKeySignIn(""), CodeNotFound) // nothing begun
	req := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"}
	_, err := y.b.BeginKeySignIn(req, false)
	must(t, err)
	wantCode(t, y.b.FinishKeySignIn(""), CodeInvalid) // no anchor yet
	_, err = y.b.FinishKeySetup()
	wantCode(t, err, CodeNotFound)
	_, err = y.b.StartKeyPairing()
	wantCode(t, err, CodeNotFound)
	wantCode(t, y.b.FinishRecovery("code", nil), CodeNotFound)
	st, err := y.b.EnrollSetupKey("")
	must(t, err)
	if st.Storage != logs.StorageHardware {
		t.Fatalf("storage %+v", st)
	}
	authority := y.app.onboard.authority
	must(t, y.b.FinishKeySignIn(""))
	if y.app.LockState() != Unlocked || y.app.onboard != nil {
		t.Fatal("not unlocked")
	}
	rec, err := y.app.loadRecord()
	must(t, err)
	if rec.Authority != authority || rec.KeyStore != keyStoreKeys || len(rec.SecurityKeys) != 1 {
		t.Fatalf("record %+v", rec)
	}
	d := y.app.s.d
	if d.Status() != account.StatusUnconfirmed || d.Joined() != account.JoinedPasskey {
		t.Fatalf("device %s %s", d.Status(), d.Joined())
	}
	a, ok := d.Log().Authority(authority)
	if !ok || a.Storage != logs.StorageHardware || a.AddedBy != passkeys(x)[0].ID {
		t.Fatalf("authority %+v", a)
	}
	wantCode(t, y.b.RegisterKeyAuthority("", "k"), CodeInvalid) // unconfirmed (UC-2)
	must(t, y.b.Lock())
	must(t, y.b.UnlockWithSecurityKey(""))
}

// TestKeySignInRefusals: without keys, a connector that cannot sign in with WebAuthn, bad inputs or an unknown handle
// nothing begins; a key that is no passkey of the account, a failed or unreachable server keep the anchors; a server
// that lies about the credential (LC-2, SV-3) drops them; a cancelled sign-in keeps nothing.
func TestKeySignInRefusals(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	req := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"}
	keys := y.app.cfg.SecurityKeys
	y.app.cfg.SecurityKeys = nil
	_, err := y.b.BeginKeySignIn(req, false)
	wantCode(t, err, CodeUnavailable)
	y.app.cfg.SecurityKeys = keys
	net := y.app.cfg.Net
	y.app.cfg.Net = plainNet{net}
	_, err = y.b.BeginKeySignIn(req, false)
	wantCode(t, err, CodeUnavailable)
	y.app.cfg.Net = net
	_, err = y.b.BeginKeySignIn(RecoveryRequest{Server: origin, Handle: "carol"}, false)
	wantCode(t, err, CodeInvalid)
	_, err = y.b.BeginKeySignIn(RecoveryRequest{Server: origin, Handle: "nobody", DeviceName: "t"}, false)
	wantCode(t, err, CodeNotFound)

	begin := func() {
		t.Helper()
		_, err := y.b.BeginKeySignIn(req, false)
		must(t, err)
		_, err = y.b.EnrollSetupKey("")
		must(t, err)
	}
	kept := func(what string, err error) {
		t.Helper()
		if err == nil || y.app.onboard == nil || len(y.app.onboard.keys) != 1 || y.app.s != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	dropped := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, logs.ErrBinding) || y.app.onboard != nil || y.app.s != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	begin()
	// The account has no passkey with PRF in the list, or the key holds none of the listed ones.
	w.net.wl.creds = func([]client.WebAuthnCredential) []client.WebAuthnCredential {
		return []client.WebAuthnCredential{{ID: []byte("login only")}}
	}
	err = y.app.FinishKeySignIn(t.Context(), "")
	kept("no PRF passkey", err)
	w.net.wl.creds = func(c []client.WebAuthnCredential) []client.WebAuthnCredential {
		id := logs.NewID()
		return []client.WebAuthnCredential{{ID: []byte("another key"), Authority: &id}}
	}
	wantCode(t, y.b.FinishKeySignIn(""), CodeKeyNotEnrolled)
	kept("another key", CodeKeyNotEnrolled)
	w.net.wl.creds = nil
	for _, h := range []loginHooks{{beginErr: errInjected}, {finishErr: errInjected}, {logErr: errInjected},
		{envErr: errInjected}} {
		w.net.wl = h
		err = y.app.FinishKeySignIn(t.Context(), "")
		kept("server failure", err)
	}
	w.net.wl = loginHooks{}
	w.net.rpID = "example.org" // options for another RP ID
	err = y.app.FinishKeySignIn(t.Context(), "")
	kept("other RP ID", err)
	w.net.rpID = ""
	// SV-3: the server signs in another credential.
	w.net.wl = loginHooks{used: []byte("another credential")}
	dropped("another credential", y.app.FinishKeySignIn(t.Context(), ""))
	// LC-2: the server lists the key's credential under another authority.
	begin()
	w.net.wl = loginHooks{creds: func(c []client.WebAuthnCredential) []client.WebAuthnCredential {
		id := logs.NewID()
		return []client.WebAuthnCredential{{ID: c[0].ID, Authority: &id}}
	}}
	dropped("another authority", y.app.FinishKeySignIn(t.Context(), ""))
	// LC-2: … or under an authority that is no passkey.
	begin()
	w.net.wl = loginHooks{creds: func(c []client.WebAuthnCredential) []client.WebAuthnCredential {
		id := x.app.s.d.Authority()
		return []client.WebAuthnCredential{{ID: c[0].ID, Authority: &id}}
	}}
	dropped("device authority", y.app.FinishKeySignIn(t.Context(), ""))
	w.net.wl = loginHooks{}
	// The upload of the join fails after the checks: nothing is kept.
	begin()
	w.net.appendFailAt = w.net.appends + 1
	if err := y.app.FinishKeySignIn(t.Context(), ""); err == nil || y.app.onboard != nil ||
		fileExists(y.dir+"/"+fileDevice) {
		t.Fatalf("join: %v", err)
	}
	w.net.appendFailAt = 0
	// Cancelled while the key waited: nothing is joined.
	begin()
	w.net.wl.creds = func(c []client.WebAuthnCredential) []client.WebAuthnCredential {
		must(t, y.app.CancelSetup(t.Context()))
		return c
	}
	wantCode(t, y.b.FinishKeySignIn(""), CodeNotFound)
	w.net.wl = loginHooks{}
	if y.app.s != nil || fileExists(y.dir+"/"+fileDevice) {
		t.Fatal("a cancelled sign-in joined")
	}
}

// plainNet is a connector that cannot sign in with WebAuthn.
type plainNet struct{ Connector }

// TestKeySignInChecks: the credential list and the log check of SK-7 (white box).
func TestKeySignInChecks(t *testing.T) {
	acct, a1, a2 := logs.NewID(), logs.NewID(), logs.NewID()
	salts, auths := passkeySalts(acct, [][]byte{[]byte("one"), []byte("login")}, []client.WebAuthnCredential{
		{ID: []byte("one"), Authority: &a1}, {ID: []byte("login")}, {ID: []byte("not allowed"), Authority: &a2}})
	if len(salts) != 1 || len(auths) != 1 || auths["one"] != a1 {
		t.Fatalf("salts %v authorities %v", salts, auths)
	}
	cred := []byte("credential")
	pk := func(kind logs.AuthorityKind, removed bool, id []byte) *logs.Authority {
		return &logs.Authority{Kind: kind, Removed: removed, CredentialID: id}
	}
	for _, c := range []struct {
		a    *logs.Authority
		want bool
	}{
		{pk(logs.AuthorityPasskey, false, cred), true},
		{pk(logs.AuthorityDevice, false, cred), false},
		{pk(logs.AuthorityPasskey, true, cred), false},
		{pk(logs.AuthorityPasskey, false, []byte("other")), false},
	} {
		if listsCredential(c.a, cred) != c.want {
			t.Fatalf("%+v", c.a)
		}
	}
}

// TestKeySignInWrongMode: a pairing with keys is no sign-in.
func TestKeySignInWrongMode(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	_, err := y.b.BeginKeyPairing(pairCarol("tablet"), false)
	must(t, err)
	wantCode(t, y.b.FinishKeySignIn(""), CodeNotFound)
}

// TestKeyJoinRestart (05 §1.1, OI-282): nothing of a pairing, recovery or sign-in with keys that has not joined
// survives a restart of the app: no file is written before the join, the new process finds a fresh installation,
// and a new attempt begins with new anchors.
func TestKeyJoinRestart(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	req := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"}
	for name, begin := range map[string]func(y *keyDesk) error{
		"pairing": func(y *keyDesk) error {
			_, err := y.b.BeginKeyPairing(pairCarol("tablet"), false)
			return err
		},
		"recovery": func(y *keyDesk) error {
			if _, err := y.b.StartRecovery(req); err != nil {
				return err
			}
			_, err := y.b.RecoverWithKeys(false)
			return err
		},
		"sign-in": func(y *keyDesk) error {
			_, err := y.b.BeginKeySignIn(req, false)
			return err
		},
	} {
		y := joiner(t, w, x, true)
		must(t, begin(y))
		_, err := y.b.EnrollSetupKey("")
		must(t, err)
		if entries, err := os.ReadDir(y.dir); err == nil && len(entries) != 0 {
			t.Fatalf("%s: written before the join: %v", name, entries)
		}
		y.app.Shutdown()
		z := New(y.app.cfg) // a new process on the same directory
		st, err := z.Setup()
		must(t, err)
		if st.Kind != "new" || z.onboard != nil {
			t.Fatalf("%s: after a restart %+v", name, st)
		}
		_, err = z.BeginKeySignIn(t.Context(), req, false)
		must(t, err)
		if len(z.onboard.keys) != 0 || z.onboard.authority == y.app.onboard.authority {
			t.Fatalf("%s: anchors kept", name)
		}
		z.Shutdown()
	}
}
