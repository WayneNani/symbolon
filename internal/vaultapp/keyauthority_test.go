package vaultapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// fakeWebAuthn is the server's side of the passkey registration (05 SK-4): it hands out options and keeps the
// credential of a finished ceremony. The hooks make it fail or lie.
type fakeWebAuthn struct {
	open       map[string]fakeRegistration
	creds      []fakeStored
	beginErr   error
	finishErr  error
	lost       error  // FinishWebAuthnRegistration stores the credential, but its answer is lost
	storeOther bool   // FinishWebAuthnRegistration reports another credential id
	onFinish   func() // runs after the credential was stored
}

type fakeStored struct {
	authority logs.ID
	id        []byte
}

// drop removes the credentials of a revoked authority.
func (f *fakeWebAuthn) drop(authority logs.ID) {
	f.creds = slices.DeleteFunc(f.creds, func(c fakeStored) bool { return c.authority == authority })
}

type fakeRegistration struct {
	authority logs.ID
	challenge []byte
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (c *memConn) BeginWebAuthnRegistration(_ context.Context, authority logs.ID) ([]byte, []byte, error) {
	if err := c.hit(); err != nil {
		return nil, nil, err
	}
	f := &c.n.wa
	if f.beginErr != nil {
		return nil, nil, f.beginErr
	}
	challenge, id := make([]byte, 32), make([]byte, 16)
	_, _ = rand.Read(challenge)
	_, _ = rand.Read(id)
	exclude := []map[string]string{}
	for _, cr := range f.creds {
		exclude = append(exclude, map[string]string{"type": "public-key", "id": b64u(cr.id)})
	}
	acct := c.Account()
	rp := c.n.rpID
	if rp == "" {
		rp = rpid.Default
	}
	opts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
		"rp":                 map[string]string{"name": "Symbolon", "id": rp},
		"user":               map[string]string{"name": "alice", "displayName": "alice", "id": b64u(acct[:])},
		"challenge":          b64u(challenge),
		"pubKeyCredParams":   []map[string]any{{"type": "public-key", "alg": -7}},
		"excludeCredentials": exclude,
		"attestation":        "none",
	}})
	if f.open == nil {
		f.open = map[string]fakeRegistration{}
	}
	f.open[string(id)] = fakeRegistration{authority: authority, challenge: challenge}
	return id, opts, nil
}

func (c *memConn) FinishWebAuthnRegistration(_ context.Context, challengeID, attestation []byte) ([]byte, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	f := &c.n.wa
	r, ok := f.open[string(challengeID)]
	delete(f.open, string(challengeID))
	if !ok {
		return nil, errors.New("fake webauthn: no such ceremony")
	}
	if f.finishErr != nil {
		return nil, f.finishErr
	}
	var p struct {
		RawID    string `json:"rawId"`
		Response struct {
			ClientData  string `json:"clientDataJSON"`
			Attestation string `json:"attestationObject"`
		} `json:"response"`
	}
	if err := json.Unmarshal(attestation, &p); err != nil {
		return nil, err
	}
	cd, _ := base64.RawURLEncoding.DecodeString(p.Response.ClientData)
	var c2 struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
	}
	att, _ := base64.RawURLEncoding.DecodeString(p.Response.Attestation)
	var obj struct {
		Fmt     string         `cbor:"fmt"`
		AttStmt map[string]any `cbor:"attStmt"`
	}
	if json.Unmarshal(cd, &c2) != nil || c2.Type != "webauthn.create" || c2.Challenge != b64u(r.challenge) ||
		cbor.Unmarshal(att, &obj) != nil || obj.Fmt != "none" || len(obj.AttStmt) != 0 {
		return nil, errors.New("fake webauthn: bad attestation")
	}
	id, err := base64.RawURLEncoding.DecodeString(p.RawID)
	if err != nil || len(id) == 0 {
		return nil, errors.New("fake webauthn: bad id")
	}
	f.creds = append(f.creds, fakeStored{r.authority, id})
	if f.lost != nil {
		return nil, f.lost
	}
	if f.onFinish != nil {
		f.onFinish()
	}
	if f.storeOther {
		return []byte("another credential"), nil
	}
	return id, nil
}

// keyAccount sets up an account with the confirmed key (05 §1.1 steps 1–6); deviceOnly is the choice of step 1.
func keyAccount(t *testing.T, w *world, deviceOnly bool) *keyDesk {
	t.Helper()
	return keyAccountFor(t, w, newAccount(), deviceOnly)
}

// keyAccountFor is keyAccount for the request req.
func keyAccountFor(t *testing.T, w *world, req AccountRequest, deviceOnly bool) *keyDesk {
	t.Helper()
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(req, deviceOnly)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	if x.app.LockState() != Unlocked {
		t.Fatal("setup did not unlock")
	}
	return x
}

// passkeys returns the active passkey authorities of the device's account log.
func passkeys(x *keyDesk) []*logs.Authority {
	var out []*logs.Authority
	for _, a := range x.app.s.d.Log().Authorities() {
		if a.Kind == logs.AuthorityPasskey && !a.Removed {
			out = append(out, a)
		}
	}
	return out
}

// TestKeyAuthority (05 §1.1 step 7, 07 KS-13a, KS-14f): the anchored key becomes a passkey authority with one
// registration (the credential at the server, the authority in the log, the authority entry with the anchor's check);
// the device shows one key; the first unlock with the authority entry removes the anchor, and the key opens the device
// afterwards.
func TestKeyAuthority(t *testing.T) {
	w := newWorld(t)
	x := keyAccount(t, w, false)
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if !st.AuthorityPending || len(st.Keys) != 1 || !st.Keys[0].CanRegister || st.Keys[0].Authority ||
		st.Keys[0].DeviceOnly {
		t.Fatalf("before %+v", st)
	}
	anchor := x.app.s.rec.SecurityKeys[0]
	conn := x.confirmed.Conn()
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) { return []ctap.Conn{conn}, nil }
	// The name in NFC (decomposed it is longer than the bound), at the bound.
	name := strings.Repeat("e\u0301", account.MaxName/2) + strings.Repeat("x", account.MaxName%2)
	must(t, x.register(name))
	if !conn.Closed() {
		t.Fatal("the connection stays open")
	}
	x.plug(x.confirmed)
	entries := x.app.s.rec.SecurityKeys
	if len(entries) != 2 || entries[1].Authority == nil || entries[0].Authority != nil {
		t.Fatalf("entries %+v", entries)
	}
	pk := passkeys(x)
	if len(pk) != 1 || pk[0].ID != *entries[1].Authority || !bytes.Equal(pk[0].CredentialID, entries[1].Credential) {
		t.Fatalf("passkeys %+v", pk)
	}
	h, ha := logs.HashOf(entries[1].Credential), logs.HashOf(anchor.Credential)
	if !x.app.s.checks[h].equal(x.app.s.checks[ha]) || x.app.s.anchors[h] != ha || x.app.s.keyCount() != 1 {
		t.Fatal("the authority entry did not take the anchor's check")
	}
	st, err = x.b.GetSecurityKey()
	must(t, err)
	if st.AuthorityPending || len(st.Keys) != 1 || !st.Keys[0].Authority || st.Keys[0].CanRegister ||
		st.Keys[0].Model != "Test Key" {
		t.Fatalf("after %+v", st)
	}
	online := x.app.s.conn
	for _, x.app.s.conn = range []Conn{offlineConn{}, online} {
		wantCode(t, x.register("again"), CodeInvalid) // no anchor without an authority entry left
	}
	// The paired anchor survives a lock; the first unlock with the authority entry removes it.
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	entries = x.app.s.rec.SecurityKeys
	if len(entries) != 1 || entries[0].Authority == nil || len(x.app.s.anchors) != 0 || len(x.app.s.checks) != 1 {
		t.Fatalf("anchor kept: %+v", entries)
	}
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	if x.app.s.keyCount() != 1 {
		t.Fatal("key count")
	}
	err = x.b.RemoveSecurityKey(entries[0].id())
	wantCode(t, err, CodeLastKey)
}

// TestKeyAuthorityDeviceOnly (05 §1.1 step 1, KS-14f): "protect only this device" keeps the keys dedicated locks
// without the offer; DeclineKeyAuthority does the same later for one key; both can still be registered when asked.
func TestKeyAuthorityDeviceOnly(t *testing.T) {
	w := newWorld(t)
	x := keyAccount(t, w, true)
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if st.AuthorityPending || !st.Keys[0].DeviceOnly || !st.Keys[0].CanRegister {
		t.Fatalf("device only %+v", st)
	}
	conn := x.app.s.conn
	x.app.s.conn = offlineConn{} // neither registrable
	st, err = x.b.GetSecurityKey()
	must(t, err)
	if st.AuthorityPending || st.Keys[0].CanRegister {
		t.Fatalf("device only, local %+v", st)
	}
	x.app.s.conn = conn
	y := keyAccount(t, newWorld(t), false)
	st, err = y.b.GetSecurityKey()
	must(t, err)
	wantCode(t, y.b.DeclineKeyAuthority("nope"), CodeNotFound)
	must(t, y.b.DeclineKeyAuthority(st.Keys[0].ID))
	must(t, y.b.DeclineKeyAuthority(st.Keys[0].ID)) // again: nothing changes
	must(t, y.b.Lock())
	must(t, y.b.UnlockWithSecurityKey(""))
	st, err = y.b.GetSecurityKey()
	must(t, err)
	if st.AuthorityPending || !st.Keys[0].DeviceOnly {
		t.Fatalf("declined %+v", st)
	}
	must(t, y.register("Schlüssel"))
	if len(passkeys(y)) != 1 {
		t.Fatal("not registered")
	}
	must(t, y.b.Lock())
	wantCode(t, y.b.DeclineKeyAuthority(st.Keys[0].ID), CodeLocked)
}

// TestKeyAuthorityRefused: the inputs, the wrong key, a server that fails or lies, and a lock during the ceremony
// leave no authority entry; a credential the server stored without an authority is revoked again (SK-4 step 5).
func TestKeyAuthorityRefused(t *testing.T) {
	w := newWorld(t)
	x := keyAccount(t, w, false)
	for _, name := range []string{"", strings.Repeat("x", account.MaxName+1)} {
		wantCode(t, x.register(name), CodeInvalid)
	}
	x.app.cfg.SecurityKeys = nil
	wantCode(t, x.register("k"), CodeUnavailable)
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) { return nil, nil }
	wantCode(t, x.register("k"), CodeSecurityKey) // no key
	other := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.plug(other)
	wantCode(t, x.register("k"), CodeKeyNotEnrolled)
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) { return []ctap.Conn{other.Conn(), x.confirmed.Conn()}, nil }
	wantCode(t, x.register("k"), CodeSecurityKey) // two keys
	x.plug(x.confirmed)
	w.net.wa.beginErr = errInjected
	if err := x.registerWith(t.Context(), "k"); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	w.net.wa.beginErr = nil
	w.net.wa.finishErr = errInjected
	if err := x.registerWith(t.Context(), "k"); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	w.net.wa.finishErr = nil
	w.net.wa.storeOther = true
	wantCode(t, x.register("k"), CodeSecurityKey)
	w.net.wa.storeOther = false
	if len(x.app.s.rec.SecurityKeys) != 1 || len(passkeys(x)) != 0 || len(w.net.wa.creds) != 0 {
		t.Fatal("something was kept")
	}
	// A lock while the key waits: nothing reaches the server. A lock after the server stored the credential: nothing
	// is appended, the credential is revoked.
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		x.app.Lock()
		return x.confirmed.Opener()()
	}
	wantCode(t, x.register("k"), CodeLocked)
	x.plug(x.confirmed)
	must(t, x.b.UnlockWithSecurityKey(""))
	w.net.wa.onFinish = x.app.Lock
	revoked := len(w.net.revoked)
	wantCode(t, x.register("k"), CodeLocked)
	if len(w.net.revoked) != revoked+1 {
		t.Fatal("the credential was not revoked")
	}
	wantCode(t, x.register("k"), CodeLocked)
}

// keyAccountTwo sets up an account with both keys of the desk (05 §1.1 steps 1–6): the confirmed key's anchor is the
// first entry, the plain key's the second.
func keyAccountTwo(t *testing.T, w *world) *keyDesk {
	t.Helper()
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	x.plug(x.plain)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	x.plug(x.confirmed)
	return x
}

// entryIDs returns the ids of the record's entries.
func entryIDs(x *keyDesk) []string {
	var ids []string
	for _, e := range x.app.s.rec.SecurityKeys {
		ids = append(ids, e.id())
	}
	return ids
}

// TestKeyAuthorityRemovePaired (07 KS-11, KS-14b, KS-14f): a key whose anchor and authority entry are both in the
// record (before the first unlock with the authority entry) counts, shows and goes as one key: removing it by either
// entry removes both and leaves the other key; the last such key of a "security-key" device stays.
func TestKeyAuthorityRemovePaired(t *testing.T) {
	w := newWorld(t)
	x := keyAccountTwo(t, w)
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if !st.AuthorityPending || len(st.Keys) != 2 || !st.Keys[0].CanRegister || !st.Keys[1].CanRegister {
		t.Fatalf("two keys %+v", st)
	}
	must(t, x.register("eins"))
	x.plug(x.plain)
	must(t, x.register("zwei"))
	ids := entryIDs(x) // anchor c, anchor p, authority c, authority p
	if len(ids) != 4 || x.app.s.keyCount() != 2 || len(passkeys(x)) != 2 {
		t.Fatalf("entries %v", ids)
	}
	st, err = x.b.GetSecurityKey()
	must(t, err)
	if st.AuthorityPending || len(st.Keys) != 2 || !st.Keys[0].Authority || !st.Keys[1].Authority {
		t.Fatalf("both registered %+v", st)
	}
	// By the authority entry: the confirmed key goes with its anchor; the plain key's pair stays.
	must(t, x.b.RemoveSecurityKey(ids[2]))
	if got := entryIDs(x); !slices.Equal(got, []string{ids[1], ids[3]}) || len(x.app.s.anchors) != 1 ||
		len(x.app.s.checks) != 2 {
		t.Fatalf("after removing the confirmed key %v", got)
	}
	// The plain key is the last key now, whichever of its entries is named.
	wantCode(t, x.b.RemoveSecurityKey(ids[1]), CodeLastKey)
	wantCode(t, x.b.RemoveSecurityKey(ids[3]), CodeLastKey)

	// By the anchor: the authority entry goes as well.
	y := keyAccountTwo(t, newWorld(t))
	must(t, y.register("eins"))
	ids = entryIDs(y) // anchor c, anchor p, authority c
	must(t, y.b.RemoveSecurityKey(ids[0]))
	if got := entryIDs(y); !slices.Equal(got, []string{ids[1]}) || len(y.app.s.anchors) != 0 ||
		len(y.app.s.checks) != 1 {
		t.Fatalf("after removing by the anchor %v", got)
	}
	must(t, y.b.Lock())
	y.plug(y.plain)
	must(t, y.b.UnlockWithSecurityKey(""))
	y.plug(y.confirmed)
	must(t, y.b.Lock())
	wantCode(t, y.b.UnlockWithSecurityKey(""), CodeKeyNotEnrolled)
}

// TestKeyAuthorityRemovedDuring (07 KS-11, KS-14f): a key removed while its registration waits for the touch stays
// removed: nothing is appended, the record gets no entry for it, the credential the server stored is revoked, and
// the device still opens with the other key.
func TestKeyAuthorityRemovedDuring(t *testing.T) {
	w := newWorld(t)
	x := keyAccountTwo(t, w)
	anchor := x.app.s.rec.SecurityKeys[0] // the confirmed key's
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		must(t, x.app.RemoveSecurityKey(anchor.id()))
		return x.confirmed.Opener()()
	}
	revoked := len(w.net.revoked)
	wantCode(t, x.register("k"), CodeChanged)
	if len(w.net.revoked) != revoked+1 || len(w.net.wa.creds) != 0 || len(passkeys(x)) != 0 {
		t.Fatal("the credential was kept")
	}
	if e := x.app.s.rec.SecurityKeys; len(e) != 1 || e[0].Authority != nil || len(x.app.s.anchors) != 0 {
		t.Fatalf("entries %+v", e)
	}
	must(t, x.b.Lock())
	x.plug(x.plain)
	must(t, x.b.UnlockWithSecurityKey(""))
}

// TestKeyEntriesBound (07 KS-9): a record at or beyond its bound of 8 entries takes no further entry, also if the
// marks of the sealed copy counted fewer keys, and four paired keys take no fifth (states the app never writes; such
// a record would no longer decode).
func TestKeyEntriesBound(t *testing.T) {
	x := keyAccount(t, newWorld(t), false)
	s := x.app.s
	saved, anchors := s.rec, s.anchors
	first := s.rec.SecurityKeys[0]
	// entries builds a record of the first entry and n-1 others; pairs maps an entry to its anchor (by index).
	entries := func(n int, pairs map[int]int) []securityKeyRecord {
		list := []securityKeyRecord{first}
		for i := 1; i < n; i++ {
			list = append(list, securityKeyRecord{Credential: []byte{byte(i), 1, 2, 3}, Wrap: first.Wrap})
		}
		s.anchors = map[logs.Hash]logs.Hash{}
		for e, a := range pairs {
			id := logs.NewID()
			list[e].Authority = &id
			s.anchors[logs.HashOf(list[e].Credential)] = logs.HashOf(list[a].Credential)
		}
		rec := *saved
		rec.SecurityKeys = list
		s.rec = &rec
		return list
	}
	n := len(x.confirmed.Calls())
	for _, size := range []int{maxKeyEntries, maxKeyEntries + 1} {
		pairs := map[int]int{}
		for e := 1; e < size-1; e++ { // paired with the first entry; the last one stays a registrable anchor
			pairs[e] = 0
		}
		list := entries(size, pairs)
		if s.keyCount() != 2 || s.registrable(list[size-1]) != nil {
			t.Fatalf("%d entries: %d keys", size, s.keyCount())
		}
		wantCode(t, x.b.RegisterKeyAuthority("", "k", []string{list[size-1].id()}, true), CodeInvalid)
		wantCode(t, x.b.EnrollSecurityKey(""), CodeInvalid)
	}
	entries(maxKeyEntries, map[int]int{1: 0, 3: 2, 5: 4, 7: 6})
	if s.keyCount() != maxKeys {
		t.Fatalf("paired: %d keys", s.keyCount())
	}
	wantCode(t, x.b.EnrollSecurityKey(""), CodeInvalid)
	s.rec, s.anchors = saved, anchors
	if len(x.confirmed.Calls()) != n {
		t.Fatal("the key was asked")
	}
}

// failKey makes the confirmed key deny the n-th response of command cmd from now on (the
// configuration loses the attestation, which the registration does not need).
func failKey(x *keyDesk) func(cmd byte, n int) {
	var (
		failCmd     byte
		failN, seen int
	)
	x.confirmed.SetConfig(ctaptest.Config{BuiltInUV: true, Tamper: func(cmd byte, resp []byte) []byte {
		if cmd != failCmd {
			return resp
		}
		seen++
		if seen == failN {
			return []byte{0x27} // CTAP2_ERR_OPERATION_DENIED
		}
		return resp
	}})
	return func(cmd byte, n int) { failCmd, failN, seen = cmd, n, 0 }
}

// TestKeyAuthorityFaults (05 SK-4, 07 KS-13a): a key that fails the probe, the registration or the assertion, and
// options for another RP ID, end the ceremony before the server stores anything; an account log that refuses the
// passkey, an upload that fails, and a sealed copy or a record that cannot be written revoke the credential or leave
// the anchor as it was, and the registration can be repeated.
func TestKeyAuthorityFaults(t *testing.T) {
	w := newWorld(t)
	x := keyAccount(t, w, false)
	fail := failKey(x)
	nothing := func(what string) {
		t.Helper()
		if len(w.net.wa.creds) != 0 || len(passkeys(x)) != 0 || len(x.app.s.rec.SecurityKeys) != 1 {
			t.Fatalf("%s: something was kept", what)
		}
	}
	const getAssertion, makeCredential = 0x02, 0x01
	for _, c := range []struct {
		what string
		cmd  byte
		n    int
	}{{"probe", getAssertion, 1}, {"registration", makeCredential, 1}, {"assertion", getAssertion, 2}} {
		fail(c.cmd, c.n)
		wantCode(t, x.register("k"), CodeSecurityKey)
		nothing(c.what)
	}
	fail(0, 0)
	w.net.rpID = "other.example.org"
	if err := x.registerWith(t.Context(), "k"); err == nil {
		t.Fatal("options for another RP ID")
	}
	w.net.rpID = ""
	nothing("RP ID")

	// The account log refuses the passkey (its credential id is in use by now): revoked.
	w.net.wa.onFinish = func() {
		_, err := x.app.s.d.AddCredential(w.net.wa.creds[len(w.net.wa.creds)-1].id, "login")
		must(t, err)
	}
	revoked := len(w.net.revoked)
	if err := x.registerWith(t.Context(), "k"); err == nil || len(w.net.revoked) != revoked+1 {
		t.Fatalf("log refused: %v", err)
	}
	nothing("log")

	y := keyAccount(t, newWorld(t), false)
	yw := y.app.cfg.Net.(*memNet)
	// The upload fails: nothing appended, revoked; the registration can be repeated.
	yw.wa.onFinish = func() { yw.appendFailAt = yw.appends + 1 }
	revoked = len(yw.revoked)
	if err := y.registerWith(t.Context(), "k"); !errors.Is(err, errInjected) ||
		len(yw.revoked) != revoked+1 || len(passkeys(y)) != 0 || len(y.app.s.rec.SecurityKeys) != 1 {
		t.Fatalf("upload: %v", err)
	}
	yw.wa.onFinish, yw.appendFailAt = nil, 0
	must(t, y.register("k"))
	must(t, y.b.Lock())
	must(t, y.b.UnlockWithSecurityKey(""))
	if len(y.app.s.rec.SecurityKeys) != 1 || y.app.s.rec.SecurityKeys[0].Authority == nil {
		t.Fatal("not registered after the failed upload")
	}

	// The sealed copy, or the record, cannot be written after the upload: the passkey is in the account and keeps its
	// credential, the key stays an anchor of this device and opens it; the next registration takes the authority the
	// key holds (KS-13b) without a second passkey.
	for _, file := range []string{fileKeyChecks, fileDevice} {
		z := keyAccount(t, newWorld(t), false)
		zw := z.app.cfg.Net.(*memNet)
		put := func() {}
		zw.wa.onFinish = func() { put = replaceDir(t, filepath.Join(z.dir, file)) }
		if err := z.registerWith(t.Context(), "k"); err == nil || len(zw.revoked) != 0 {
			t.Fatalf("%s written: %v", file, err)
		}
		put()
		zw.wa.onFinish = nil
		anchor := logs.HashOf(z.app.s.rec.SecurityKeys[0].Credential)
		if len(passkeys(z)) != 1 || len(z.app.s.rec.SecurityKeys) != 1 || z.app.s.paired(anchor) {
			t.Fatalf("%s: %d passkeys, entries %d", file, len(passkeys(z)), len(z.app.s.rec.SecurityKeys))
		}
		must(t, z.register("k"))
		if len(passkeys(z)) != 1 || len(zw.revoked) != 0 || len(z.app.s.rec.SecurityKeys) != 2 || !z.app.s.paired(anchor) {
			t.Fatalf("%s: not taken: %d passkeys, %d entries", file, len(passkeys(z)), len(z.app.s.rec.SecurityKeys))
		}
		must(t, z.b.Lock())
		must(t, z.b.UnlockWithSecurityKey(""))
		if len(z.app.s.rec.SecurityKeys) != 1 || z.app.s.rec.SecurityKeys[0].Authority == nil || len(z.app.s.checks) != 1 ||
			len(z.app.s.anchors) != 0 {
			t.Fatalf("%s: after the unlock %d entries", file, len(z.app.s.rec.SecurityKeys))
		}
	}
}

// TestKeyAuthorityDecline (05 §1.1 step 1, 07 KS-14f): the choice applies to the named key only and at once; naming
// it again writes nothing; a mark that cannot be written leaves the offer as it was; the mark goes with the key.
func TestKeyAuthorityDecline(t *testing.T) {
	x := keyAccountTwo(t, newWorld(t))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	wantCode(t, x.b.DeclineKeyAuthority(""), CodeNotFound)
	copyFile := filepath.Join(x.dir, fileKeyChecks)
	put := replaceDir(t, copyFile)
	if err := x.app.DeclineKeyAuthority(st.Keys[1].ID); err == nil {
		t.Fatal("decline written")
	}
	put()
	if st, err := x.b.GetSecurityKey(); err != nil || st.Keys[1].DeviceOnly {
		t.Fatalf("declined anyway %+v %v", st, err)
	}
	must(t, x.b.DeclineKeyAuthority(st.Keys[1].ID))
	st, err = x.b.GetSecurityKey()
	must(t, err)
	if !st.AuthorityPending || st.Keys[0].DeviceOnly || !st.Keys[1].DeviceOnly {
		t.Fatalf("declined %+v", st)
	}
	put = replaceDir(t, copyFile)
	must(t, x.b.DeclineKeyAuthority(st.Keys[1].ID)) // again: nothing to write
	put()
	must(t, x.b.RemoveSecurityKey(st.Keys[1].ID))
	if len(x.app.s.deviceOnly) != 0 {
		t.Fatal("the mark stays")
	}
}

// TestKeyAuthorityKeyStore (05 §1.1 step 7, 07 KS-13a): a key of a device that keeps its key store copy can be
// registered when asked, but the app does not offer it, declined or not.
func TestKeyAuthorityKeyStore(t *testing.T) {
	_, x := paired(t)
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	for _, decline := range []bool{false, true} {
		st, err := x.b.GetSecurityKey()
		must(t, err)
		if st.AuthorityPending || !st.Keys[0].CanRegister || st.Keys[0].DeviceOnly != decline {
			t.Fatalf("declined %v: %+v", decline, st)
		}
		must(t, x.b.DeclineKeyAuthority(st.Keys[0].ID))
	}
}

// TestKeyAuthorityNotRegistrable (07 KS-13a, RI-2, CS-18): an entry for another RP ID than the account's (an
// anchor, or an authority entry), and every key of a session that cannot write or whose connection registers no
// passkeys (a local one), cannot become a passkey authority. The unlock asks the keys per group, the authority
// entries first, then by RP ID (KS-10).
func TestKeyAuthorityNotRegistrable(t *testing.T) {
	const own, low = "passkey.example.org", "a.example.org"
	w := newWorld(t)
	w.net.rpID = own
	req := newAccount()
	req.RPID = own
	x := keyAccountFor(t, w, req, false)
	must(t, x.register("k"))
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey("")) // the anchor goes
	third := x.attested(nil)
	x.plain = x.attested(nil) // the device is "hardware" and takes only confirmed keys (KS-14d)
	for _, k := range []*ctaptest.Authenticator{third, x.plain} {
		x.plug(k)
		must(t, x.b.EnrollSecurityKey(""))
	}
	must(t, x.b.Lock())
	rec, err := x.app.loadRecord()
	must(t, err)
	edit := func(rps ...string) { // the RP IDs of the authority entry, the third key and the plain key
		t.Helper()
		for i, rp := range rps {
			rec.SecurityKeys[i].RPID = rp
		}
		must(t, x.app.saveRecord(rec))
	}
	// probes returns the RP IDs a key was asked for since call n.
	probes := func(k *ctaptest.Authenticator, n int) []string {
		var out []string
		for _, c := range k.Calls()[n:] {
			if c.Cmd == 0x02 {
				out = append(out, c.RPID)
			}
		}
		return out
	}
	edit(low, own, low)
	x.plug(third)
	n := len(third.Calls())
	must(t, x.b.UnlockWithSecurityKey(""))
	if p := probes(third, n); len(p) < 3 || p[0] != low || p[1] != low || p[2] != own {
		t.Fatalf("probes %v", p)
	}
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if !st.AuthorityPending || len(st.Keys) != 3 || st.Keys[0].CanRegister || !st.Keys[1].CanRegister ||
		st.Keys[2].CanRegister {
		t.Fatalf("other RP ID %+v", st)
	}
	// A session that cannot write, and the connection of a local session: no key can be registered, none is offered.
	for _, local := range []bool{false, true} {
		conn := x.app.s.conn
		if local {
			x.app.s.conn = offlineConn{}
		} else {
			x.app.s.local = errInjected
		}
		st, err = x.b.GetSecurityKey()
		must(t, err)
		if st.AuthorityPending || st.Keys[1].CanRegister {
			t.Fatalf("local %v: %+v", local, st)
		}
		wantCode(t, x.register("k"), CodeInvalid)
		x.app.s.conn, x.app.s.local = conn, nil
	}
	// The authority entry before an anchor of a lower RP ID: the authority entry first.
	must(t, x.b.Lock())
	edit(own)
	x.plug(x.confirmed)
	n = len(x.confirmed.Calls())
	must(t, x.b.UnlockWithSecurityKey(""))
	if p := probes(x.confirmed, n); len(p) == 0 || p[0] != own || slices.Contains(p, low) {
		t.Fatalf("probes %v", p)
	}
}

// TestKeyAuthorityUnlockOrder (07 KS-10, KS-14f): the authority entries are tried first also when the record lists
// them before a dedicated credential; an anchor whose record cannot be written after the unlock with the authority
// entry stays, and the next such unlock removes it.
func TestKeyAuthorityUnlockOrder(t *testing.T) {
	w := newWorld(t)
	x := keyAccount(t, w, false)
	must(t, x.register("k"))
	must(t, x.b.Lock())
	put := func() {}
	w.net.onGossip = func() error {
		put = replaceDir(t, filepath.Join(x.dir, fileDevice))
		w.net.onGossip = nil
		return nil
	}
	must(t, x.b.UnlockWithSecurityKey(""))
	put()
	if len(x.app.s.rec.SecurityKeys) != 2 || len(x.app.s.anchors) != 1 {
		t.Fatalf("anchor dropped without a record: %+v", x.app.s.rec.SecurityKeys)
	}
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	if len(x.app.s.rec.SecurityKeys) != 1 {
		t.Fatal("anchor kept")
	}
	// The authority entry first in the record, then a dedicated credential: both keys open the device.
	second := x.attested(nil)
	x.plug(second)
	must(t, x.b.EnrollSecurityKey(""))
	for _, k := range []*ctaptest.Authenticator{second, x.confirmed} {
		must(t, x.b.Lock())
		x.plug(k)
		must(t, x.b.UnlockWithSecurityKey(""))
	}
}

// keyIDs are the ids of this device's keys as the app shows them.
func (x *desk) keyIDs() []string {
	x.w.t.Helper()
	st, err := x.b.GetSecurityKey()
	must(x.w.t, err)
	ids := make([]string, len(st.Keys))
	for i, k := range st.Keys {
		ids[i] = k.ID
	}
	return ids
}

// register makes the connected key a key to the account, whichever of this device's keys it is; the user accepts any.
func (x *desk) register(name string) error {
	return x.b.RegisterKeyAuthority("", name, x.keyIDs(), true)
}

func (x *desk) registerWith(ctx context.Context, name string) error {
	return x.app.RegisterKeyAuthority(ctx, "", name, x.keyIDs(), true)
}

// TestKeyAuthorityChoice (05 SK-4a): only a key the user was asked about becomes a key to the account, and one of unconfirmed
// origin only after they accepted that.
func TestKeyAuthorityChoice(t *testing.T) {
	x := keyAccountTwo(t, newWorld(t))
	ids := x.keyIDs()
	x.plug(x.plain)
	wantCode(t, x.b.RegisterKeyAuthority("", "k", ids[:1], true), CodeKeyNotEnrolled)
	wantCode(t, x.b.RegisterKeyAuthority("", "k", nil, true), CodeInvalid)
	wantCode(t, x.b.RegisterKeyAuthority("", "k", ids, false), CodeKeyUnconfirmed)
	if len(passkeys(x)) != 0 {
		t.Fatal("registered")
	}
	must(t, x.b.RegisterKeyAuthority("", "k", ids, true))
	x.plug(x.confirmed)
	must(t, x.b.RegisterKeyAuthority("", "k", ids, false))
	r, err := x.b.GetSecurityReport()
	must(t, err)
	named := slices.DeleteFunc(r.Devices, func(d DeviceView) bool { return d.Name != "k" }) // neither had a name of its own
	if len(passkeys(x)) != 2 || len(named) != 2 {
		t.Fatalf("registered %+v", r.Devices)
	}
}
