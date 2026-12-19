package vaultapp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/attestation"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// TestSecurityKeyUnlock (07 KS-9, KS-10): enrolment asks for the PIN, the enrolled key unlocks instead of the key
// store, the device keeps its key store, and removing the enrolment ends it.
func TestSecurityKeyUnlock(t *testing.T) {
	_, x := paired(t)
	if st, err := x.b.GetSecurityKey(); err != nil || st.Available || st.Enrolled {
		t.Fatalf("without keys: %+v %v", st, err)
	}
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeUnavailable)
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	x.app.cfg.SecurityKeys = key.Opener()
	if st, err := x.b.GetSecurityKey(); err != nil || !st.Available || st.Enrolled {
		t.Fatalf("available: %+v %v", st, err)
	}
	wantCode(t, x.b.EnrollSecurityKey(""), CodePINRequired)
	wantCode(t, x.b.EnrollSecurityKey("0000"), CodePINInvalid)
	wantCode(t, x.b.EnrollSecurityKey("12"), CodePINInvalid)
	must(t, x.b.EnrollSecurityKey("1234"))
	if st, _ := x.b.GetSecurityKey(); !st.Enrolled {
		t.Fatal("not enrolled")
	}
	for _, c := range key.Calls() {
		if c.Cmd == 0x01 && c.Options["rk"] {
			t.Fatal("the unlock credential is discoverable")
		}
	}

	must(t, x.b.Lock())
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodePINRequired)
	if x.app.LockState() != Locked {
		t.Fatal("unlocked without the PIN")
	}
	x.store.cancel = true // the key store is not asked
	must(t, x.b.UnlockWithSecurityKey("1234"))
	x.store.cancel = false
	if x.app.LockState() != Unlocked {
		t.Fatal("still locked")
	}
	if ev := x.lockEvents(); ev[len(ev)-1] != Unlocked {
		t.Fatalf("lock events %v", ev)
	}
	if _, err := x.b.GetOverview(); err != nil {
		t.Fatalf("overview after the security-key unlock: %v", err)
	}
	must(t, x.b.UnlockWithSecurityKey("1234")) // already unlocked: nothing happens
	// The key store still unlocks (KS-11).
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	// The same key again is refused; a second key adds a way in, and each key unlocks.
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeKeyEnrolled)
	second := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.app.cfg.SecurityKeys = second.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if len(st.Keys) != 2 || !st.KeyStoreCopy || st.Max != 4 || st.Keys[1].AAGUID != strings.Repeat("aa", 16) ||
		st.Keys[0].Authority {
		t.Fatalf("two keys: %+v", st)
	}
	for _, opener := range []ctap.Opener{key.Opener(), second.Opener(), both(key, second)} {
		must(t, x.b.Lock())
		x.app.cfg.SecurityKeys = opener
		must(t, x.b.UnlockWithSecurityKey("1234"))
	}
	// Removing the first key: it no longer unlocks, the second does.
	must(t, x.b.RemoveSecurityKey(st.Keys[0].ID))
	wantCode(t, x.b.RemoveSecurityKey(st.Keys[0].ID), CodeNotFound)
	must(t, x.b.Lock())
	x.app.cfg.SecurityKeys = key.Opener()
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeKeyNotEnrolled)
	x.app.cfg.SecurityKeys = second.Opener()
	must(t, x.b.UnlockWithSecurityKey(""))

	must(t, x.b.RemoveSecurityKey(st.Keys[1].ID))
	if st, _ := x.b.GetSecurityKey(); st.Enrolled || len(st.Keys) != 0 {
		t.Fatal("still enrolled")
	}
	must(t, x.b.Lock())
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeInvalid)
	wantCode(t, x.b.EnrollSecurityKey(""), CodeLocked)
	wantCode(t, x.b.RemoveSecurityKey(st.Keys[1].ID), CodeLocked)
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeLocked)
}

// both connects two keys at once.
func both(a, b *ctaptest.Authenticator) ctap.Opener {
	return func() ([]ctap.Conn, error) { return []ctap.Conn{a.Conn(), b.Conn()}, nil }
}

// TestSecurityKeyFaults: no key, two keys, a tampered wrap, a secret of the wrong size, a failing store, a corrupt
// record, and a lock or an unlock that happens while the key waits for the touch.
func TestSecurityKeyFaults(t *testing.T) {
	_, x := paired(t)
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	other := ctaptest.New(ctaptest.Config{PIN: "1234"})
	none := func() ([]ctap.Conn, error) { return nil, nil }
	two := func() ([]ctap.Conn, error) { return []ctap.Conn{key.Conn(), other.Conn()}, nil }
	x.app.cfg.SecurityKeys = none
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeSecurityKey)
	x.app.cfg.SecurityKeys = two
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeSecurityKey)
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{PIN: "1234", NoHMACSecret: true}).Opener()
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeKeyUnsuitable)

	// A lock while the key waits: the enrolment is not written.
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		x.app.Lock()
		return key.Opener()()
	}
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeLocked)
	must(t, x.b.Unlock())
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	rec, err := x.app.loadRecord()
	must(t, err)

	// The store refuses the write (a read-only directory): the sealed copy, the record.
	st, err := x.b.GetSecurityKey()
	must(t, err)
	must(t, os.Chmod(x.dir, 0o500))
	x.app.cfg.SecurityKeys = other.Opener()
	if err := x.b.EnrollSecurityKey("1234"); err == nil {
		t.Fatal("enrolment written into a read-only directory")
	}
	if err := x.b.RemoveSecurityKey(st.Keys[0].ID); err == nil {
		t.Fatal("removal written into a read-only directory")
	}
	// The item is deleted before the record switches; a record that cannot be written leaves the device on its keys
	// (the call can be repeated). Here the item is put back for the rest of the test.
	x.app.cfg.SecurityKeys = key.Opener()
	saved := maps.Clone(x.store.secrets)
	if err := x.b.RemoveKeyStoreCopy("1234"); err == nil {
		t.Fatal("key store switch written into a read-only directory")
	}
	if len(x.store.secrets) != 0 {
		t.Fatal("the item was not deleted first")
	}
	x.store.secrets = saved
	must(t, os.Chmod(x.dir, 0o700))
	x.app.cfg.SecurityKeys = key.Opener()
	if st, _ := x.b.GetSecurityKey(); !st.Enrolled {
		t.Fatal("the failed writes changed the enrolment")
	}

	must(t, x.b.Lock())
	x.app.cfg.SecurityKeys = none
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeSecurityKey)
	x.app.cfg.SecurityKeys = other.Opener()
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeKeyNotEnrolled) // another key does not hold the credential
	x.app.cfg.SecurityKeys = nil
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeUnavailable)
	x.app.cfg.SecurityKeys = key.Opener()

	// An unlock through the key store while the key waits: the unlock with the key ends quietly.
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		must(t, x.b.Unlock())
		return key.Opener()()
	}
	must(t, x.b.UnlockWithSecurityKey("1234"))
	if x.app.LockState() != Unlocked {
		t.Fatal("locked")
	}
	must(t, x.b.Lock())
	x.app.cfg.SecurityKeys = key.Opener()

	// A tampered wrap and a wrapped secret of the wrong size.
	bad := *rec
	bad.SecurityKey = &securityKeyRecord{Credential: rec.SecurityKey.Credential, Wrap: flipLast(rec.SecurityKey.Wrap)}
	must(t, x.app.saveRecord(&bad))
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeUnlockFailed)
	prf, err := ctap.EvaluateLocal(context.Background(), openAll(t, key), ctap.DefaultRP, rec.SecurityKey.Credential,
		unlockSalt(rec.Authority), &keyPrompt{pin: []byte("1234")})
	must(t, err)
	short, err := crypto.Wrap(unlockKey(prf, rec.Authority), "platform-secret",
		unlockAD(rec.Authority, rec.SecurityKey.Credential), make(crypto.Secret, 16))
	must(t, err)
	bad.SecurityKey = &securityKeyRecord{Credential: rec.SecurityKey.Credential, Wrap: short}
	must(t, x.app.saveRecord(&bad))
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeUnlockFailed)
	// The key unwraps, but the saved device does not open (a damaged record).
	damaged := *rec
	damaged.Saved = flipLast(rec.Saved)
	must(t, x.app.saveRecord(&damaged))
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeUnlockFailed)
	must(t, x.app.saveRecord(rec))
	must(t, x.b.UnlockWithSecurityKey("1234"))

	// A record that does not decode.
	must(t, os.WriteFile(filepath.Join(x.dir, fileDevice), []byte{0xff}, 0o600))
	if _, err := x.b.GetSecurityKey(); err == nil {
		t.Fatal("corrupt record")
	}
	must(t, x.b.Lock())
	if err := x.b.UnlockWithSecurityKey("1234"); err == nil {
		t.Fatal("unlock with a corrupt record")
	}
}

func flipLast(b []byte) []byte {
	c := append([]byte{}, b...)
	c[len(c)-1] ^= 1
	return c
}

func openAll(t *testing.T, k *ctaptest.Authenticator) []*ctap.Authenticator {
	t.Helper()
	auths, err := ctap.OpenAll(context.Background(), k.Opener())
	must(t, err)
	t.Cleanup(func() { ctap.CloseAll(auths) })
	return auths
}

// TestSecurityKeyWithoutDevice: before setup the app reports whether keys can be used, nothing else.
func TestSecurityKeyWithoutDevice(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{}).Opener()
	if st, err := x.b.GetSecurityKey(); err != nil || !st.Available || st.Enrolled {
		t.Fatalf("%+v %v", st, err)
	}
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeNotFound)
}

// TestSecurityKeyCodes: the errors of internal/ctap reach the UI as codes only.
func TestSecurityKeyCodes(t *testing.T) {
	for err, want := range map[error]Code{
		ctap.ErrPINPolicy: CodePINInvalid, ctap.ErrNoDevice: CodeSecurityKey, ctap.ErrNoCredential: CodeSecurityKey,
		ctap.ErrNoHMACSecret: CodeKeyUnsuitable, ctap.ErrNoUV: CodeSecurityKey, ctap.ErrPINBlocked: CodeSecurityKey,
		ctap.ErrPINAuthBlocked: CodeSecurityKey, ctap.ErrUVBlocked: CodeSecurityKey, ctap.ErrExcluded: CodeKeyEnrolled,
		ctap.ErrDenied: CodeSecurityKey, ctap.ErrTimeout: CodeSecurityKey, ctap.ErrResponse: CodeSecurityKey,
		ctap.ErrUnsupported: CodeUnavailable, CodePINRequired: CodePINRequired,
		fmt.Errorf("%w: virtual device (uhid)", ctap.ErrDevice): CodeSecurityKey, ctap.ErrCommand: CodeSecurityKey,
		ctap.ErrUVEnforced: CodeSecurityKey, ctap.ErrNoUVSeparation: CodeKeyUnsuitable,
		fmt.Errorf("%w: no owner", ctap.ErrBrokerUnavailable): CodeBrokerUnavailable,
		errors.New("something else"):                          CodeUnknown,
	} {
		if got := codeOf(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

// TestVectorsUnlock checks the unlock vectors of spec/test-vectors/prf.json (07 KS-9) against the derivation here.
func TestVectorsUnlock(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", "prf.json"))
	must(t, err)
	var f struct {
		Vectors []struct {
			Name   string            `json:"name"`
			Input  map[string]string `json:"input"`
			Output map[string]string `json:"output"`
			Valid  bool              `json:"valid"`
		} `json:"vectors"`
	}
	must(t, json.Unmarshal(raw, &f))
	hx := func(s string) []byte {
		b, err := hex.DecodeString(s)
		must(t, err)
		return b
	}
	n := 0
	for _, v := range f.Vectors {
		var authority logs.ID
		copy(authority[:], hx(v.Input["authority"]))
		switch v.Input["op"] {
		case "unlock":
			n++
			if got := hex.EncodeToString(unlockSalt(authority)); got != v.Output["salt"] {
				t.Errorf("salt %s", got)
			}
			k := unlockKey(hx(v.Input["prf_out"]), authority)
			if hex.EncodeToString(k) != v.Output["k_unlock"] {
				t.Errorf("K_unlock %x", []byte(k))
			}
			ps, err := crypto.Unwrap(k, "platform-secret", unlockAD(authority, hx(v.Input["credential"])),
				hx(v.Output["wrap"]))
			if err != nil || hex.EncodeToString(ps) != v.Input["platform_secret"] {
				t.Errorf("unwrap: %v", err)
			}
		case "unwrap":
			n++
			k := unlockKey(hx(v.Input["prf_out"]), authority)
			if _, err := crypto.Unwrap(k, "platform-secret", unlockAD(authority, hx(v.Input["credential"])),
				hx(v.Input["wrap"])); err == nil || v.Valid {
				t.Errorf("%s: unwrapped", v.Name)
			}
		}
	}
	if n != 2 {
		t.Fatalf("%d unlock vectors", n)
	}
}

// TestSecurityKeyOwnRP (07 KS-9, RI-2): the unlock credential is created for the account's pinned RP ID, which the
// app got from the pairing handover (HO-5); the record keeps it, and unlocking asks the key for it. A record whose
// RP ID is no valid one never reaches the key.
func TestSecurityKeyOwnRP(t *testing.T) {
	w := newWorld(t)
	w.rpid = "passkey.example.org"
	w.phone.open()
	_, err := w.phone.eng.LoadKeyring(w.ctx, w.phone.d)
	must(t, err)
	x := w.desk()
	x.pair()
	key := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	rec, err := x.app.loadRecord()
	must(t, err)
	if rec.SecurityKey.RPID != w.rpid {
		t.Fatalf("record RP ID %q", rec.SecurityKey.RPID)
	}
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	for _, c := range key.Calls() {
		if c.RPID != "" && c.RPID != w.rpid {
			t.Fatalf("the key was asked for %q", c.RPID)
		}
	}
	must(t, x.b.Lock())
	rec.SecurityKey.RPID = "Not.Valid"
	must(t, x.app.saveRecord(rec))
	n := len(key.Calls())
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeInvalid)
	if len(key.Calls()) != n {
		t.Fatal("the key was asked for an invalid RP ID")
	}
	if storedRPID(rpid.Default) != "" {
		t.Fatal("the default RP ID is stored")
	}
}

// TestSecurityKeyChecks (07 KS-14c 1 and 2): a key that fails the info check, the measurement or the stable output
// is refused and leaves nothing behind; a key that enforces verification passes. The ceremony asks for the PIN once
// and needs four touches. A device holds at most four keys.
func TestSecurityKeyChecks(t *testing.T) {
	_, x := paired(t)
	for name, cfg := range map[string]ctaptest.Config{
		"no pin, no uv":          {},
		"same output without uv": {PIN: "1234", SameOutputWithoutUV: true},
		"unstable output":        {PIN: "1234", UnstableUV: true},
	} {
		x.app.cfg.SecurityKeys = ctaptest.New(cfg).Opener()
		if got := codeOf(x.b.EnrollSecurityKey("1234")); got != CodeKeyUnsuitable {
			t.Errorf("%s: %s", name, got)
		}
	}
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{PIN: "1234", Deny: true}).Opener()
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeSecurityKey)
	if st, _ := x.b.GetSecurityKey(); st.Enrolled {
		t.Fatal("a refused key was enrolled")
	}

	enforcing := ctaptest.New(ctaptest.Config{PIN: "1234", AlwaysUV: true})
	x.app.cfg.SecurityKeys = enforcing.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	touches, pins := 0, 0
	for _, c := range enforcing.Calls() {
		if c.Cmd == 0x01 || c.Cmd == 0x02 && c.Options["up"] {
			touches++
		}
		if c.Cmd == 0x06 && (c.SubCommand == 5 || c.SubCommand == 9) {
			pins++
		}
	}
	// alwaysUv: the measurement is answered from getInfo, so three touches and a token per ceremony step.
	if touches != 3 || pins == 0 {
		t.Fatalf("touches %d, tokens %d", touches, pins)
	}
	separating := ctaptest.New(ctaptest.Config{PIN: "1234"})
	x.app.cfg.SecurityKeys = separating.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	touches = 0
	for _, c := range separating.Calls() {
		if c.Cmd == 0x01 || c.Cmd == 0x02 && c.Options["up"] {
			touches++
		}
	}
	if touches != 4 {
		t.Fatalf("touches %d", touches)
	}
	for range 2 {
		x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
		must(t, x.b.EnrollSecurityKey(""))
	}
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	wantCode(t, x.b.EnrollSecurityKey(""), CodeInvalid)
	if st, _ := x.b.GetSecurityKey(); len(st.Keys) != maxKeys {
		t.Fatalf("%d keys", len(st.Keys))
	}
}

// TestSecurityKeyRecord (07 KS-9): a single key keeps the version 1 record an older app reads; a second key makes
// it version 2 for good, with every entry's check, and the sealed copy of the checks must match it after every
// unlock. A record written before the copy existed gets one.
func TestSecurityKeyRecord(t *testing.T) {
	_, x := paired(t)
	one := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	two := ctaptest.New(ctaptest.Config{PIN: "1234"})
	x.app.cfg.SecurityKeys = one.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	rec, err := x.app.loadRecord()
	must(t, err)
	if rec.V != recordVersion || rec.SecurityKey == nil || rec.SecurityKey.Check != nil || rec.SecurityKeys != nil {
		t.Fatalf("version 1: %+v", rec)
	}
	// An older app enrolled the key: no sealed copy. The unlock starts one with a zero check.
	must(t, os.Remove(filepath.Join(x.dir, fileKeyChecks)))
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if st.Keys[0].AAGUID != strings.Repeat("00", 16) {
		t.Fatalf("legacy check %+v", st.Keys[0])
	}
	if _, err := os.Stat(filepath.Join(x.dir, fileKeyChecks)); err != nil {
		t.Fatal("no sealed copy")
	}
	// The status of a locked app reads the record only.
	must(t, x.b.Lock())
	if st, err := x.b.GetSecurityKey(); err != nil || len(st.Keys) != 1 || st.Keys[0].AAGUID != "" {
		t.Fatalf("locked status %+v %v", st, err)
	}
	must(t, x.b.Unlock())

	x.app.cfg.SecurityKeys = two.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	rec, err = x.app.loadRecord()
	must(t, err)
	if rec.V != recordVersionKeys || rec.SecurityKey != nil || len(rec.SecurityKeys) != 2 ||
		rec.SecurityKeys[0].Check == nil || !bytes.Equal(rec.SecurityKeys[1].Check.AAGUID, bytes.Repeat([]byte{0xaa}, 16)) {
		t.Fatalf("version 2: %+v", rec)
	}
	// Back to one key: the record stays version 2.
	must(t, x.b.RemoveSecurityKey(rec.SecurityKeys[0].id()))
	got, err := x.app.loadRecord()
	must(t, err)
	if got.V != recordVersionKeys || len(got.SecurityKeys) != 1 {
		t.Fatalf("after removal %+v", got)
	}

	// A sealed copy with a check the record lacks (a crash between the two writes): the next unlock drops it.
	x.app.mu.Lock()
	extra := map[logs.Hash]keyCheck{{1}: {AAGUID: make([]byte, aaguidSize)}}
	for h, c := range x.app.s.checks {
		extra[h] = c
	}
	must(t, x.app.s.saveKeyChecks(extra))
	x.app.mu.Unlock()
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if n := len(x.app.s.checks); n != 1 {
		t.Fatalf("%d checks", n)
	}

	// A record edited at rest: a changed check, an entry the copy lacks, a missing copy.
	edited := *got
	edited.SecurityKeys = slices.Clone(got.SecurityKeys)
	edited.SecurityKeys[0].Check = &keyCheck{Passed: true, AAGUID: got.SecurityKeys[0].Check.AAGUID}
	foreign := got.SecurityKeys[0]
	foreign.Credential = []byte("another credential")
	withForeign := *got
	withForeign.SecurityKeys = append(slices.Clone(got.SecurityKeys), foreign)
	copyFile := filepath.Join(x.dir, fileKeyChecks)
	sealed, err := os.ReadFile(copyFile)
	must(t, err)
	for name, r := range map[string]*record{"changed check": &edited, "unknown entry": &withForeign} {
		must(t, x.b.Lock())
		must(t, x.app.saveRecord(r))
		if got := codeOf(x.b.Unlock()); got != CodeUnlockFailed {
			t.Errorf("%s: %s", name, got)
		}
	}
	otherModel := *got
	otherModel.SecurityKeys = slices.Clone(got.SecurityKeys)
	otherModel.SecurityKeys[0].Check = &keyCheck{AAGUID: bytes.Repeat([]byte{0xbb}, aaguidSize)}
	unknownVersion := *got
	unknownVersion.V = 3
	for name, r := range map[string]*record{"other model": &otherModel, "unknown version": &unknownVersion} {
		must(t, x.app.saveRecord(r))
		if got := codeOf(x.b.Unlock()); got != CodeUnlockFailed {
			t.Errorf("%s: %s", name, got)
		}
	}
	must(t, x.app.saveRecord(got))
	// A copy that opens but holds no list, or too many entries.
	must(t, x.b.Unlock())
	x.app.mu.Lock()
	s := x.app.s
	ct, err := crypto.CAEADSeal(s.sk, "client-state", s.keyChecksAD(), []byte{0xa0})
	must(t, err)
	must(t, os.WriteFile(copyFile, ct, 0o600))
	_, _, notList := s.loadKeyChecks()
	many := map[logs.Hash]keyCheck{}
	for i := range maxKeyEntries + 1 {
		many[logs.Hash{byte(i)}] = keyCheck{AAGUID: make([]byte, aaguidSize)}
	}
	must(t, s.saveKeyChecks(many))
	_, _, tooMany := s.loadKeyChecks()
	x.app.mu.Unlock()
	if notList == nil || tooMany == nil {
		t.Fatalf("copy accepted: %v %v", notList, tooMany)
	}
	must(t, x.b.Lock())
	must(t, os.Remove(copyFile))
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	must(t, os.WriteFile(copyFile, []byte("not sealed"), 0o600))
	if err := x.b.Unlock(); err == nil {
		t.Fatal("a broken copy opened")
	}
	must(t, os.WriteFile(copyFile, sealed, 0o600))
	must(t, x.b.Unlock())
}

// TestRemoveKeyStoreCopy (07 KS-11, KS-14b, KS-14d): with a checked key that opens the device, the device may drop
// the key store's copy: the item goes first, then the record switches; then only keys open it, its last key stays,
// and deleting the account needs no key store.
func TestRemoveKeyStoreCopy(t *testing.T) {
	_, x := paired(t)
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if _, err := os.Stat(filepath.Join(x.dir, fileKeyChecks)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a device without keys wrote a copy of the checks: %v", err)
	}
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeInvalid) // no key yet
	key := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	store := x.app.cfg.Store
	x.app.cfg.Store = nil
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeInvalid)
	for _, other := range []keystore.Store{fileKind{store}, laterKind{store}} {
		x.app.cfg.Store = other
		wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeInvalid) // another key store than the device's
	}
	x.app.cfg.Store = store
	unchanged := func(what string) {
		t.Helper()
		rec, err := x.app.loadRecord()
		must(t, err)
		if rec.KeyStore == keyStoreKeys || len(x.store.secrets) == 0 {
			t.Fatalf("%s: switched", what)
		}
	}
	// No key, another key, a busy ceremony, a failing delete, a lock during the touch: nothing changes.
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) { return nil, nil }
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeSecurityKey)
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeKeyNotEnrolled)
	x.app.cfg.SecurityKeys = key.Opener()
	x.app.mu.Lock()
	x.app.keyCancel = func() {}
	x.app.mu.Unlock()
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeKeyBusy)
	wantCode(t, x.b.EnrollSecurityKey(""), CodeKeyBusy)
	x.app.mu.Lock()
	x.app.keyCancel = nil
	x.app.mu.Unlock()
	x.store.deleteErr = keystore.ErrCancelled
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeCancelled)
	x.store.deleteErr = nil
	unchanged("failed delete")
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		x.app.Lock()
		return key.Opener()()
	}
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeLocked)
	unchanged("lock")
	must(t, x.b.Unlock())
	x.app.cfg.SecurityKeys = key.Opener()

	// A wrap that opens to another platform secret (an entry edited at rest): nothing is deleted.
	x.app.mu.Lock()
	orig := x.app.s.rec
	forged := *orig
	e := orig.SecurityKey
	prf, err := ctap.EvaluateLocal(context.Background(), openAll(t, key), ctap.DefaultRP, e.Credential,
		unlockSalt(orig.Authority), &keyPrompt{})
	must(t, err)
	wrap, err := crypto.Wrap(unlockKey(prf, orig.Authority), "platform-secret", unlockAD(orig.Authority, e.Credential),
		make(crypto.Secret, len(x.app.s.ps)))
	must(t, err)
	forged.SecurityKey = &securityKeyRecord{Credential: e.Credential, Wrap: wrap}
	x.app.s.rec = &forged
	x.app.mu.Unlock()
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeUnlockFailed)
	unchanged("forged wrap")
	x.app.mu.Lock()
	x.app.s.rec = orig
	x.app.mu.Unlock()

	must(t, x.b.RemoveKeyStoreCopy(""))
	if st, _ := x.b.GetSecurityKey(); len(st.Keys) == 1 {
		wantCode(t, x.b.RemoveSecurityKey(st.Keys[0].ID), CodeLastKey) // the session has the new record
	}
	rec, err := x.app.loadRecord()
	must(t, err)
	if rec.KeyStore != keyStoreKeys || rec.StoreID != "" || rec.V != recordVersionKeys || len(x.store.secrets) != 0 {
		t.Fatalf("not switched: %+v, %d secrets", rec, len(x.store.secrets))
	}
	must(t, x.b.RemoveKeyStoreCopy("")) // already switched: nothing to do
	if st, _ := x.b.GetSecurityKey(); st.KeyStoreCopy {
		t.Fatal("copy reported")
	}
	must(t, x.b.Lock())
	if err := x.b.Unlock(); err == nil {
		t.Fatal("the key store still unlocks")
	}
	must(t, x.b.UnlockWithSecurityKey(""))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	wantCode(t, x.b.RemoveSecurityKey(st.Keys[0].ID), CodeLastKey)
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	must(t, x.b.RemoveSecurityKey(st.Keys[0].ID))
	// Deleting the account removes no key store item (07 KS-14a).
	x.app.cfg.Store = nil
	must(t, x.app.deleteSecret(context.Background(), rec))
}

// TestUncheckedKey (07 KS-11): a key enrolled before the checks existed keeps unlocking but cannot become the only
// way in; added again it can.
func TestUncheckedKey(t *testing.T) {
	_, x := paired(t)
	key := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	must(t, os.Remove(filepath.Join(x.dir, fileKeyChecks))) // as an older app leaves it
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if !st.Keys[0].Unchecked {
		t.Fatal("not marked")
	}
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeKeyUnchecked)
	// The mark survives the next unlock (it is in the sealed copy).
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeKeyUnchecked)
	must(t, x.b.RemoveSecurityKey(st.Keys[0].ID))
	must(t, x.b.EnrollSecurityKey(""))
	must(t, x.b.RemoveKeyStoreCopy(""))
	if st, _ := x.b.GetSecurityKey(); st.Keys[0].Unchecked || st.KeyStoreCopy {
		t.Fatalf("%+v", st)
	}
}

// TestUnlockRecordChanged: the record changed while the key waited for the touch; the unlock opens nothing.
func TestUnlockRecordChanged(t *testing.T) {
	_, x := paired(t)
	key := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	must(t, x.b.Lock())
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		rec, err := x.app.loadRecord()
		must(t, err)
		rec.Name += " renamed"
		must(t, x.app.saveRecord(rec))
		return key.Opener()()
	}
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeChanged)
	if x.app.LockState() != Locked {
		t.Fatal("unlocked")
	}
	// A record that no longer reads.
	good, err := os.ReadFile(filepath.Join(x.dir, fileDevice))
	must(t, err)
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		must(t, os.WriteFile(filepath.Join(x.dir, fileDevice), []byte{0xff}, 0o600))
		return key.Opener()()
	}
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeChanged)
	must(t, os.WriteFile(filepath.Join(x.dir, fileDevice), good, 0o600))
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.UnlockWithSecurityKey(""))
}

// TestSetKeys (07 KS-9): an authority entry needs version 2 even alone; a version 1 entry keeps no check.
func TestSetKeys(t *testing.T) {
	id := logs.ID{7}
	entry := securityKeyRecord{Credential: []byte("c"), Wrap: []byte("w"), Authority: &id}
	checks := map[logs.Hash]keyCheck{logs.HashOf([]byte("c")): {AAGUID: make([]byte, aaguidSize)}}
	r := record{V: recordVersion}
	r.setKeys([]securityKeyRecord{entry}, checks)
	if r.V != recordVersionKeys || len(r.SecurityKeys) != 1 || r.SecurityKeys[0].Check == nil || !r.validKeys() {
		t.Fatalf("authority entry: %+v", r)
	}
	entry.Authority = nil
	r = record{V: recordVersion}
	r.setKeys([]securityKeyRecord{entry}, checks)
	if r.V != recordVersion || r.SecurityKey == nil || r.SecurityKey.Check != nil || !r.validKeys() {
		t.Fatalf("dedicated entry: %+v", r)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("an entry without a check was written")
		}
	}()
	// A version 1 entry drops a check it came with; no entries keep version 1; version 2 stays.
	entry.Check = &keyCheck{Passed: true, AAGUID: make([]byte, aaguidSize)}
	r = record{V: recordVersion}
	r.setKeys([]securityKeyRecord{entry}, checks)
	if r.SecurityKey == nil || r.SecurityKey.Check != nil {
		t.Fatalf("check kept: %+v", r)
	}
	r = record{V: recordVersion}
	r.setKeys(nil, nil)
	if r.V != recordVersion || r.SecurityKey != nil || r.SecurityKeys != nil {
		t.Fatalf("no entries: %+v", r)
	}
	entry.Authority = &id
	r = record{V: recordVersionKeys}
	r.setKeys([]securityKeyRecord{entry}, checks)
	if r.V != recordVersionKeys || len(r.SecurityKeys) != 1 {
		t.Fatalf("version 2 with an authority entry: %+v", r)
	}
	if dedicated(r.SecurityKeys) != 0 || dedicated(append(r.SecurityKeys, securityKeyRecord{})) != 1 {
		t.Fatal("authority entries counted")
	}
	if c := (keyCheck{AAGUID: []byte{1}}); c.equal(keyCheck{Passed: true, AAGUID: []byte{2}}) || !c.equal(c) {
		t.Fatal("equal")
	}
	if bytes.Equal(challenge(), challenge()) || bytes.Equal(challenge(), make([]byte, 32)) {
		t.Fatal("challenge not random")
	}
	r = record{V: recordVersionKeys}
	r.setKeys([]securityKeyRecord{entry}, nil)
}

// TestValidKeys (07 KS-9, KS-14a): the shapes a record may have.
func TestValidKeys(t *testing.T) {
	check := &keyCheck{AAGUID: make([]byte, aaguidSize)}
	entry := func(c string) securityKeyRecord {
		return securityKeyRecord{Credential: []byte(c), Wrap: []byte("w"), Check: check}
	}
	legacy := &securityKeyRecord{Credential: []byte("c"), Wrap: []byte("w")}
	nine := make([]securityKeyRecord, maxKeyEntries+1)
	for i := range nine {
		nine[i] = entry(fmt.Sprint(i))
	}
	authority := logs.ID{1}
	for name, tc := range map[string]struct {
		r    record
		want bool
	}{
		"v1 none":             {record{V: 1}, true},
		"v1 one":              {record{V: 1, SecurityKey: legacy}, true},
		"v1 with list":        {record{V: 1, SecurityKeys: []securityKeyRecord{entry("a")}}, false},
		"v1 security-key":     {record{V: 1, KeyStore: keyStoreKeys, SecurityKey: legacy}, false},
		"v1 entry with check": {record{V: 1, SecurityKey: &securityKeyRecord{Credential: []byte("c"), Check: check}}, false},
		"v1 entry, authority": {record{V: 1, SecurityKey: &securityKeyRecord{Credential: []byte("c"), Authority: &authority}}, false},
		"v2 two":              {record{V: 2, SecurityKeys: []securityKeyRecord{entry("a"), entry("b")}}, true},
		"v2 none":             {record{V: 2}, true},
		"v2 single field":     {record{V: 2, SecurityKey: legacy}, false},
		"v2 nine":             {record{V: 2, SecurityKeys: nine}, false},
		"v2 store, none":      {record{V: 2, KeyStore: keyStoreKeys}, false},
		"v2 store, store id":  {record{V: 2, KeyStore: keyStoreKeys, StoreID: "x", SecurityKeys: []securityKeyRecord{entry("a")}}, false},
		"v2 store":            {record{V: 2, KeyStore: keyStoreKeys, SecurityKeys: []securityKeyRecord{entry("a")}}, true},
		"v2 no check":         {record{V: 2, SecurityKeys: []securityKeyRecord{*legacy}}, false},
		"v2 short aaguid":     {record{V: 2, SecurityKeys: []securityKeyRecord{{Credential: []byte("c"), Check: &keyCheck{}}}}, false},
		"v2 empty credential": {record{V: 2, SecurityKeys: []securityKeyRecord{entry("")}}, false},
		"v2 duplicate":        {record{V: 2, SecurityKeys: []securityKeyRecord{entry("a"), entry("a")}}, false},
		"v2 eight":            {record{V: 2, SecurityKeys: nine[:maxKeyEntries]}, true},
		"v2 nine, single":     {record{V: 2, SecurityKey: legacy, SecurityKeys: nine}, false},
		"v2 store id, none":   {record{V: 2, KeyStore: keyStoreKeys, StoreID: "x"}, false},
		"v2 short, empty":     {record{V: 2, SecurityKeys: []securityKeyRecord{{Check: &keyCheck{}}}}, false},
		"v1 list, checked":    {record{V: 1, SecurityKeys: nine[:1], SecurityKey: &securityKeyRecord{Credential: []byte("c"), Check: check}}, false},
		"v1 list, store":      {record{V: 1, KeyStore: keyStoreKeys, SecurityKeys: nine[:1]}, false},
		"v1 check, authority": {record{V: 1, SecurityKey: &securityKeyRecord{Credential: []byte("c"), Check: check, Authority: &authority}}, false},
	} {
		if got := tc.r.validKeys(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// fileKind is a key store of another kind than the device's.
type fileKind struct{ keystore.Store }

func (fileKind) Kind() string { return keystore.KindFile }

// laterKind is a key store whose kind sorts after the device's.
type laterKind struct{ keystore.Store }

func (laterKind) Kind() string { return "zz" }

// TestSecurityKeyEdges: the limits, the failed writes and the bookkeeping of the sealed copy (07 KS-9).
func TestSecurityKeyEdges(t *testing.T) {
	_, x := paired(t)
	opened := 0
	counting := func(k *ctaptest.Authenticator) func() ([]ctap.Conn, error) {
		return func() ([]ctap.Conn, error) { opened++; return k.Opener()() }
	}
	copyFile := filepath.Join(x.dir, fileKeyChecks)
	key := ctaptest.New(ctaptest.Config{BuiltInUV: true})

	// Without keys: no unlock with a key, no copy to remove, and no key is asked.
	x.app.cfg.SecurityKeys = counting(key)
	store := x.app.cfg.Store
	x.app.cfg.Store = nil
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeInvalid)
	x.app.cfg.Store = store
	wantCode(t, x.b.RemoveKeyStoreCopy(""), CodeInvalid)
	must(t, x.b.Lock())
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeInvalid)
	must(t, x.b.Unlock())
	if opened != 0 {
		t.Fatalf("a key was asked %d times", opened)
	}

	// A copy that cannot be written stops the enrolment before the record changes.
	must(t, os.MkdirAll(filepath.Join(copyFile, "x"), 0o700))
	if err := x.b.EnrollSecurityKey(""); err == nil {
		t.Fatal("enrolled although the copy could not be written")
	}
	if st, _ := x.b.GetSecurityKey(); st.Enrolled {
		t.Fatal("enrolled without a copy")
	}
	must(t, os.RemoveAll(copyFile))
	// A record that cannot be written: the enrolment fails as well.
	devFile := filepath.Join(x.dir, fileDevice)
	good, err := os.ReadFile(devFile)
	must(t, err)
	must(t, os.Remove(devFile))
	must(t, os.MkdirAll(filepath.Join(devFile, "x"), 0o700))
	if err := x.b.EnrollSecurityKey(""); err == nil {
		t.Fatal("enrolled although the record could not be written")
	}
	must(t, os.RemoveAll(devFile))
	must(t, os.WriteFile(devFile, good, 0o600))

	// Every assertion of the enrolment can fail; the device stays without the key.
	for n := 1; ; n++ {
		calls := 0
		k := ctaptest.New(ctaptest.Config{BuiltInUV: true, Tamper: func(cmd byte, resp []byte) []byte {
			if cmd == 0x02 {
				if calls++; calls == n {
					return []byte{0x27} // operation denied
				}
			}
			return resp
		}})
		x.app.cfg.SecurityKeys = k.Opener()
		if err := x.b.EnrollSecurityKey(""); err == nil {
			if n < 4 {
				t.Fatalf("only %d assertions", n-1)
			}
			break
		}
		if st, _ := x.b.GetSecurityKey(); st.Enrolled {
			t.Fatalf("assertion %d failed, but the key was enrolled", n)
		}
	}

	// A second key; removing the later one by its id keeps the first, and its check leaves the copy.
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	last := max(st.Keys[0].ID, st.Keys[1].ID) // the greater id: a removal that matched by order would miss it
	must(t, x.b.RemoveSecurityKey(last))
	st, err = x.b.GetSecurityKey()
	must(t, err)
	if len(st.Keys) != 1 || st.Keys[0].ID == last {
		t.Fatalf("removed the wrong key: %+v", st.Keys)
	}
	x.app.mu.Lock()
	checks, _, err := x.app.s.loadKeyChecks()
	x.app.mu.Unlock()
	must(t, err)
	if len(checks) != 1 {
		t.Fatalf("%d checks in the copy", len(checks))
	}
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	st, err = x.b.GetSecurityKey()
	must(t, err)
	// A copy that cannot be pruned after the record changed: the removal reports it.
	sealedCopy, err := os.ReadFile(copyFile)
	must(t, err)
	must(t, os.Remove(copyFile))
	must(t, os.MkdirAll(filepath.Join(copyFile, "x"), 0o700))
	if err := x.b.RemoveSecurityKey(st.Keys[1].ID); err == nil {
		t.Fatal("the failed pruning was not reported")
	}
	must(t, os.RemoveAll(copyFile))
	must(t, os.WriteFile(copyFile, sealedCopy, 0o600))
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	// The second entry goes by its id, whether it sorts before or after the first (ids are random).
	for orders := map[bool]bool{}; len(orders) < 2; {
		st, err = x.b.GetSecurityKey()
		must(t, err)
		first, second := st.Keys[0].ID, st.Keys[1].ID
		orders[second < first] = true
		must(t, x.b.RemoveSecurityKey(second))
		if st, _ = x.b.GetSecurityKey(); len(st.Keys) != 1 || st.Keys[0].ID != first {
			t.Fatalf("removed the wrong key: %+v", st.Keys)
		}
		x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
		must(t, x.b.EnrollSecurityKey(""))
	}
	st, err = x.b.GetSecurityKey()
	must(t, err)
	x.app.mu.Lock()
	x.app.s.rec.SecurityKeys = append(slices.Clone(x.app.s.rec.SecurityKeys), x.app.s.rec.SecurityKeys...)
	sk := x.app.s.rec.SecurityKeys
	for i := range 3 {
		e := sk[0]
		e.Credential = []byte{byte(i)}
		sk = append(sk, e)
	}
	x.app.s.rec.SecurityKeys = sk // five dedicated entries
	x.app.mu.Unlock()
	opened = 0
	x.app.cfg.SecurityKeys = counting(key)
	wantCode(t, x.b.EnrollSecurityKey(""), CodeInvalid)
	if opened != 0 {
		t.Fatal("a key was asked beyond the limit")
	}
	must(t, x.b.Lock())

	// The status of a locked app shows an authority entry.
	rec, err := x.app.loadRecord()
	must(t, err)
	withAuthority := *rec
	withAuthority.SecurityKeys = slices.Clone(rec.SecurityKeys)
	withAuthority.SecurityKeys[0].Authority = &logs.ID{1}
	must(t, x.app.saveRecord(&withAuthority))
	if st, err := x.b.GetSecurityKey(); err != nil || !st.Keys[0].Authority || st.Keys[1].Authority {
		t.Fatalf("%+v %v", st, err)
	}
	must(t, x.app.saveRecord(rec))
	// A record with broken key fields does not load.
	broken := *rec
	broken.SecurityKeys = slices.Clone(rec.SecurityKeys)
	broken.SecurityKeys[0].Check = nil
	must(t, x.app.saveRecord(&broken))
	if _, err := x.app.loadRecord(); err == nil {
		t.Fatal("a record without a check loaded")
	}
	must(t, x.app.saveRecord(rec))

	// A copy that cannot be read, or sealed for another account, stops the unlock.
	sealed, err := os.ReadFile(copyFile)
	must(t, err)
	must(t, os.Remove(copyFile))
	must(t, os.MkdirAll(filepath.Join(copyFile, "x"), 0o700))
	if err := x.b.Unlock(); err == nil {
		t.Fatal("unlocked with an unreadable copy")
	}
	must(t, os.RemoveAll(copyFile))
	must(t, os.WriteFile(copyFile, sealed, 0o600))
	must(t, x.b.Unlock())
	x.app.mu.Lock()
	s := x.app.s
	authority := s.rec.Authority
	s.rec.Authority = logs.ID{9}
	_, _, foreign := s.loadKeyChecks()
	s.rec.Authority = authority
	eight := map[logs.Hash]keyCheck{}
	for i := range maxKeyEntries {
		eight[logs.Hash{byte(i)}] = keyCheck{AAGUID: make([]byte, aaguidSize)}
	}
	must(t, s.saveKeyChecks(eight))
	_, _, full := s.loadKeyChecks()
	must(t, s.saveKeyChecks(s.checks))
	x.app.mu.Unlock()
	if foreign == nil || full != nil {
		t.Fatalf("copy of another account: %v, eight entries: %v", foreign, full)
	}

	// A clean unlock does not rewrite the copy; a stale check is dropped.
	must(t, x.b.Lock())
	before, err := os.ReadFile(copyFile)
	must(t, err)
	must(t, x.b.Unlock())
	if after, _ := os.ReadFile(copyFile); !bytes.Equal(before, after) {
		t.Fatal("copy rewritten")
	}
	// A copy that cannot be pruned at the unlock stops it.
	x.app.mu.Lock()
	stale := maps.Clone(x.app.s.checks)
	stale[logs.Hash{0xee}] = keyCheck{AAGUID: make([]byte, aaguidSize)}
	must(t, x.app.s.saveKeyChecks(stale))
	x.app.mu.Unlock()
	must(t, x.b.Lock())
	must(t, os.Chmod(x.dir, 0o500))
	if err := x.b.Unlock(); err == nil {
		t.Fatal("unlocked without pruning")
	}
	must(t, os.Chmod(x.dir, 0o700))
	must(t, x.b.Unlock())
	if len(x.app.s.checks) != 2 {
		t.Fatalf("%d checks", len(x.app.s.checks))
	}
}

// TestKeyChecksLegacy (07 KS-9): a version 1 record whose entry the copy lacks, while the copy holds as many other
// checks, gets the entry's zero check written; a device without keys drops stale checks.
func TestKeyChecksLegacy(t *testing.T) {
	_, x := paired(t)
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	x.app.mu.Lock()
	must(t, x.app.s.saveKeyChecks(map[logs.Hash]keyCheck{{0xee}: {AAGUID: make([]byte, aaguidSize)}}))
	x.app.mu.Unlock()
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	x.app.mu.Lock()
	checks, _, err := x.app.s.loadKeyChecks()
	unchecked := len(x.app.s.unchecked)
	x.app.mu.Unlock()
	must(t, err)
	if _, stale := checks[logs.Hash{0xee}]; stale || len(checks) != 1 || unchecked != 1 {
		t.Fatalf("copy %v, %d unchecked", checks, unchecked)
	}
	st, err := x.b.GetSecurityKey()
	must(t, err)
	must(t, x.b.RemoveSecurityKey(st.Keys[0].ID))
	x.app.mu.Lock()
	must(t, x.app.s.saveKeyChecks(map[logs.Hash]keyCheck{{0xee}: {AAGUID: make([]byte, aaguidSize)}}))
	x.app.mu.Unlock()
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	x.app.mu.Lock()
	checks, _, err = x.app.s.loadKeyChecks()
	x.app.mu.Unlock()
	must(t, err)
	if len(checks) != 0 {
		t.Fatalf("stale checks kept: %v", checks)
	}
}

// TestSecurityKeyAttestation (05 SK-4a, 07 KS-14c 3): a key whose full attestation chains to a root of the list
// passes check 3 and shows its model; a key with self attestation is enrolled with passed false and no model.
func TestSecurityKeyAttestation(t *testing.T) {
	_, x := paired(t)
	leafKey, chain, list := testAttestation(t, x.app.cfg.Clock.Now())
	x.app.cfg.Attestation = list
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true, AttestationKey: leafKey,
		AttestationChain: chain}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{BuiltInUV: true}).Opener()
	must(t, x.b.EnrollSecurityKey(""))
	st, err := x.b.GetSecurityKey()
	must(t, err)
	if st.Keys[0].Model != "Test Key" || st.Keys[1].Model != "" {
		t.Fatalf("models %q %q", st.Keys[0].Model, st.Keys[1].Model)
	}
	rec, err := x.app.loadRecord()
	must(t, err)
	if !rec.SecurityKeys[0].Check.Passed || rec.SecurityKeys[1].Check.Passed {
		t.Fatalf("checks %+v %+v", rec.SecurityKeys[0].Check, rec.SecurityKeys[1].Check)
	}
	// The model stays after a relock (it comes from the sealed copy and the list).
	must(t, x.b.Lock())
	if st, _ := x.b.GetSecurityKey(); st.Keys[0].Model != "" {
		t.Fatal("model shown while locked")
	}
	must(t, x.b.Unlock())
	if st, _ := x.b.GetSecurityKey(); st.Keys[0].Model != "Test Key" {
		t.Fatalf("model after the unlock %q", st.Keys[0].Model)
	}
}

// testAttestation makes a root, a leaf for the AAGUID of ctaptest (0xaa…) and a list with the root for that AAGUID,
// valid around now (the app's clock).
func testAttestation(t *testing.T, now time.Time) (*ecdsa.PrivateKey, [][]byte, *attestation.List) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Attestation Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	must(t, err)
	root, err := x509.ParseCertificate(rootDER)
	must(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	aaguid, err := asn1.Marshal(bytes.Repeat([]byte{0xaa}, 16))
	must(t, err)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject:   pkix.Name{CommonName: "Test Key", OrganizationalUnit: []string{"Authenticator Attestation"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}, Value: aaguid}}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	must(t, err)
	h := sha256.Sum256(rootDER)
	id := hex.EncodeToString(h[:])
	doc, err := json.Marshal(map[string]any{"version": 1,
		"sources": []map[string]string{{"url": "https://example.org/roots", "sha256": id}},
		"roots":   map[string]string{id: base64.StdEncoding.EncodeToString(rootDER)},
		"entries": []map[string]any{{"aaguid": strings.Repeat("aa", 16), "model": "Test Key", "roots": []string{id}}}})
	must(t, err)
	list, err := attestation.Parse(doc)
	must(t, err)
	return leafKey, [][]byte{leafDER}, list
}

// TestAttestationDefault: without a list New takes the one compiled into the binary; a given list stays.
func TestAttestationDefault(t *testing.T) {
	if New(Config{}).cfg.Attestation != attestation.Embedded() {
		t.Fatal("no default list")
	}
	_, _, list := testAttestation(t, time.Now())
	if New(Config{Attestation: list}).cfg.Attestation != list {
		t.Fatal("the given list was replaced")
	}
}
