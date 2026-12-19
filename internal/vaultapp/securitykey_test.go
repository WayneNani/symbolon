package vaultapp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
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
	// Enrolling again replaces the key; the old key no longer unlocks.
	second := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	x.app.cfg.SecurityKeys = second.Opener()
	must(t, x.b.EnrollSecurityKey(""))
	must(t, x.b.Lock())
	x.app.cfg.SecurityKeys = key.Opener()
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeSecurityKey)
	x.app.cfg.SecurityKeys = second.Opener()
	must(t, x.b.UnlockWithSecurityKey(""))

	must(t, x.b.RemoveSecurityKey())
	if st, _ := x.b.GetSecurityKey(); st.Enrolled {
		t.Fatal("still enrolled")
	}
	must(t, x.b.Lock())
	wantCode(t, x.b.UnlockWithSecurityKey(""), CodeInvalid)
	wantCode(t, x.b.EnrollSecurityKey(""), CodeLocked)
	wantCode(t, x.b.RemoveSecurityKey(), CodeLocked)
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
	wantCode(t, x.b.EnrollSecurityKey("1234"), CodeSecurityKey)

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

	// The store refuses the write (a read-only directory).
	must(t, os.Chmod(x.dir, 0o500))
	if err := x.b.EnrollSecurityKey("1234"); err == nil {
		t.Fatal("enrolment written into a read-only directory")
	}
	if err := x.b.RemoveSecurityKey(); err == nil {
		t.Fatal("removal written into a read-only directory")
	}
	must(t, os.Chmod(x.dir, 0o700))
	if st, _ := x.b.GetSecurityKey(); !st.Enrolled {
		t.Fatal("the failed writes changed the enrolment")
	}

	must(t, x.b.Lock())
	x.app.cfg.SecurityKeys = none
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeSecurityKey)
	x.app.cfg.SecurityKeys = other.Opener()
	wantCode(t, x.b.UnlockWithSecurityKey("1234"), CodeSecurityKey) // another key does not hold the credential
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
		ctap.ErrNoHMACSecret: CodeSecurityKey, ctap.ErrNoUV: CodeSecurityKey, ctap.ErrPINBlocked: CodeSecurityKey,
		ctap.ErrPINAuthBlocked: CodeSecurityKey, ctap.ErrUVBlocked: CodeSecurityKey, ctap.ErrExcluded: CodeSecurityKey,
		ctap.ErrDenied: CodeSecurityKey, ctap.ErrTimeout: CodeSecurityKey, ctap.ErrResponse: CodeSecurityKey,
		ctap.ErrUnsupported: CodeUnavailable, CodePINRequired: CodePINRequired,
		fmt.Errorf("%w: virtual device (uhid)", ctap.ErrDevice): CodeSecurityKey, ctap.ErrCommand: CodeSecurityKey,
		ctap.ErrUVEnforced: CodeSecurityKey, ctap.ErrNoUVSeparation: CodeSecurityKey,
		fmt.Errorf("%w: no owner", ctap.ErrBrokerUnavailable): CodeSecurityKey,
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
