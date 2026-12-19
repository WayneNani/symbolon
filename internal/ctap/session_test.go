package ctap_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

var enc, _ = cbor.CTAP2EncOptions().EncMode()

// edit returns a Tamper that rewrites the response map of command cmd when match accepts it.
func edit(cmd byte, match func(m map[int]any) bool, change func(m map[int]any)) func(byte, []byte) []byte {
	return func(c byte, resp []byte) []byte {
		if c != cmd || len(resp) < 2 || resp[0] != 0 {
			return resp
		}
		var m map[int]any
		if err := cbor.Unmarshal(resp[1:], &m); err != nil {
			return resp
		}
		if !match(m) {
			return resp
		}
		change(m)
		b, _ := enc.Marshal(m)
		return append([]byte{0}, b...)
	}
}

func always(map[int]any) bool { return true }

// nth applies change to the n-th successful response of command cmd only (the assertion after a probe).
func nth(cmd byte, n int, change func(m map[int]any)) func(byte, []byte) []byte {
	seen := 0
	return edit(cmd, func(map[int]any) bool { seen++; return seen == n }, change)
}

// failing returns a Tamper that answers status s instead of the responses of command cmd that match.
func failing(cmd byte, match func(m map[int]any) bool, s byte) func(byte, []byte) []byte {
	return func(c byte, resp []byte) []byte {
		var m map[int]any
		if c != cmd || len(resp) < 2 || cbor.Unmarshal(resp[1:], &m) != nil || !match(m) {
			return resp
		}
		return []byte{s}
	}
}

func has(k int) func(map[int]any) bool {
	return func(m map[int]any) bool { _, ok := m[k]; return ok }
}

// replace returns a Tamper that replaces the whole response of command cmd.
func replace(cmd byte, out []byte) func(byte, []byte) []byte {
	return func(c byte, resp []byte) []byte {
		if c == cmd {
			return out
		}
		return resp
	}
}

// enroll registers a credential with the right PIN.
func enroll(t *testing.T, key *ctaptest.Authenticator) (*ctap.Registration, []byte) {
	t.Helper()
	auths := open(t, key)
	salt := crypto.PRFSalt([]byte("x"))
	r, _ := register(t, auths, &prompt{pins: []string{"1234"}}, salt[:])
	return r, salt[:]
}

// TestRegistrationFaults: a key that answers outside the rules of SK-3 or refuses is never trusted.
func TestRegistrationFaults(t *testing.T) {
	ctx := context.Background()
	salt := crypto.PRFSalt([]byte("x"))
	co := func(t *testing.T) *ctap.CreationOptions { return mustCreation(t, creationJSON(seq(1))) }
	for _, c := range []struct {
		name string
		cfg  ctaptest.Config
		pins []string
		want error
	}{
		{"other rp id hash", ctaptest.Config{PIN: "1234", WrongRPIDHash: true}, []string{"1234"}, ctap.ErrResponse},
		{"no uv flag", ctaptest.Config{PIN: "1234", NoUVFlag: true}, []string{"1234"}, ctap.ErrResponse},
		{"no up flag", ctaptest.Config{PIN: "1234", NoUPFlag: true}, []string{"1234"}, ctap.ErrResponse},
		{"user denies", ctaptest.Config{PIN: "1234", Deny: true}, []string{"1234"}, ctap.ErrDenied},
		{"no hmac-secret", ctaptest.Config{PIN: "1234", NoHMACSecret: true}, nil, ctap.ErrNoHMACSecret},
		{"no pin, no uv", ctaptest.Config{}, nil, ctap.ErrNoUV},
		{"built-in uv fails", ctaptest.Config{BuiltInUV: true, UVFails: true}, nil, ctap.StatusError(0x3f)},
		{"no hmac output", ctaptest.Config{PIN: "1234", NoHMACOutput: true}, []string{"1234"}, ctap.ErrNoHMACSecret},
		{"hmac-secret not created", ctaptest.Config{PIN: "1234", Tamper: func(c byte, resp []byte) []byte {
			if c != 0x01 {
				return resp
			}
			return bytes.Replace(resp, []byte("hmac-secret\xf5"), []byte("hmac-secret\xf4"), 1)
		}}, []string{"1234"}, ctap.ErrNoHMACSecret},
		{"registration without AT", ctaptest.Config{PIN: "1234", Tamper: edit(0x01, always, func(m map[int]any) {
			ad := m[2].([]byte)
			m[2] = append(append(append([]byte{}, ad[:32]...), 0x05), ad[33:37]...)
		})}, []string{"1234"}, ctap.ErrResponse},
		{"malformed authenticator data", ctaptest.Config{PIN: "1234", Tamper: edit(0x01, always,
			func(m map[int]any) { m[2] = []byte{1} })}, []string{"1234"}, ctap.ErrResponse},
		{"malformed CBOR", ctaptest.Config{PIN: "1234", Tamper: replace(0x01, []byte{0, 0xff})}, []string{"1234"},
			ctap.ErrResponse},
		{"empty response", ctaptest.Config{PIN: "1234", Tamper: replace(0x01, nil)}, []string{"1234"},
			ctap.ErrResponse},
		{"pin not set during the command", ctaptest.Config{PIN: "1234", Tamper: replace(0x01, []byte{0x35})},
			[]string{"1234"}, ctap.ErrNoUV},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := ctaptest.New(c.cfg)
			_, _, err := ctap.Enroll(ctx, open(t, key), ctap.DefaultRP, co(t), salt[:], &prompt{pins: c.pins})
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
	if _, _, err := ctap.Enroll(ctx, nil, ctap.DefaultRP, co(t), salt[:], &prompt{}); !errors.Is(err, ctap.ErrNoDevice) {
		t.Fatalf("no key: %v", err)
	}
}

// TestPINFaults (SK-6): wrong PINs ask again until the key blocks; the user can abort; malformed answers of the
// PIN protocol are refused.
func TestPINFaults(t *testing.T) {
	ctx := context.Background()
	salt := crypto.PRFSalt([]byte("x"))
	co := mustCreation(t, creationJSON(seq(1)))
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	p := &prompt{pins: []string{"0000", "1111", "2222"}}
	if _, _, err := ctap.Enroll(ctx, open(t, key), ctap.DefaultRP, co, salt[:], p); !errors.Is(err, ctap.ErrPINAuthBlocked) {
		t.Fatalf("three wrong PINs: %v", err)
	}
	if len(p.asked) != 3 || p.asked[0] != 8 || p.asked[1] != 7 || p.asked[2] != 6 {
		t.Fatalf("retries shown %v", p.asked)
	}
	blocked := ctaptest.New(ctaptest.Config{PIN: "1234"})
	for range 2 {
		_, _, _ = ctap.Enroll(ctx, open(t, blocked), ctap.DefaultRP, co, salt[:], &prompt{pins: []string{"0000", "0000", "0000"}})
		blocked.Replug()
	}
	_, _, err := ctap.Enroll(ctx, open(t, blocked), ctap.DefaultRP, co, salt[:], &prompt{pins: []string{"0000", "0000"}})
	if !errors.Is(err, ctap.ErrPINBlocked) {
		t.Fatalf("eight wrong PINs: %v", err)
	}
	if _, _, err := ctap.Enroll(ctx, open(t, blocked), ctap.DefaultRP, co, salt[:], &prompt{pins: []string{"1234"}}); !errors.Is(err,
		ctap.ErrPINBlocked) {
		t.Fatalf("blocked key: %v", err)
	}
	abort := errors.New("aborted")
	if _, _, err := ctap.Enroll(ctx, open(t, ctaptest.New(ctaptest.Config{PIN: "1234"})), ctap.DefaultRP, co, salt[:],
		&prompt{err: abort}); !errors.Is(err, abort) {
		t.Fatalf("aborted prompt: %v", err)
	}
	if _, _, err := ctap.Enroll(ctx, open(t, ctaptest.New(ctaptest.Config{PIN: "1234"})), ctap.DefaultRP, co, salt[:],
		&prompt{pins: []string{"12"}}); !errors.Is(err, ctap.ErrPINPolicy) {
		t.Fatalf("short PIN: %v", err)
	}
	// A key that always says "wrong PIN" stops after maxPINAttempts prompts.
	liar := ctaptest.New(ctaptest.Config{PIN: "1234", Tamper: func(c byte, resp []byte) []byte {
		if c == 0x06 && len(resp) > 1 && bytes.Contains(resp, []byte{0x02}) {
			var m map[int]any
			if cbor.Unmarshal(resp[1:], &m) == nil {
				if _, tok := m[2]; tok {
					return []byte{0x31}
				}
			}
		}
		return resp
	}})
	many := &prompt{}
	for range 9 {
		many.pins = append(many.pins, "1234")
	}
	if _, _, err := ctap.Enroll(ctx, open(t, liar), ctap.DefaultRP, co, salt[:], many); !errors.Is(err, ctap.StatusError(0x31)) {
		t.Fatalf("endless wrong PIN: %v", err)
	}
	if len(many.asked) != 8 {
		t.Fatalf("asked %d times", len(many.asked))
	}
	isToken, isKA, isRetries := has(2), has(1), has(3)
	short := ctaptest.New(ctaptest.Config{PIN: "1234", TokenSize: 48})
	if _, _, err := ctap.Enroll(ctx, open(t, short), ctap.DefaultRP, co, salt[:], &prompt{pins: []string{"1234"}}); !errors.Is(err,
		ctap.ErrResponse) {
		t.Fatalf("token of 48 bytes: %v", err)
	}
	for _, c := range []struct {
		name   string
		tamper func(byte, []byte) []byte
		want   error
	}{
		{"token not decryptable", edit(0x06, isToken, func(m map[int]any) { m[2] = []byte{1, 2, 3} }),
			ctap.ErrResponse},
		{"token missing", edit(0x06, isToken, func(m map[int]any) { m[2] = nil }), ctap.ErrResponse},
		{"key agreement refused", failing(0x06, isKA, 0x01), ctap.StatusError(0x01)},
		{"no key agreement", edit(0x06, isKA, func(m map[int]any) { delete(m, 1); m[3] = 8 }), ctap.ErrResponse},
		{"key agreement of another type", edit(0x06, isKA, func(m map[int]any) {
			m[1].(map[any]any)[uint64(1)] = 1
		}), ctap.ErrResponse},
		{"key agreement on another curve", edit(0x06, isKA, func(m map[int]any) {
			m[1].(map[any]any)[int64(-1)] = 2
		}), ctap.ErrResponse},
		{"key agreement off the curve", edit(0x06, isKA, func(m map[int]any) {
			m[1].(map[any]any)[int64(-3)] = make([]byte, 32)
		}), ctap.ErrResponse},
		{"retries unknown", edit(0x06, isRetries, func(m map[int]any) { delete(m, 3) }), nil},
		{"retries fail", func(c byte, resp []byte) []byte {
			if c == 0x06 && bytes.Equal(resp[:2], []byte{0, 0xa1}) && resp[2] == 0x03 {
				return []byte{0x01}
			}
			return resp
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := ctaptest.New(ctaptest.Config{PIN: "1234", Tamper: c.tamper})
			_, _, err := ctap.Enroll(ctx, open(t, key), ctap.DefaultRP, co, salt[:], &prompt{pins: []string{"1234", "1234"}})
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
}

// TestAssertionFaults: an assertion from a key that answers outside the rules is refused.
func TestAssertionFaults(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		cfg  ctaptest.Config
		want error
	}{
		{"other rp id hash", ctaptest.Config{WrongRPIDHash: true}, ctap.ErrResponse},
		{"no uv flag", ctaptest.Config{NoUVFlag: true}, ctap.ErrResponse},
		{"no hmac output", ctaptest.Config{NoHMACOutput: true}, ctap.ErrNoHMACSecret},
		{"user denies", ctaptest.Config{Deny: true}, ctap.ErrDenied},
		{"another credential", ctaptest.Config{Tamper: nth(0x02, 2, func(m map[int]any) {
			m[1] = map[string]any{"id": []byte("other"), "type": "public-key"}
		})}, ctap.ErrResponse},
		{"no credential (allowed)", ctaptest.Config{Tamper: nth(0x02, 2, func(m map[int]any) { delete(m, 1) })}, nil},
		{"user handle", ctaptest.Config{Tamper: nth(0x02, 2, func(m map[int]any) {
			m[4] = map[string]any{"id": []byte("user")}
		})}, nil},
		{"key agreement refused", ctaptest.Config{Tamper: failing(0x06, has(1), 0x01)}, ctap.StatusError(0x01)},
		{"no user verification", ctaptest.Config{PIN: "-"}, ctap.ErrNoUV},
		{"key agreement refused (built-in uv)", ctaptest.Config{BuiltInUV: true, Tamper: failing(0x06, has(1), 0x01)},
			ctap.StatusError(0x01)},
		{"no signature", ctaptest.Config{Tamper: edit(0x02, has(3), func(m map[int]any) { delete(m, 3) })},
			ctap.ErrResponse},
		{"malformed authenticator data", ctaptest.Config{Tamper: edit(0x02, has(3),
			func(m map[int]any) { m[2] = []byte{0} })}, ctap.ErrResponse},
		{"output not decryptable", ctaptest.Config{Tamper: edit(0x02, has(3), func(m map[int]any) {
			ad := m[2].([]byte)
			m[2] = append(append([]byte{}, ad[:37]...), mustEnc(map[string][]byte{"hmac-secret": {1}})...)
		})}, ctap.ErrResponse},
		{"output of the wrong size", ctaptest.Config{Tamper: edit(0x02, has(3), func(m map[int]any) {
			ad := m[2].([]byte)
			m[2] = append(append([]byte{}, ad[:37]...), mustEnc(map[string][]byte{"hmac-secret": make([]byte, 64)})...)
		})}, ctap.ErrResponse},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := ctaptest.New(ctaptest.Config{PIN: "1234"})
			r, salt := enroll(t, key)
			cfg := c.cfg
			if cfg.PIN == "" {
				cfg.PIN = "1234"
			}
			key.SetConfig(cfg)
			if cfg.PIN == "-" {
				key.ClearPIN()
			}
			_, err := ctap.SignIn(ctx, open(t, key), ctap.DefaultRP, seq(9), map[string][]byte{string(r.CredentialID): salt},
				&prompt{pins: []string{"1234"}})
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
	// Without a salt there is no PRF output and no hmac-secret extension.
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	r, _ := enroll(t, key)
	s := ctap.NewSession(open(t, key)[0], ctap.DefaultRP, &prompt{pins: []string{"1234"}})
	defer s.Close()
	a, err := s.Assert(ctx, seq(9), r.CredentialID, nil)
	if err != nil || a.PRF != nil {
		t.Fatalf("plain assertion: %v", err)
	}
	if _, err := s.Assert(ctx, seq(9), r.CredentialID, []byte{1}); !errors.Is(err, ctap.ErrOptions) {
		t.Fatalf("short salt: %v", err)
	}
	key.SetConfig(ctaptest.Config{PIN: "1234", NoHMACSecret: true})
	s2 := ctap.NewSession(open(t, key)[0], ctap.DefaultRP, &prompt{pins: []string{"1234"}})
	defer s2.Close()
	if _, err := s2.Assert(ctx, seq(9), r.CredentialID, make([]byte, 32)); !errors.Is(err, ctap.ErrNoHMACSecret) {
		t.Fatalf("key without hmac-secret: %v", err)
	}
}

func mustEnc(v any) []byte {
	b, err := enc.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// TestFind (SK-7 step 3): probes run without user presence or verification, in chunks of the key's list limit; a
// key without any of the credentials is skipped.
func TestFind(t *testing.T) {
	ctx := context.Background()
	key := ctaptest.New(ctaptest.Config{PIN: "1234", MaxCredentialCount: 2})
	r, _ := enroll(t, key)
	auths := open(t, key)
	ids := [][]byte{[]byte("a"), []byte("b"), []byte("c"), r.CredentialID, []byte("e")}
	id, err := auths[0].Find(ctx, ctap.DefaultRP, ids)
	if err != nil || !bytes.Equal(id, r.CredentialID) {
		t.Fatalf("find: %v", err)
	}
	probes := 0
	for _, c := range key.Calls() {
		if c.Cmd == 0x02 && c.Options["up"] == false {
			probes++
			if c.PinUvParam || c.HMACSecret || c.Allow > 2 {
				t.Fatalf("probe %+v", c)
			}
		}
	}
	if probes != 2 {
		t.Fatalf("%d probes", probes)
	}
	if _, err := auths[0].Find(ctx, ctap.DefaultRP, [][]byte{[]byte("x")}); !errors.Is(err, ctap.ErrNoCredential) {
		t.Fatalf("unknown: %v", err)
	}
	// A probe answer without a credential is accepted only for a list of one.
	key.SetConfig(ctaptest.Config{PIN: "1234", Tamper: edit(0x02, has(3), func(m map[int]any) { delete(m, 1) })})
	if id, err := auths[0].Find(ctx, ctap.DefaultRP, [][]byte{r.CredentialID}); err != nil || !bytes.Equal(id, r.CredentialID) {
		t.Fatalf("single: %v", err)
	}
	if _, err := auths[0].Find(ctx, ctap.DefaultRP, [][]byte{r.CredentialID, []byte("x")}); !errors.Is(err, ctap.ErrResponse) {
		t.Fatalf("two without credential: %v", err)
	}
	key.SetConfig(ctaptest.Config{PIN: "1234", Tamper: edit(0x02, has(3), func(m map[int]any) {
		m[1] = map[string]any{"id": []byte("not asked"), "type": "public-key"}
	})})
	if _, err := auths[0].Find(ctx, ctap.DefaultRP, [][]byte{r.CredentialID}); !errors.Is(err, ctap.ErrResponse) {
		t.Fatalf("unasked credential: %v", err)
	}
	key.SetConfig(ctaptest.Config{PIN: "1234", Tamper: replace(0x02, []byte{0x27})})
	if _, err := auths[0].Find(ctx, ctap.DefaultRP, [][]byte{r.CredentialID}); !errors.Is(err, ctap.ErrDenied) {
		t.Fatalf("probe error: %v", err)
	}
	if _, err := ctap.SignIn(ctx, auths, ctap.DefaultRP, seq(1), map[string][]byte{string(r.CredentialID): nil},
		&prompt{}); !errors.Is(err, ctap.ErrDenied) {
		t.Fatalf("sign-in with a failing probe: %v", err)
	}
	if _, err := auths[0].Find(ctx, ctap.DefaultRP, nil); !errors.Is(err, ctap.ErrNoCredential) {
		t.Fatalf("empty list: %v", err)
	}
}

// TestOpen: channels and authenticatorGetInfo; devices that are not CTAP2 authenticators are skipped.
func TestOpen(t *testing.T) {
	ctx := context.Background()
	u2f := ctaptest.New(ctaptest.Config{Versions: []string{"U2F_V2"}})
	if _, err := ctap.Open(ctx, u2f.Conn()); !errors.Is(err, ctap.ErrResponse) {
		t.Fatalf("U2F only: %v", err)
	}
	broken := ctaptest.New(ctaptest.Config{Tamper: replace(0x04, []byte{0x01})})
	stray := ctaptest.New(ctaptest.Config{StrayInit: true, PIN: "1234"})
	conns := []ctap.Conn{u2f.Conn(), broken.Conn(), stray.Conn()}
	auths, err := ctap.OpenAll(ctx, func() ([]ctap.Conn, error) { return conns, nil })
	if err != nil || len(auths) != 1 {
		t.Fatalf("open all: %d %v", len(auths), err)
	}
	if !conns[0].(*ctaptest.Conn).Closed() || !conns[1].(*ctaptest.Conn).Closed() {
		t.Fatal("skipped devices not closed")
	}
	info := auths[0].Info()
	if !info.PINSet() || info.BuiltInUV() || !info.HMACSecret() {
		t.Fatalf("info %+v", info)
	}
	ctap.CloseAll(auths)
	if !conns[2].(*ctaptest.Conn).Closed() {
		t.Fatal("CloseAll")
	}
	if _, err := ctap.OpenAll(ctx, func() ([]ctap.Conn, error) { return nil, nil }); !errors.Is(err, ctap.ErrNoDevice) {
		t.Fatalf("none: %v", err)
	}
	if _, err := ctap.Open(ctx, failingConn{}); err == nil {
		t.Fatal("a device that cannot be written")
	}
	gone := errors.New("no hidraw")
	if _, err := ctap.OpenAll(ctx, func() ([]ctap.Conn, error) { return nil, gone }); !errors.Is(err, gone) {
		t.Fatalf("opener error: %v", err)
	}
	bad := ctaptest.New(ctaptest.Config{Tamper: replace(0x04, []byte{0, 0x01})})
	if _, err := ctap.Open(ctx, bad.Conn()); !errors.Is(err, ctap.ErrResponse) {
		t.Fatalf("malformed info: %v", err)
	}
}

// TestCancel: a cancelled context during the touch ends the ceremony and cancels the key's wait.
func TestCancel(t *testing.T) {
	key := ctaptest.New(ctaptest.Config{PIN: "1234", Hang: true})
	auths := open(t, key)
	ctx, cancel := context.WithCancel(context.Background())
	p := &touchCancel{prompt: prompt{pins: []string{"1234"}}, cancel: cancel}
	salt := crypto.PRFSalt([]byte("x"))
	_, _, err := ctap.Enroll(ctx, auths, ctap.DefaultRP, mustCreation(t, creationJSON(seq(1))), salt[:], p)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

// failingConn is a device that fails every write.
type failingConn struct{}

func (failingConn) WriteReport([]byte) error                   { return errors.New("unplugged") }
func (failingConn) ReadReport(context.Context) ([]byte, error) { return nil, errors.New("unplugged") }
func (failingConn) Close() error                               { return nil }

type touchCancel struct {
	prompt
	cancel func()
}

func (p *touchCancel) Touch() { p.cancel() }

// TestLocalCeremonies (07 KS-9, KS-10): the desktop's dedicated credential gives the same PRF output on every
// evaluation, and another salt gives another output.
func TestLocalCeremonies(t *testing.T) {
	ctx := context.Background()
	key := ctaptest.New(ctaptest.Config{BuiltInUV: true})
	auths := open(t, key)
	salt := crypto.PRFSalt([]byte("unlock"))
	id, prf, err := ctap.CreateLocal(ctx, auths, ctap.DefaultRP, salt[:], &prompt{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := ctap.EvaluateLocal(ctx, auths, ctap.DefaultRP, id, salt[:], &prompt{})
	if err != nil || !bytes.Equal(again, prf) {
		t.Fatalf("evaluate: %v", err)
	}
	other := crypto.PRFSalt([]byte("other"))
	if o, err := ctap.EvaluateLocal(ctx, auths, ctap.DefaultRP, id, other[:], &prompt{}); err != nil || bytes.Equal(o, prf) {
		t.Fatalf("other salt: %v", err)
	}
	if _, err := ctap.EvaluateLocal(ctx, auths, ctap.DefaultRP, []byte("unknown"), salt[:], &prompt{}); !errors.Is(err,
		ctap.ErrNoCredential) {
		t.Fatalf("unknown credential: %v", err)
	}
	if _, _, err := ctap.CreateLocal(ctx, nil, ctap.DefaultRP, salt[:], &prompt{}); !errors.Is(err, ctap.ErrNoDevice) {
		t.Fatalf("no key: %v", err)
	}
}

// TestSuitable (07 KS-14c 1): every condition decides on its own.
func TestSuitable(t *testing.T) {
	ok := ctap.Info{Versions: []string{"U2F_V2", "FIDO_2_0"}, Extensions: []string{"credProtect", "hmac-secret"},
		Options: map[string]bool{"clientPin": true}}
	for name, tc := range map[string]struct {
		edit func(*ctap.Info)
		want bool
	}{
		"pin":               {func(*ctap.Info) {}, true},
		"2.1 pre only":      {func(i *ctap.Info) { i.Versions = []string{"FIDO_2_1_PRE"} }, true},
		"built-in uv":       {func(i *ctap.Info) { i.Options = map[string]bool{"clientPin": false, "uv": true} }, true},
		"u2f only":          {func(i *ctap.Info) { i.Versions = []string{"U2F_V2"} }, false},
		"no hmac-secret":    {func(i *ctap.Info) { i.Extensions = []string{"credProtect"} }, false},
		"pin not set":       {func(i *ctap.Info) { i.Options = map[string]bool{"clientPin": false} }, false},
		"uv not configured": {func(i *ctap.Info) { i.Options = map[string]bool{"uv": false} }, false},
		"pin and uv":        {func(i *ctap.Info) { i.Options = map[string]bool{"clientPin": true, "uv": true} }, true},
		"u2f, no hmac":      {func(i *ctap.Info) { i.Versions, i.Extensions = []string{"U2F_V2"}, nil }, false},
		"no hmac, no pin":   {func(i *ctap.Info) { i.Extensions, i.Options = nil, map[string]bool{} }, false},
	} {
		i := ok
		i.Options = map[string]bool{"clientPin": true}
		tc.edit(&i)
		if got := i.Suitable(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
