package agent

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// The keys of the RFC 6238 test vectors (appendix B): ASCII "1234567890" repeated to the hash's length.
var (
	rfcSHA1   = []byte("12345678901234567890")
	rfcSHA256 = []byte("12345678901234567890123456789012")
	rfcSHA512 = []byte("1234567890123456789012345678901234567890123456789012345678901234")
)

func TestTOTPCode(t *testing.T) { // AG-24
	cases := []struct {
		name string
		t    items.TOTP
		now  uint64
		code string
		rest uint64
	}{
		// RFC 6238 vectors (8 digits, 30 s) at times with at least TOTPMinRest seconds left: the current period.
		{"SHA1, 29 s left", items.TOTP{Secret: rfcSHA1, Digits: 8}, 1111111111, "14050471", 29},
		{"SHA256, exactly 10 s left", items.TOTP{Secret: rfcSHA256, Algorithm: "SHA256", Digits: 8}, 2000000000,
			"90698825", 10},
		{"SHA512, a whole period left", items.TOTP{Secret: rfcSHA512, Algorithm: "SHA512", Digits: 8, Period: 30},
			1234567890, "93441116", 30},
		// 1111111109 is 1 s before the end of its period: the next period's code (the vector of 1111111111) and the
		// rest of this period plus the next one.
		{"SHA1, 1 s left", items.TOTP{Secret: rfcSHA1, Digits: 8}, 1111111109, "14050471", 31},
		{"SHA1, 9 s left", items.TOTP{Secret: rfcSHA1, Digits: 8}, 1111111110 - 9, "14050471", 9 + 30},
		{"SHA1, 10 s left", items.TOTP{Secret: rfcSHA1, Digits: 8}, 1111111110 + 20, "14050471", 10},
		// Defaults: 6 digits, 30 s (the last 6 digits of the 8-digit vector of the same counter).
		{"defaults", items.TOTP{Secret: rfcSHA1}, 1234567890, "005924", 30},
	}
	for _, tc := range cases {
		code, rest, err := TOTPCode(&tc.t, tc.now)
		if err != nil || code != tc.code || rest != tc.rest {
			t.Errorf("%s: %q %d %v", tc.name, code, rest, err)
		}
	}
}

func TestTOTPCodePeriod60(t *testing.T) { // AG-24
	cfg := &items.TOTP{Secret: rfcSHA256, Algorithm: "SHA256", Digits: 7, Period: 60}
	at := func(t0 uint64) string {
		c, err := crypto.TOTP(crypto.Secret(cfg.Secret), cfg.Algorithm, cfg.Digits, cfg.Period, t0)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const start = 1800000000 // a multiple of 60
	for _, tc := range []struct {
		now, rest uint64
		code      string
	}{
		{start, 60, at(start)},
		{start + 50, 10, at(start)},          // exactly TOTPMinRest left: this period
		{start + 51, 9 + 60, at(start + 60)}, // one second less: the next period
		{start + 59, 1 + 60, at(start + 60)},
	} {
		code, rest, err := TOTPCode(cfg, tc.now)
		if err != nil || code != tc.code || rest != tc.rest || len(code) != 7 {
			t.Errorf("now %d: %q %d %v", tc.now, code, rest, err)
		}
	}
	if at(start) == at(start+60) {
		t.Fatal("fixture: two periods with the same code")
	}
}

func TestTOTPCodeShortPeriod(t *testing.T) { // AG-24: a period shorter than TOTPMinRest moves on once only
	cfg := &items.TOTP{Secret: rfcSHA1, Period: 5}
	want, err := crypto.TOTP(crypto.Secret(cfg.Secret), "", 0, 5, 105)
	if err != nil {
		t.Fatal(err)
	}
	if code, rest, err := TOTPCode(cfg, 102); err != nil || code != want || rest != 8 {
		t.Fatalf("%q %d %v", code, rest, err)
	}
}

func TestTOTPCodeInvalid(t *testing.T) {
	if _, _, err := TOTPCode(&items.TOTP{}, t0); !errors.Is(err, ErrSecretItem) {
		t.Fatalf("empty key: %v", err)
	}
}

func TestTOTPOf(t *testing.T) { // AG-23
	cfg := &items.TOTP{Secret: rfcSHA1}
	cases := []struct {
		name string
		p    *items.Plain
		ok   bool
	}{
		{"login", &items.Plain{Type: items.TypeLogin, TOTP: cfg}, true},
		{"totp item", &items.Plain{Type: items.TypeTOTP, TOTP: cfg}, true},
		{"no totp", &items.Plain{Type: items.TypeLogin}, false},
		{"empty key", &items.Plain{Type: items.TypeLogin, TOTP: &items.TOTP{}}, false},
		{"outside the schema", nil, false},
		{"unsupported", &items.Plain{Type: "future", TOTP: cfg}, false},
		{"tombstone", &items.Plain{Type: items.TypeTombstone, TOTP: cfg}, false},
		{"trashed", &items.Plain{Type: items.TypeLogin, TOTP: cfg, Trashed: 1}, false},
	}
	for _, tc := range cases {
		got, err := TOTPOf(tc.p)
		if tc.ok != (err == nil) {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if err != nil && !errors.Is(err, ErrSecretItem) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.ok && got != cfg {
			t.Errorf("%s: other configuration", tc.name)
		}
	}
}

func TestValidCode(t *testing.T) { // AG-25
	for s, want := range map[string]bool{
		"123456": true, "0000000": true, "99999999": true, "12345": false, "123456789": false, "": false,
		"12345a": false, "12345/": false, "12345:": false, "123 456": false, "１２３４５６": false,
	} {
		if got := ValidCode([]byte(s)); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

// totpWorld is a world whose "pypi" secret releases TOTP codes.
func totpWorld(t *testing.T) (*world, items.AgentSecret, *Request) {
	t.Helper()
	w := newWorld(t)
	w.record.Secrets[1].TOTP = true
	s, _ := w.record.Secret("pypi")
	p := w.params()
	p.Handle, p.Hosts, p.Mode, p.Window = "pypi", []string{"upload.example.org"}, ModePlain, 300
	r, err := NewRequest(p, t0)
	if err != nil {
		t.Fatal(err)
	}
	return w, s, r
}

func TestTOTPFlow(t *testing.T) { // AG-23, AG-24, AG-25
	w, s, r := totpWorld(t)
	got, err := Check(w.record, r, t0)
	if err != nil || !got.TOTP {
		t.Fatalf("check: %v", err)
	}
	cfg := &items.TOTP{Secret: rfcSHA1, Digits: 8}
	for _, tc := range []struct {
		name   string
		now    uint64
		window uint64
		r      func(*Request)
		s      func(*items.AgentSecret)
	}{
		{"period", 1111111111, 29, nil, nil},
		{"next period", 1111111109, 31, nil, nil},
		{"request window", 1111111111, 20, func(r *Request) { r.Window = 20 }, nil},
		{"secret window", 1111111111, 15, nil, func(s *items.AgentSecret) { s.Window = 15 }},
	} {
		rr, ss := *r, s
		if tc.r != nil {
			tc.r(&rr)
		}
		if tc.s != nil {
			tc.s(&ss)
		}
		env, err := DecideTOTP(w.d.Identity(), w.agent.Bundle(), &rr, ss, cfg, w.d.Authority(), tc.now)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		d, err := OpenDecision(w.agent, w.owner, &rr, env)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(d.Value) != "14050471" || !d.TOTP || d.Window != tc.window || d.At != tc.now || len(d.Allow) != 0 ||
			len(d.Grant) != 0 {
			t.Errorf("%s: window %d totp %v", tc.name, d.Window, d.TOTP)
		}
		// The TOTP key is nowhere in the payload: only the code is released (AG-24).
		raw, err := crypto.SCOpen(w.agent, w.identity(), decisionCtxBytes(&rr), env)
		if err != nil || bytes.Contains(raw, cfg.Secret) || !bytes.Contains(raw, []byte("14050471")) {
			t.Errorf("%s: the payload holds the key or not the code (%v)", tc.name, err)
		}
		if len(env) != len(must(Decide(w.d.Identity(), w.agent.Bundle(), &rr, ss, false, nil, w.d.Authority(), 1))) {
			t.Errorf("%s: a code's decision differs in size from a denial", tc.name)
		}
	}
}

func TestTOTPRejects(t *testing.T) { // AG-23, AG-24
	w, s, r := totpWorld(t)
	cfg := &items.TOTP{Secret: rfcSHA1}
	proxy := *r
	proxy.Mode = ModeProxy
	if _, err := Check(w.record, &proxy, t0); !errors.Is(err, ErrTOTPMode) {
		t.Fatalf("check proxy: %v", err)
	}
	if _, err := DecideTOTP(w.d.Identity(), w.agent.Bundle(), &proxy, s, cfg, w.d.Authority(), t0); !errors.Is(err,
		ErrTOTPMode) {
		t.Fatalf("decide proxy: %v", err)
	}
	other, _ := w.record.Secret("forgejo")
	if _, err := DecideTOTP(w.d.Identity(), w.agent.Bundle(), r, other, cfg, w.d.Authority(), t0); !errors.Is(err,
		ErrNotBroker) {
		t.Fatalf("decide a secret without totp: %v", err)
	}
	if _, err := DecideTOTP(w.d.Identity(), w.agent.Bundle(), r, s, &items.TOTP{}, w.d.Authority(), t0); !errors.Is(err,
		ErrSecretItem) {
		t.Fatalf("decide without a key: %v", err)
	}
	// A value release for a TOTP secret goes through DecideTOTP; a denial through Decide.
	if _, err := Decide(w.d.Identity(), w.agent.Bundle(), r, s, true, []byte("123456"), w.d.Authority(),
		t0); !errors.Is(err, ErrNotBroker) {
		t.Fatalf("value for a totp secret: %v", err)
	}
	if _, err := Decide(w.d.Identity(), w.agent.Bundle(), r, s, false, nil, w.d.Authority(), t0); err != nil {
		t.Fatalf("deny: %v", err)
	}
}

func TestOpenDecisionTOTP(t *testing.T) { // AG-25
	w, _, r := totpWorld(t)
	ok := Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte("123456"), Window: 30, TOTP: true,
		Approver: w.d.Authority(), At: t0}
	mod := func(f func(*Decision)) []byte {
		d := ok
		f(&d)
		return must(cbor.Marshal(&d))
	}
	if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, mod(func(*Decision) {}))); err != nil {
		t.Fatalf("valid: %v", err)
	}
	proxy := *r
	proxy.Mode = ModeProxy
	if _, err := OpenDecision(w.agent, w.owner, &proxy, w.sealDecision(&proxy, mod(func(*Decision) {}))); !errors.Is(err,
		ErrTOTPMode) {
		t.Fatalf("proxy: %v", err)
	}
	withKey := *r
	withKey.SSHKey = must(crypto.GenerateSSHKey(crypto.SSHKindEd25519)).PublicBlob()
	if _, err := OpenDecision(w.agent, w.owner, &withKey, w.sealDecision(&withKey, mod(func(*Decision) {}))); !errors.Is(
		err, ErrSSHKey) {
		t.Fatalf("ssh key: %v", err)
	}
	for name, payload := range map[string][]byte{
		"8 digits":   mod(func(d *Decision) { d.Value = []byte("12345678") }),
		"no totp":    mod(func(d *Decision) { d.TOTP = false }), // a plain value: AG-12 as before
		"long value": mod(func(d *Decision) { d.Value, d.TOTP = make([]byte, MinProxyValue), false }),
	} {
		if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, payload)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, payload := range map[string][]byte{
		"not a code":  mod(func(d *Decision) { d.Value = []byte("12345a") }),
		"too long":    mod(func(d *Decision) { d.Value = []byte("123456789") }),
		"no value":    mod(func(d *Decision) { d.Value = nil }),
		"with grant":  mod(func(d *Decision) { d.Grant = []byte{1} }),
		"with rules":  mod(func(d *Decision) { d.Allow = []items.AgentRule{{Methods: []string{"GET"}, Path: "/"}} }),
		"window 0":    mod(func(d *Decision) { d.Window = 0 }),
		"window long": mod(func(d *Decision) { d.Window = 301 }),
		"deny":        mod(func(d *Decision) { d.Decision, d.Value, d.Window = Deny, nil, 0 }),
	} {
		if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, payload)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, mod(func(d *Decision) {
		d.Approver = logs.ID{9}
	}))); !errors.Is(err, ErrApprover) {
		t.Fatalf("approver: %v", err)
	}
}
