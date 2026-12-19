package ctap_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// local registers a dedicated unlock credential (07 KS-9) and returns the session, the credential and the UV output
// for salt.
func local(t *testing.T, key *ctaptest.Authenticator, p *prompt, salt []byte) (*ctap.Session, []byte, crypto.Secret) {
	t.Helper()
	auths := open(t, key)
	s := ctap.NewSession(auths[0], ctap.DefaultRP, p)
	t.Cleanup(s.Close)
	r, err := s.RegisterLocal(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	id := r.CredentialID
	if a := r.Attestation; a.Fmt != "packed" || len(a.Statement) == 0 || len(a.AuthData) < 37 || len(a.ClientDataHash) != 32 {
		t.Fatalf("attestation %+v", a)
	}
	if !bytes.Equal(r.AAGUID, bytes.Repeat([]byte{0xaa}, 16)) {
		t.Fatalf("aaguid %x", r.AAGUID)
	}
	a, err := s.Assert(context.Background(), seq(9), id, salt)
	if err != nil {
		t.Fatal(err)
	}
	return s, id, a.PRF
}

func lastAssertion(key *ctaptest.Authenticator) ctaptest.Call {
	calls := key.Calls()
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Cmd == 0x02 {
			return calls[i]
		}
	}
	return ctaptest.Call{}
}

// TestAssertTwo: one assertion with UV evaluates both salts (SK-8, 07 KS-13a); each output equals the output of
// its salt alone.
func TestAssertTwo(t *testing.T) {
	for _, cfg := range []ctaptest.Config{{PIN: "1234"}, {PIN: "1234", Protocols: []int{1}}, {BuiltInUV: true}} {
		key := ctaptest.New(cfg)
		s, id, out1 := local(t, key, &prompt{pins: []string{"1234"}}, seq(1))
		ctx := context.Background()
		two, err := s.AssertTwo(ctx, seq(3), id, seq(1), seq(2))
		if err != nil {
			t.Fatal(err)
		}
		one, err := s.Assert(ctx, seq(4), id, seq(2))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(two.PRF, out1) || !bytes.Equal(two.PRF2, one.PRF) || bytes.Equal(two.PRF, two.PRF2) {
			t.Fatalf("outputs %x %x", two.PRF, two.PRF2)
		}
		if len(two.PRF) != 32 || len(two.PRF2) != 32 || one.PRF2 != nil {
			t.Fatal("output lengths")
		}
		if _, err := s.AssertTwo(ctx, seq(3), id, seq(1), seq(2)[:31]); !errors.Is(err, ctap.ErrOptions) {
			t.Fatalf("short salt2: %v", err)
		}
	}
}

// TestAssertTwoOutputLength: two salts need 64 bytes back, one salt 32 (SK-8); anything else stops the ceremony.
func TestAssertTwoOutputLength(t *testing.T) {
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	s, id, _ := local(t, key, &prompt{pins: []string{"1234"}}, seq(1))
	key.SetConfig(ctaptest.Config{PIN: "1234", OneOutput: true})
	if _, err := s.AssertTwo(context.Background(), seq(3), id, seq(1), seq(2)); !errors.Is(err, ctap.ErrResponse) {
		t.Fatalf("32 bytes for two salts: %v", err)
	}
	if _, err := s.Assert(context.Background(), seq(3), id, seq(1)); err != nil {
		t.Fatalf("one salt: %v", err)
	}
}

// TestMeasureUV covers the outcomes of the measurement of 07 KS-14c 2.
func TestMeasureUV(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		cfg   ctaptest.Config
		after func(*ctaptest.Authenticator) // changes the key after the registration
		want  error
		sent  bool // an assertion without UV reached the key
	}{
		{name: "PIN key separates", cfg: ctaptest.Config{PIN: "1234"}, sent: true},
		{name: "built-in UV separates", cfg: ctaptest.Config{BuiltInUV: true}, sent: true},
		{name: "CTAP 2.0 key separates", cfg: ctaptest.Config{PIN: "1234", OmitProtocols: true, NoPermissions: true,
			Versions: []string{"U2F_V2", "FIDO_2_0"}}, sent: true},
		{name: "faulty key", cfg: ctaptest.Config{PIN: "1234", SameOutputWithoutUV: true}, want: ctap.ErrNoUVSeparation,
			sent: true},
		{name: "alwaysUv", cfg: ctaptest.Config{PIN: "1234", AlwaysUV: true}, want: ctap.ErrUVEnforced},
		{name: "PUAT_REQUIRED", cfg: ctaptest.Config{PIN: "1234"}, want: ctap.ErrUVEnforced, sent: true,
			after: func(k *ctaptest.Authenticator) {
				k.SetConfig(ctaptest.Config{PIN: "1234", Tamper: failing(0x02, always, 0x36)})
			}},
		{name: "credProtect 3, not overridable", cfg: ctaptest.Config{PIN: "1234", NoCredProtect: true,
			CredProtectDefault: 3}, want: ctap.ErrUVEnforced, sent: true},
		{name: "credProtect 3 default, level 1 requested", cfg: ctaptest.Config{PIN: "1234", CredProtectDefault: 3},
			sent: true},
		{name: "verifies anyway", cfg: ctaptest.Config{BuiltInUV: true, ForceUV: true}, want: ctap.ErrUVEnforced,
			sent: true},
		{name: "user refuses", cfg: ctaptest.Config{PIN: "1234"}, want: ctap.ErrDenied, sent: true,
			after: func(k *ctaptest.Authenticator) { k.SetConfig(ctaptest.Config{PIN: "1234", Deny: true}) }},
		{name: "no UP flag", cfg: ctaptest.Config{PIN: "1234"}, want: ctap.ErrResponse, sent: true,
			after: func(k *ctaptest.Authenticator) { k.SetConfig(ctaptest.Config{PIN: "1234", NoUPFlag: true}) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := ctaptest.New(c.cfg)
			p := &prompt{pins: []string{"1234"}}
			s, id, uvOut := local(t, key, p, seq(1))
			if c.after != nil {
				c.after(key)
			}
			before := len(key.Calls())
			err := s.MeasureUV(ctx, id, seq(1), uvOut)
			if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			ga := lastAssertion(key)
			sent := len(key.Calls()) > before && ga.Cmd == 0x02
			if sent != c.sent {
				t.Fatalf("assertion sent: %v", sent)
			}
			if sent && (ga.PinUvParam || ga.Options["uv"] || !ga.Options["up"] || !ga.HMACSecret) {
				t.Fatalf("assertion without UV: %+v", ga)
			}
			if want := map[bool]int{true: 0, false: 1}[c.cfg.BuiltInUV]; len(p.asked) != want {
				t.Fatalf("PIN asked %d times", len(p.asked))
			}
		})
	}
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	s, id, _ := local(t, key, &prompt{pins: []string{"1234"}}, seq(1))
	if err := s.MeasureUV(ctx, id, seq(1), crypto.Secret(seq(1)[:31])); !errors.Is(err, ctap.ErrOptions) {
		t.Fatalf("short UV output: %v", err)
	}
}

// TestEvaluateWithoutUV: the output without UV is stable for one salt and differs between salts (07 KS-16).
func TestEvaluateWithoutUV(t *testing.T) {
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	s, id, uvOut := local(t, key, &prompt{pins: []string{"1234"}}, seq(1))
	ctx := context.Background()
	a, err := s.EvaluateWithoutUV(ctx, id, seq(1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.EvaluateWithoutUV(ctx, id, seq(1))
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.EvaluateWithoutUV(ctx, id, seq(2))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || bytes.Equal(a, c) || bytes.Equal(a, uvOut) {
		t.Fatal("outputs without UV")
	}
	if _, err := s.EvaluateWithoutUV(ctx, seq(5), seq(1)); !errors.Is(err, ctap.ErrUVEnforced) {
		t.Fatalf("unknown credential: %v", err)
	}
}

// TestRegisterLocal: credProtect 1 is requested only where the key supports it, and the exclusion list keeps one key
// from being enrolled twice (07 KS-9).
func TestRegisterLocal(t *testing.T) {
	ctx := context.Background()
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	s, id, _ := local(t, key, &prompt{pins: []string{"1234"}}, seq(1))
	var reg ctaptest.Call
	for _, c := range key.Calls() {
		if c.Cmd == 0x01 {
			reg = c
		}
	}
	if reg.CredProtect != 1 || reg.Exclude != 0 {
		t.Fatalf("registration %+v", reg)
	}
	if _, err := s.RegisterLocal(ctx, [][]byte{seq(7), id}); !errors.Is(err, ctap.ErrExcluded) {
		t.Fatalf("enrolled twice: %v", err)
	}
	if n := key.Credentials(); n != 1 {
		t.Fatalf("%d credentials", n)
	}
	if _, err := s.RegisterLocal(ctx, [][]byte{seq(7)}); err != nil || key.Credentials() != 2 {
		t.Fatalf("other credentials excluded: %v", err)
	}
	key.SetConfig(ctaptest.Config{PIN: "1234", Tamper: failing(0x02, always, 0x27)})
	if _, err := s.RegisterLocal(ctx, [][]byte{id}); !errors.Is(err, ctap.ErrDenied) {
		t.Fatalf("probe fails: %v", err)
	}
	server := ctaptest.New(ctaptest.Config{PIN: "1234"})
	enroll(t, server)
	for _, c := range server.Calls() {
		if c.Cmd == 0x01 && c.CredProtect != 0 {
			t.Fatal("credProtect sent in the server's registration (SK-4)")
		}
	}
	plain := ctaptest.New(ctaptest.Config{PIN: "1234", NoCredProtect: true})
	local(t, plain, &prompt{pins: []string{"1234"}}, seq(1))
	for _, c := range plain.Calls() {
		if c.Cmd == 0x01 && c.CredProtect != 0 {
			t.Fatal("credProtect sent to a key without it")
		}
	}
	if _, _, err := ctap.CreateLocal(ctx, nil, ctap.DefaultRP, seq(1), &prompt{}); !errors.Is(err, ctap.ErrNoDevice) {
		t.Fatalf("no key: %v", err)
	}
	denied := ctaptest.New(ctaptest.Config{PIN: "1234", Deny: true})
	if _, _, err := ctap.CreateLocal(ctx, open(t, denied), ctap.DefaultRP, seq(1),
		&prompt{pins: []string{"1234"}}); !errors.Is(err, ctap.ErrDenied) {
		t.Fatalf("refused registration: %v", err)
	}
	noOut := ctaptest.New(ctaptest.Config{PIN: "1234", NoHMACOutput: true})
	if _, _, err := ctap.CreateLocal(ctx, open(t, noOut), ctap.DefaultRP, seq(1),
		&prompt{pins: []string{"1234"}}); !errors.Is(err, ctap.ErrNoHMACSecret) {
		t.Fatalf("assertion without output: %v", err)
	}
}
