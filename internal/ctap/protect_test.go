package ctap_test

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// TestRegisterProtected: a credential with credProtect 3 for the TUF key derivation (spec/16 PQ-1a) is hidden from
// evaluations without user verification; a key that cannot or does not confirm level 3 is refused.
func TestRegisterProtected(t *testing.T) {
	ctx := context.Background()
	rp, err := ctap.NewRP("tuf-pq.symbolon.space")
	if err != nil {
		t.Fatal(err)
	}
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	s := ctap.NewSession(open(t, key)[0], rp, &prompt{pins: []string{"1234"}})
	defer s.Close()
	r, err := s.RegisterProtected(ctx, "symbolon-tuf A")
	if err != nil {
		t.Fatal(err)
	}
	if r.CredProtect != 3 {
		t.Fatalf("level %d", r.CredProtect)
	}
	if c := key.Calls(); c[len(c)-1].CredProtect != 3 || c[len(c)-1].Options["rk"] {
		t.Fatalf("request %+v", c[len(c)-1])
	}
	a, err := s.Assert(ctx, seq(1), r.CredentialID, seq(2))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MeasureUV(ctx, r.CredentialID, seq(2), a.PRF); !errors.Is(err, ctap.ErrUVEnforced) {
		t.Fatalf("measurement: %v", err)
	}
	for name, cfg := range map[string]ctaptest.Config{
		"no credProtect":   {PIN: "1234", NoCredProtect: true},
		"reports level 2":  {PIN: "1234", CredProtectReport: 2},
		"reports no level": {PIN: "1234", CredProtectReport: -1},
	} {
		key := ctaptest.New(cfg)
		s := ctap.NewSession(open(t, key)[0], rp, &prompt{pins: []string{"1234"}})
		if _, err := s.RegisterProtected(ctx, "u"); !errors.Is(err, ctap.ErrCredProtect) {
			t.Errorf("%s: %v", name, err)
		}
		s.Close()
	}
	// An error of the registration itself is passed on.
	key = ctaptest.New(ctaptest.Config{PIN: "1234", Deny: true})
	s2 := ctap.NewSession(open(t, key)[0], rp, &prompt{pins: []string{"1234"}})
	defer s2.Close()
	if _, err := s2.RegisterProtected(ctx, "u"); !errors.Is(err, ctap.ErrDenied) {
		t.Fatal(err)
	}
}
