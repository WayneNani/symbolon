package devicelayer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// passkeyServer is the server side of a registration.
type passkeyServer struct {
	authority         logs.ID
	rp                string
	begin, finish     error
	other             bool
	challenge, answer []byte
}

func (s *passkeyServer) BeginWebAuthnRegistration(_ context.Context, authority logs.ID) ([]byte, []byte, error) {
	s.authority = authority
	b64 := base64.RawURLEncoding.EncodeToString
	opts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
		"rp":        map[string]string{"id": s.rp, "name": "Symbolon"},
		"user":      map[string]string{"id": b64(make([]byte, 16)), "name": "alice", "displayName": "alice"},
		"challenge": b64(make([]byte, 32)), "pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": -7}}}})
	return []byte("challenge"), opts, s.begin
}

func (s *passkeyServer) FinishWebAuthnRegistration(_ context.Context, challenge, attestation []byte) ([]byte, error) {
	s.challenge, s.answer = challenge, attestation
	var r struct{ RawID string }
	if err := json.Unmarshal(attestation, &r); err != nil {
		return nil, err
	}
	id, _ := base64.RawURLEncoding.DecodeString(r.RawID)
	if s.other {
		id[0]++
	}
	return id, s.finish
}

type touchPrompt struct{}

func (touchPrompt) PIN(int) ([]byte, error) { return []byte("1234"), nil }
func (touchPrompt) Touch()                  {}

// TestCreatePasskey (05 SK-4, SK-4a): the server gets the credential only after the attestation was accepted. A result comes with
// an error when the server may have stored it, so that the caller can revoke its authority.
func TestCreatePasskey(t *testing.T) {
	acct, lost := logs.NewID(), errors.New("lost")
	lock := crypto.PRFSalt([]byte("lock"))
	for name, c := range map[string]struct {
		server passkeyServer
		cfg    ctaptest.Config
		lock   []byte
		refuse bool
		want   error
		sent   bool
	}{
		"created":         {sent: true},
		"with a lock":     {lock: lock[:], sent: true},
		"no challenge":    {server: passkeyServer{begin: lost}, want: lost},
		"another server":  {server: passkeyServer{rp: "example.org"}, want: ctap.ErrRPID},
		"no touch":        {cfg: ctaptest.Config{Deny: true}, want: ctap.ErrDenied},
		"origin refused":  {refuse: true, want: ErrOriginUnconfirmed},
		"answer lost":     {server: passkeyServer{finish: lost}, want: lost, sent: true},
		"another passkey": {server: passkeyServer{other: true}, want: ErrOtherCredential, sent: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := &c.server
			if s.rp == "" {
				s.rp = ctap.DefaultRP.ID()
			}
			c.cfg.PIN = "1234"
			keys, err := ctap.OpenAll(t.Context(), ctaptest.New(c.cfg).Opener())
			must(t, err)
			defer ctap.CloseAll(keys)
			asked := 0
			n, err := CreatePasskey(t.Context(), s, keys[0], ctap.DefaultRP, acct, c.lock, func(a ctap.Attestation) bool {
				asked++
				return !c.refuse && s.answer == nil
			}, touchPrompt{})
			if !errors.Is(err, c.want) || (n != nil) != c.sent || (s.answer != nil) != c.sent {
				t.Fatalf("%v, result %v, sent %v", err, n != nil, s.answer != nil)
			}
			if n == nil {
				return
			}
			if asked != 1 || n.Authority != s.authority || string(s.challenge) != "challenge" || len(n.Outputs.PRF2) != len(c.lock) {
				t.Fatalf("asked %d times, authority %s of %s, second output %d", asked, n.Authority, s.authority, len(n.Outputs.PRF2))
			}
			salt := crypto.PRFSalt(account.PRFInput(acct, n.Authority))
			again, err := ctap.SignIn(t.Context(), keys, ctap.DefaultRP, make([]byte, 32),
				map[string][]byte{string(n.Registration.CredentialID): salt[:]}, touchPrompt{})
			must(t, err)
			if !bytes.Equal(again.PRF, n.Outputs.PRF) {
				t.Fatal("the output is not that of the authority")
			}
			prf, second := n.Outputs.PRF, n.Outputs.PRF2
			n.Wipe()
			if !bytes.Equal(prf, make([]byte, 32)) || !bytes.Equal(second, make([]byte, len(second))) {
				t.Fatal("not wiped")
			}
		})
	}
}
