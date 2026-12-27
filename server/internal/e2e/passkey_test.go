package e2e_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// keyPrompt answers the PIN prompt of a software security key.
type keyPrompt struct{ pin string }

func (p keyPrompt) PIN(int) ([]byte, error) { return []byte(p.pin), nil }
func (keyPrompt) Touch()                    {}

// TestSecurityKeyEndToEnd (spec/05 §2.1, SK-4, SK-7) over TLS, Postgres and go-webauthn: alice registers a PRF
// passkey on a software CTAP2 security key (attestation none, origin https://symbolon.space); a fresh device signs
// in with a WebAuthn assertion of that key, derives the passkey authority from the hmac-secret output, joins as an
// unconfirmed device and reads her item; its own device authority then signs in. The server refuses a tampered
// assertion, a replayed ceremony and a second registration of the same key.
func TestSecurityKeyEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	a := w.newAccount("alice")
	item := logs.NewID()
	a.write(item, "mail")
	acct := a.d.Log().Account()

	key := ctaptest.New(ctaptest.Config{PIN: "4711"})
	auths, err := ctap.OpenAll(ctx, key.Opener())
	ok(t, err)
	defer ctap.CloseAll(auths)
	p := keyPrompt{pin: "4711"}

	// Registration (SK-4).
	authority := logs.NewID()
	cid, copts, err := a.s.BeginWebAuthnRegistration(ctx, authority)
	ok(t, err)
	co, err := ctap.ParseCreationOptions(copts, ctap.DefaultRP)
	ok(t, err)
	salt := crypto.PRFSalt(account.PRFInput(acct, authority))
	reg, secrets, err := ctap.Enroll(ctx, auths[0], ctap.DefaultRP, co, [][]byte{salt[:]}, p)
	ok(t, err)
	stored, err := a.s.FinishWebAuthnRegistration(ctx, cid, reg.Response)
	ok(t, err)
	if !bytes.Equal(stored, reg.CredentialID) {
		t.Fatal("the server stored another credential id")
	}
	out, err := a.d.AddPasskey(secrets.PRF, authority, stored, reg.BackupEligible, "security key")
	ok(t, err)
	ok(t, a.e.Publish(ctx, out))

	// The same key again: the exclusion list stops it before a second credential exists.
	cid2, opts2, err := a.s.BeginWebAuthnRegistration(ctx, logs.NewID())
	ok(t, err)
	_ = cid2
	co2, err := ctap.ParseCreationOptions(opts2, ctap.DefaultRP)
	ok(t, err)
	if _, _, err := ctap.Enroll(ctx, auths[0], ctap.DefaultRP, co2, [][]byte{salt[:]}, p); !errors.Is(err, ctap.ErrExcluded) {
		t.Fatalf("second registration: %v", err)
	}

	// A tampered assertion and a replayed ceremony are refused.
	login, err := w.cl.BeginWebAuthnLogin(ctx, acct)
	ok(t, err)
	as := assert(t, auths, login, p)
	bad := bytes.Clone(as.Response)
	bad[bytes.Index(bad, []byte(`"signature":"`))+14] ^= 0x01
	if _, _, err := login.Finish(ctx, bad); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("tampered assertion: %v", err)
	}
	// SV-2a: a refused attempt does not use the challenge up; the accepted one does.
	_, _, err = login.Finish(ctx, as.Response)
	ok(t, err)
	if _, _, err := login.Finish(ctx, as.Response); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("a ceremony was accepted twice: %v", err)
	}

	// Sign-in and unlock on a fresh device (SK-7).
	login, err = w.cl.BeginWebAuthnLogin(ctx, acct)
	ok(t, err)
	as = assert(t, auths, login, p)
	s, used, err := login.Finish(ctx, as.Response)
	ok(t, err)
	if !bytes.Equal(used, reg.CredentialID) || !bytes.Equal(as.PRF, secrets.PRF) {
		t.Fatal("sign-in used another credential or PRF output")
	}
	raw, err := s.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	ok(t, err)
	served := make([]*logs.Entry, 0, len(raw))
	for _, r := range raw {
		en, err := logs.Decode(r)
		ok(t, err)
		served = append(served, en)
	}
	l, err := logs.ReplayAccount(acct, served)
	ok(t, err)
	pa, found := l.Authority(authority)
	if !found || !bytes.Equal(pa.CredentialID, used) {
		t.Fatal("the log does not list the credential for the authority (LC-2)")
	}
	kid := pa.Kid()
	envs, err := s.GetEnvelopes(ctx, kid[:], 0)
	ok(t, err)
	byEntry := account.Envelopes{}
	for _, env := range envs {
		en, _ := l.Entry(*env.LogSeq)
		byEntry[account.EnvelopeKey{Entry: en.Hash(), Recipient: crypto.Kid(env.Recipient)}] = env.Payload
	}
	dN, joined, err := account.UnlockWithPasskey(acct, account.PasskeyUnlock{Served: served, Envelopes: byEntry,
		Authority: authority, PRF: as.PRF}, opts("cli"))
	ok(t, err)
	n := w.device(dN, s, sync.JoinedPasskey, sync.StatusUnconfirmed)
	ok(t, n.e.Publish(ctx, joined))
	_, err = n.e.LoadKeyring(ctx, dN)
	ok(t, err)
	if got := n.read(item); got != "mail" {
		t.Fatalf("the new device read %q", got)
	}
	_, err = w.cl.SignIn(ctx, acct, dN.Authority(), keys(t, dN))
	ok(t, err)
}

// assert runs the security key against an open login with the PRF salts of the listed passkey authorities.
func assert(t *testing.T, auths []*ctap.Authenticator, login *client.WebAuthnLogin, p ctap.Prompt) *ctap.Assertion {
	t.Helper()
	ro, err := ctap.ParseRequestOptions(login.Options, ctap.DefaultRP)
	ok(t, err)
	acct := login.Account()
	salts := map[string][]byte{}
	for _, c := range login.Credentials {
		if c.Authority == nil {
			continue
		}
		s := crypto.PRFSalt(account.PRFInput(acct, *c.Authority))
		salts[string(c.ID)] = s[:]
	}
	as, err := ctap.SignIn(t.Context(), auths, ctap.DefaultRP, ro.Challenge, salts, p)
	ok(t, err)
	return as
}
