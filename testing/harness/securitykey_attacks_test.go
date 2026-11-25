package harness_test

// Attack-matrix row of the security-key sign-in (spec/05 §2.1, AP 2.3): a malicious server around a CTAP2 security
// key that a native client drives with internal/ctap. The relay case (a login challenge bound to another session
// key) is decided in core/client (TestWebAuthnLoginLies); the CLI's checks of the credential list in cmd/symbolon
// (TestUnlockMaliciousServer).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

type pinPrompt struct{}

func (pinPrompt) PIN(int) ([]byte, error) { return []byte("4711"), nil }
func (pinPrompt) Touch()                  {}

func optionsWith(pk map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"publicKey": pk})
	return b
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// TestRule_SK_SecurityKeySignIn: options for another RP id are refused before the key is touched; a credential list
// that names another authority for the key's credential yields another PRF salt, so the derived authority does not
// match the log (PK-4, ErrBinding); a key that answers for another RP id or without user verification is refused;
// the response sent to the server never carries the PRF output.
func TestRule_SK_SecurityKeySignIn(t *testing.T) {
	ctx := context.Background()
	s, d := newLogServer(t)
	key := ctaptest.New(ctaptest.Config{PIN: "4711"})
	auths, err := ctap.OpenAll(ctx, key.Opener())
	logsOK(t, err)
	defer ctap.CloseAll(auths)
	challenge := prfOut(3)

	// Registration of a genuine passkey and of a second one the server can confuse it with.
	register := func() (logs.ID, []byte) {
		authority := logs.NewID()
		co, err := ctap.ParseCreationOptions(optionsWith(map[string]any{
			"rp": map[string]string{"id": ctap.DefaultRP.ID()}, "challenge": b64u(challenge),
			"user":             map[string]string{"id": b64u(s.account[:]), "name": "alice"},
			"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": -7}}}), ctap.DefaultRP)
		logsOK(t, err)
		salt := crypto.PRFSalt(account.PRFInput(s.account, authority))
		reg, prf, err := ctap.Enroll(ctx, auths, ctap.DefaultRP, co, salt[:], pinPrompt{})
		logsOK(t, err)
		out, err := d.AddPasskey(prf, authority, reg.CredentialID, reg.BackupEligible, "key")
		logsOK(t, err)
		s.store(out)
		return authority, reg.CredentialID
	}
	genuine, cred := register()
	other, _ := register()

	// SK-1: another RP id in the server's options.
	_, err = ctap.ParseRequestOptions(optionsWith(map[string]any{"challenge": b64u(challenge),
		"rpId": "evil.example.org", "allowCredentials": []map[string]string{{"type": "public-key", "id": b64u(cred)}}}), ctap.DefaultRP)
	want(t, err, ctap.ErrRPID)
	_, err = ctap.ParseCreationOptions(optionsWith(map[string]any{"rp": map[string]string{"id": "evil.example.org"}}),
		ctap.DefaultRP)
	want(t, err, ctap.ErrRPID)

	// PK-4: the server lists the genuine credential under the other authority.
	salt := crypto.PRFSalt(account.PRFInput(s.account, other))
	as, err := ctap.SignIn(ctx, auths, ctap.DefaultRP, challenge, map[string][]byte{string(cred): salt[:]}, pinPrompt{})
	logsOK(t, err)
	if strings.Contains(string(as.Response), b64u(as.PRF)) || !strings.Contains(string(as.Response),
		`"clientExtensionResults":{}`) {
		t.Fatal("the PRF output reached the response for the server")
	}
	for _, authority := range []logs.ID{other, genuine} {
		_, _, err = account.UnlockWithPasskey(s.account, account.PasskeyUnlock{Served: s.served(), Envelopes: s.envs,
			Authority: authority, PRF: as.PRF}, logsOpts("new device"))
		want(t, err, logs.ErrBinding)
	}
	// With the genuine mapping the same key unlocks.
	salt = crypto.PRFSalt(account.PRFInput(s.account, genuine))
	as, err = ctap.SignIn(ctx, auths, ctap.DefaultRP, challenge, map[string][]byte{string(cred): salt[:]}, pinPrompt{})
	logsOK(t, err)
	_, _, err = account.UnlockWithPasskey(s.account, account.PasskeyUnlock{Served: s.served(), Envelopes: s.envs,
		Authority: genuine, PRF: as.PRF}, logsOpts("new device"))
	logsOK(t, err)

	// SK-3: a key that answers for another RP id, or without user verification.
	for _, cfg := range []ctaptest.Config{{PIN: "4711", WrongRPIDHash: true}, {PIN: "4711", NoUVFlag: true}} {
		key.SetConfig(cfg)
		_, err = ctap.SignIn(ctx, auths, ctap.DefaultRP, challenge, map[string][]byte{string(cred): salt[:]}, pinPrompt{})
		want(t, err, ctap.ErrResponse)
	}
}
