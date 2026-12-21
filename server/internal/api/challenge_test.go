package api_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
)

// signInAttempt is a begun sign-in whose finish can be sent (again) later.
type signInAttempt struct {
	token  []byte
	finish func() error
}

// beginAuthority begins an authority sign-in of c's device authority and prepares its finish.
func beginAuthority(t *testing.T, c *client) signInAttempt {
	t.Helper()
	ctx := context.Background()
	anon := c.e.anonymous()
	begin := must(anon.auth.BeginAuthoritySignIn(ctx, req(&symbolonv1.BeginAuthoritySignInRequest{AccountId: c.account[:],
		AuthorityId: c.authority[:]})))
	session := crypto.GenerateSessionKey()
	msg := auth.SignInMessage(origin, c.account[:], c.authority[:], begin.Msg.GetChallenge(), session.Public().Bytes())
	sig := must(c.keys.Sign(auth.LabelSignIn, msg))
	token := begin.Msg.GetChallengeId()
	return signInAttempt{token: token, finish: func() error {
		_, err := anon.auth.FinishAuthoritySignIn(ctx, req(&symbolonv1.FinishAuthoritySignInRequest{ChallengeId: token,
			AuthoritySignature: sig.Bytes(), SessionKey: session.Public().Bytes()}))
		return err
	}}
}

// beginMachine begins a machine sign-in and prepares its finish.
func beginMachine(t *testing.T, c *client, machine [16]byte, keys *crypto.AuthorityKeys) signInAttempt {
	t.Helper()
	ctx := context.Background()
	anon := c.e.anonymous()
	begin := must(anon.machine.BeginMachineSignIn(ctx, req(&symbolonv1.BeginMachineSignInRequest{AccountId: c.account[:],
		MachineId: machine[:]})))
	session := crypto.GenerateSessionKey()
	msg := auth.SignInMessage(origin, c.account[:], machine[:], begin.Msg.GetChallenge(), session.Public().Bytes())
	sig := must(keys.Sign(auth.LabelSignIn, msg))
	token := begin.Msg.GetChallengeId()
	return signInAttempt{token: token, finish: func() error {
		_, err := anon.machine.FinishMachineSignIn(ctx, req(&symbolonv1.FinishMachineSignInRequest{ChallengeId: token,
			Signature: sig.Bytes(), SessionKey: session.Public().Bytes()}))
		return err
	}}
}

// beginPasskey begins a passkey login and prepares its finish.
func beginPasskey(t *testing.T, c *client, key *authenticator) signInAttempt {
	t.Helper()
	ctx := context.Background()
	anon := c.e.anonymous()
	session := crypto.GenerateSessionKey()
	begin := must(anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: c.account[:],
		SessionKey: session.Public().Bytes()})))
	assertion := key.assert(begin.Msg.GetOptionsJson(), c.account[:], nil)
	token := begin.Msg.GetChallengeId()
	return signInAttempt{token: token, finish: func() error {
		_, err := anon.auth.FinishWebAuthnLogin(ctx, req(&symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: token,
			AssertionJson: assertion}))
		return err
	}}
}

// TestStatelessChallenges (OI-39, spec/05 SV-2a): a challenge is accepted once and only within its 5 minutes; a
// changed token, a token of another kind and a token of a removed key are refused like a failed sign-in.
func TestStatelessChallenges(t *testing.T) {
	e := newEnv(t)
	alice := e.signUp("alice")
	key := newAuthenticator(t)
	registerPasskey(t, alice, key)
	machine, mkeys := alice.registerMachine()
	start := time.Now()
	e.now = func() time.Time { return start }
	kinds := map[string]func() signInAttempt{
		"authority": func() signInAttempt { return beginAuthority(t, alice) },
		"machine":   func() signInAttempt { return beginMachine(t, alice, machine, mkeys) },
		"passkey":   func() signInAttempt { return beginPasskey(t, alice, key) },
	}
	for name, begin := range kinds {
		e.now = func() time.Time { return start }
		a := begin()
		expect(t, name+": sign-in", a.finish(), 0)
		expect(t, name+": replayed challenge", a.finish(), connect.CodeUnauthenticated)

		late := begin()
		e.now = func() time.Time { return start.Add(auth.ChallengeTTL) }
		expect(t, name+": expired challenge", late.finish(), connect.CodeUnauthenticated)
		e.now = func() time.Time { return start.Add(auth.ChallengeTTL - time.Second) }
		expect(t, name+": challenge in its last second", late.finish(), 0)
	}

	e.now = func() time.Time { return start }
	a := beginAuthority(t, alice)
	a.token[len(a.token)-1] ^= 1
	expect(t, "changed token", a.finish(), connect.CodeUnauthenticated)
	m := beginMachine(t, alice, machine, mkeys)
	copy(m.token, beginAuthority(t, alice).token) // an authority token at the machine finish
	expect(t, "token of another kind", m.finish(), connect.CodeUnauthenticated)
}

// TestChallengeKeyRotation (spec/05 SV-2a, docs/betrieb.md): a day after the key was made, the next begin makes a
// new key; tokens of the old key stay valid while they live, and a deleted key (forced rotation) opens nothing once
// the instances have read the keys again (at most a minute later).
func TestChallengeKeyRotation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	start := time.Now()
	e.now = func() time.Time { return start }
	old := beginAuthority(t, alice)
	e.exec("update app.challenge_keys set created_at = created_at - interval '1 day'")
	e.now = func() time.Time { return start.Add(time.Minute) } // the cached keys are a minute old
	fresh := beginAuthority(t, alice)
	if bytes.Equal(old.token[1:9], fresh.token[1:9]) {
		t.Fatal("no new key after a day")
	}
	var n int
	if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.challenge_keys").Scan(&n); err != nil || n != 2 {
		t.Fatalf("keys: %d %v", n, err)
	}
	expect(t, "token of the previous key", old.finish(), 0)
	expect(t, "token of the new key", fresh.finish(), 0)

	gone := beginAuthority(t, alice)
	e.exec("delete from app.challenge_keys")
	e.now = func() time.Time { return start.Add(2*time.Minute + time.Second) }
	expect(t, "token of a deleted key", gone.finish(), connect.CodeUnauthenticated)
	expect(t, "sign-in after the forced rotation", beginAuthority(t, alice).finish(), 0)
}

// TestChallengeKeyOfAnotherInstance: a token under a key this instance has not read yet (another instance made it)
// opens once the cached keys are at least 5 seconds old; before that the instance does not read them again.
func TestChallengeKeyOfAnotherInstance(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	start := time.Now()
	e.now = func() time.Time { return start }
	expect(t, "sign-in that reads the keys", beginAuthority(t, alice).finish(), 0)

	key := randBytes(32)
	var id int64
	if err := e.db.Admin.QueryRow(ctx, "insert into app.challenge_keys (key) values ($1) returning id", key).Scan(&id); err != nil {
		t.Fatal(err)
	}
	finish := func() error {
		token, c, err := auth.SealChallenge(auth.ChallengeKey{ID: uint64(id), Key: key}, auth.Challenge{Kind: auth.KindAuthority,
			Account: alice.account, Subject: alice.authority, Issued: e.now()})
		if err != nil {
			t.Fatal(err)
		}
		session := crypto.GenerateSessionKey()
		msg := auth.SignInMessage(origin, alice.account[:], alice.authority[:], c.Tag, session.Public().Bytes())
		sig := must(alice.keys.Sign(auth.LabelSignIn, msg))
		_, err = e.anonymous().auth.FinishAuthoritySignIn(ctx, req(&symbolonv1.FinishAuthoritySignInRequest{ChallengeId: token,
			AuthoritySignature: sig.Bytes(), SessionKey: session.Public().Bytes()}))
		return err
	}
	e.now = func() time.Time { return start.Add(4 * time.Second) }
	expect(t, "unknown key, keys read 4 s ago", finish(), connect.CodeUnauthenticated)
	e.now = func() time.Time { return start.Add(6 * time.Second) }
	expect(t, "unknown key, keys read 6 s ago", finish(), 0)
}

// TestChallengeStorageFailures: when the keys or the record of used challenges cannot be read or written, sign-ins
// fail with Internal and no session is made.
func TestChallengeStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	anon := e.anonymous()
	start := time.Now()
	e.now = func() time.Time { return start }
	a, b := beginAuthority(t, alice), beginAuthority(t, alice)

	restore := e.sabotage("used_challenges", "app_owner")
	expect(t, "finish without the used challenges", a.finish(), connect.CodeInternal)
	restore()
	expect(t, "finish after the repair", a.finish(), 0)

	restore = e.sabotage("challenge_keys", "app_owner")
	e.now = func() time.Time { return start.Add(2 * time.Minute) } // the cached keys are too old
	_, err := anon.auth.BeginAuthoritySignIn(ctx, req(&symbolonv1.BeginAuthoritySignInRequest{AccountId: alice.account[:],
		AuthorityId: alice.authority[:]}))
	expect(t, "begin without the keys", err, connect.CodeInternal)
	expect(t, "finish without the keys", b.finish(), connect.CodeInternal)
	restore()
	expect(t, "finish after the repair", b.finish(), 0)
}
