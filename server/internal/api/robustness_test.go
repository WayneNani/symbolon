package api_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// registerPasskey registers a WebAuthn credential of key for c's account, linked to a fresh passkey authority.
func registerPasskey(t *testing.T, c *client, key *authenticator) {
	t.Helper()
	ctx := context.Background()
	authority := randID()
	begin := must(c.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority[:]})))
	must(c.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: begin.Msg.GetChallengeId(), AttestationJson: key.attest(begin.Msg.GetOptionsJson(), nil)})))
}

// passkeyLogin runs a WebAuthn login of c's account with key; between hook runs between begin and finish.
func passkeyLogin(c *client, key *authenticator, between func()) error {
	ctx := context.Background()
	anon := c.e.anonymous()
	session := crypto.GenerateSessionKey()
	b, err := anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: c.account[:], SessionKey: session.Public().Bytes()}))
	if err != nil {
		return err
	}
	// SV-3: the nonce lets the client recompute the challenge over its own session key.
	bound := crypto.Hash(crypto.Label("webauthn-login"), b.Msg.GetNonce(), session.Public().Bytes())
	if challengeOf(c.e.t, b.Msg.GetOptionsJson()) != base64.RawURLEncoding.EncodeToString(bound[:]) {
		return errors.New("the login challenge does not bind the session key")
	}
	if between != nil {
		between()
	}
	_, err = anon.auth.FinishWebAuthnLogin(ctx, req(&symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: b.Msg.GetChallengeId(),
		AssertionJson: key.assert(b.Msg.GetOptionsJson(), c.account[:], nil)}))
	return err
}

// exec runs SQL as the superuser of the test database.
func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Admin.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

// TestHandlerConfig: the session lifetime and the rate limit of public methods come from the configuration; paths
// that name no service are 404.
func TestHandlerConfig(t *testing.T) {
	e := newEnvWith(t, func(c *api.Config) {
		c.SessionTTL = 2 * time.Hour
		c.Public = ratelimit.New(0.0001, 3)
	})
	ctx := context.Background()
	alice := e.signUp("alice") // CreateAccount is public: one token
	s, err := e.st.SessionByToken(ctx, auth16(t, alice.token))
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(s.ExpiresAt); d < 2*time.Hour-time.Minute || d > 2*time.Hour+time.Minute {
		t.Errorf("session lives %v, configured 2h", d)
	}
	anon := e.anonymous()
	_, err = anon.auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "alice"}))
	expect(t, "second public call", err, 0)
	_, err = anon.auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "alice"}))
	expect(t, "third public call", err, 0)
	_, err = anon.auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "alice"}))
	expect(t, "public call beyond the burst", err, connect.CodeResourceExhausted)
	_, err = anon.auth.GetRelyingParty(ctx, req(&symbolonv1.GetRelyingPartyRequest{}))
	expect(t, "GetRelyingParty is limited like every public call", err, connect.CodeResourceExhausted)
	for range 5 { // authenticated methods are not limited by the public limiter
		_, err = alice.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		expect(t, "authenticated call", err, 0)
	}

	for _, path := range []string{"/", "/healthz", "/symbolon.v1.NoService/Method", "/symbolon.v1.AuthService"} {
		res, err := http.Post(e.srv.URL+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, res.StatusCode)
		}
	}
}

func auth16(t *testing.T, token string) []byte {
	t.Helper()
	return auth.TokenHash(must(auth.ParseToken(token)))
}

// TestInputRejections: requests that pass the schema but carry unusable keys or a non-genesis first entry are
// refused before anything is stored.
func TestInputRejections(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	smallOrder := append([]byte{1}, make([]byte, 31)...)
	keys := crypto.GenerateAuthorityKeys()
	notBundle := []byte("not a bundle")
	create := func(change func(*symbolonv1.CreateAccountRequest)) error {
		session := crypto.GenerateSessionKey()
		account, authority := randID(), randID()
		inv := e.invite()
		r := &symbolonv1.CreateAccountRequest{InviteToken: inv, AccountId: account[:], Handle: "bob", AuthorityId: authority[:],
			Bundle: keys.Bundle().Bytes(), SessionKey: session.Public().Bytes(),
			Genesis: &symbolonv1.LogAppend{Seq: 0, EntryHash: randBytes(32), Entry: []byte("genesis")}}
		change(r)
		msg := auth.SignInMessage(origin, r.GetAccountId(), r.GetAuthorityId(), auth.InviteHash(r.GetInviteToken()), r.GetSessionKey())
		r.Signature = must(keys.Sign(auth.LabelSignIn, msg)).Bytes()
		_, err := e.anonymous().auth.CreateAccount(ctx, req(r))
		return err
	}
	expect(t, "genesis at seq 1", create(func(r *symbolonv1.CreateAccountRequest) {
		r.Genesis.Seq, r.Genesis.PrevHash = 1, randBytes(32)
	}), connect.CodeInvalidArgument)
	expect(t, "invalid bundle", create(func(r *symbolonv1.CreateAccountRequest) { r.Bundle = notBundle }), connect.CodeInvalidArgument)
	expect(t, "small-order session key", create(func(r *symbolonv1.CreateAccountRequest) { r.SessionKey = smallOrder }), connect.CodeInvalidArgument)
	if n := countRows(t, e, "select count(*) from app.accounts"); n != 1 {
		t.Errorf("%d accounts after rejected creations", n)
	}

	_, err := alice.machine.RegisterMachine(ctx, req(&symbolonv1.RegisterMachineRequest{MachineId: randBytes(16), Bundle: notBundle}))
	expect(t, "machine with an invalid bundle", err, connect.CodeInvalidArgument)
	_, err = alice.auth.RegisterAuthority(ctx, req(&symbolonv1.RegisterAuthorityRequest{AuthorityId: randBytes(16),
		Kind: symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY, Bundle: notBundle}))
	expect(t, "authority with an invalid bundle", err, connect.CodeInvalidArgument)
	_, err = e.anonymous().machine.FinishMachineSignIn(ctx, req(&symbolonv1.FinishMachineSignInRequest{
		ChallengeId: randBytes(16), Signature: randBytes(64), SessionKey: smallOrder}))
	expect(t, "machine sign-in with a small-order session key", err, connect.CodeInvalidArgument)
}

func countRows(t *testing.T, e *env, sql string) int {
	t.Helper()
	var n int
	if err := e.db.Admin.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestMachineSignInRejects: a machine sign-in fails for an unknown challenge, a signature by other keys, a signature
// for another session key and a machine revoked between begin and finish; a challenge is single use.
func TestMachineSignInRejects(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	machine, keys := alice.registerMachine()
	anon := e.anonymous()
	finish := func(sign *crypto.AuthorityKeys, certified, sent *crypto.SessionKey, before func()) error {
		begin, err := anon.machine.BeginMachineSignIn(ctx, req(&symbolonv1.BeginMachineSignInRequest{AccountId: alice.account[:], MachineId: machine[:]}))
		if err != nil {
			return err
		}
		if before != nil {
			before()
		}
		msg := auth.SignInMessage(origin, alice.account[:], machine[:], begin.Msg.GetChallenge(), certified.Public().Bytes())
		sig := must(sign.Sign(auth.LabelSignIn, msg))
		r := &symbolonv1.FinishMachineSignInRequest{ChallengeId: begin.Msg.GetChallengeId(), Signature: sig.Bytes(), SessionKey: sent.Public().Bytes()}
		if _, err := anon.machine.FinishMachineSignIn(ctx, req(r)); err != nil {
			return err
		}
		_, err = anon.machine.FinishMachineSignIn(ctx, req(r))
		expect(t, "challenge used twice", err, connect.CodeUnauthenticated)
		return nil
	}
	s1, s2 := crypto.GenerateSessionKey(), crypto.GenerateSessionKey()
	expect(t, "valid sign-in", finish(keys, s1, s1, nil), 0)
	expect(t, "signature by other keys", finish(crypto.GenerateAuthorityKeys(), s1, s1, nil), connect.CodeUnauthenticated)
	expect(t, "signature for another session key", finish(keys, s1, s2, nil), connect.CodeUnauthenticated)
	_, err := anon.machine.FinishMachineSignIn(ctx, req(&symbolonv1.FinishMachineSignInRequest{ChallengeId: randBytes(16),
		Signature: randBytes(64), SessionKey: s1.Public().Bytes()}))
	expect(t, "unknown challenge", err, connect.CodeUnauthenticated)
	expect(t, "corrupt stored bundle", finish(keys, s1, s1, func() {
		e.exec("update app.machines set bundle = 'x' where id = $1", machine[:])
	}), connect.CodeInternal)
	old := must(cbor.Marshal(map[string][]byte{"sig_ed": {1}, "sig_ml": {2}, "kem": {3}}))
	expect(t, "stored bundle of version 0.1", finish(keys, s1, s1, func() {
		e.exec("update app.machines set bundle = $2 where id = $1", machine[:], old)
	}), connect.CodeUnimplemented)
	expect(t, "machine revoked between begin and finish", finish(keys, s1, s1, func() {
		must(alice.machine.RevokeMachine(ctx, req(&symbolonv1.RevokeMachineRequest{MachineId: machine[:]})))
	}), connect.CodeUnauthenticated)

	// Requests and responses of machines without a session.
	_, err = anon.machine.CreateMachineRequest(ctx, req(&symbolonv1.CreateMachineRequestRequest{MachineId: randBytes(16),
		AccountId: randBytes(16), Request: []byte("r")}))
	expect(t, "request for an unknown account", err, connect.CodeNotFound)
	_, err = anon.machine.TakeMachineResponse(ctx, req(&symbolonv1.TakeMachineResponseRequest{MachineId: randBytes(16), PollToken: randBytes(32)}))
	expect(t, "response of an unknown request", err, connect.CodeNotFound)
	m2, _ := alice.registerMachine()
	_, err = alice.machine.RegisterMachine(ctx, req(&symbolonv1.RegisterMachineRequest{MachineId: m2[:], Bundle: crypto.GenerateAuthorityKeys().Bundle().Bytes()}))
	expect(t, "machine id registered with another bundle", err, connect.CodeAlreadyExists)
}

// TestCeremonyEdgeCases: storage that changed between begin and finish of a sign-in, and ceremonies that do not
// exist.
func TestCeremonyEdgeCases(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	key := newAuthenticator(t)
	registerPasskey(t, alice, key)
	expect(t, "passkey login", passkeyLogin(alice, key, nil), 0)

	_, err := alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: randBytes(16), AttestationJson: []byte(`{"clientExtensionResults":{}}`)}))
	expect(t, "registration of an unknown ceremony", err, connect.CodeNotFound)

	// A stored authority bundle that no longer parses fails the sign-in without a session.
	authority, keys := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)
	must(alice.signIn(authority, keys))
	e.exec("update app.authorities set bundle = 'x' where id = $1", authority[:])
	_, err = alice.signIn(authority, keys)
	expect(t, "corrupt stored authority bundle", err, connect.CodeInternal)

	// Credentials that change between begin and finish.
	expect(t, "credential removed during the login", passkeyLogin(alice, key, func() {
		e.exec("update app.webauthn_credentials set removed_at = now() where account_id = $1", alice.account[:])
	}), connect.CodeUnauthenticated)
	e.exec("update app.webauthn_credentials set removed_at = null where account_id = $1", alice.account[:])
	expect(t, "credential corrupted during the login", passkeyLogin(alice, key, func() {
		e.exec(`update app.webauthn_credentials set credential = '{"id": 5}' where account_id = $1`, alice.account[:])
	}), connect.CodeInternal)
	expect(t, "login with a corrupt credential", passkeyLogin(alice, key, nil), connect.CodeInternal)
	_, err = alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{}))
	expect(t, "registration next to a corrupt credential", err, connect.CodeInternal)
}

// TestChallengeLimit (OI-39, spec/05 SV-2a): the public begin requests store nothing, so nobody can occupy an
// account's sign-in places from however many addresses; only the challenges of signed-in sessions (passkey
// registration, account deletion) are stored, at most 32 per account.
func TestChallengeLimit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	key := newAuthenticator(t)
	registerPasskey(t, alice, key)
	machine, mkeys := alice.registerMachine()
	anon := e.anonymous()
	for i := range 40 {
		_, err := anon.auth.BeginAuthoritySignIn(ctx, req(&symbolonv1.BeginAuthoritySignInRequest{AccountId: alice.account[:],
			AuthorityId: alice.authority[:]}))
		expect(t, "authority challenge", err, 0)
		_, err = anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: alice.account[:],
			SessionKey: crypto.GenerateSessionKey().Public().Bytes()}))
		expect(t, "passkey login challenge", err, 0)
		_, err = anon.machine.BeginMachineSignIn(ctx, req(&symbolonv1.BeginMachineSignInRequest{AccountId: alice.account[:], MachineId: machine[:]}))
		expect(t, "machine challenge", err, 0)
		if t.Failed() {
			t.Fatalf("begin %d", i)
		}
	}
	var stored int
	if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.auth_challenges").Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("public begins stored %d challenges (%v)", stored, err)
	}
	// The flood blocks no sign-in.
	if _, err := alice.signIn(alice.authority, alice.keys); err != nil {
		t.Fatalf("authority sign-in after the flood: %v", err)
	}
	expect(t, "passkey login after the flood", passkeyLogin(alice, key, nil), 0)
	if _, err := alice.machineSignIn(machine, mkeys); err != nil {
		t.Fatalf("machine sign-in after the flood: %v", err)
	}
	// Challenges of signed-in sessions are stored: 32 per account.
	for i := range 32 {
		if _, err := alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{})); err != nil {
			t.Fatalf("registration challenge %d: %v", i, err)
		}
	}
	_, err := alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{}))
	expect(t, "33rd registration challenge", err, connect.CodeResourceExhausted)
}

// TestMachineGrantBoundaries: a TK envelope needs a grant of the vault to the machine; a machine reads only the
// vaults granted to it.
func TestMachineGrantBoundaries(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	granted, other := randID(), randID()
	for _, v := range []store.ID{granted, other} {
		must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: v[:]})))
	}
	machine, keys := alice.registerMachine()
	must(alice.machine.GrantMachine(ctx, req(&symbolonv1.GrantMachineRequest{VaultId: granted[:], MachineId: machine[:]})))
	_, err := alice.machine.PutMachineEnvelope(ctx, req(&symbolonv1.PutMachineEnvelopeRequest{VaultId: other[:], MachineId: machine[:],
		EnvelopeId: randBytes(16), Payload: []byte("tk")}))
	expect(t, "envelope for a vault not granted to the machine", err, connect.CodePermissionDenied)
	m := must(alice.machineSignIn(machine, keys))
	_, err = m.machine.GetGrantedHeads(ctx, req(&symbolonv1.GetGrantedHeadsRequest{VaultId: other[:]}))
	expect(t, "heads of an ungranted vault", err, connect.CodePermissionDenied)
	_, err = m.machine.GetGrantedHeads(ctx, req(&symbolonv1.GetGrantedHeadsRequest{VaultId: granted[:]}))
	expect(t, "heads of the granted vault", err, 0)
}

// sabotage makes every access of role (app_rw for direct queries, app_owner for the definer functions) to table
// fail with an error the store does not map, until the returned function restores it. A restrictive policy
// calls a function that raises, so the failure is immediate and independent of cached statements.
func (e *env) sabotage(table, role string) func() {
	e.t.Helper()
	e.exec(`create or replace function app.sabotaged() returns boolean language plpgsql set search_path = app, pg_temp
	        as $$ begin raise exception 'sabotaged by the test'; end $$`)
	e.exec("grant execute on function app.sabotaged() to app_rw, app_owner")
	e.exec("create policy sabotage on app." + table + " as restrictive for all to " + role +
		" using (app.sabotaged()) with check (app.sabotaged())")
	return func() { e.exec("drop policy sabotage on app." + table) }
}

// TestStorageFailures: when the database fails a step of a request, the request fails with Internal (details
// only in the log) and returns nothing. Every case first succeeds, then fails with the table broken, so the
// failure is the one injected.
func TestStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	bob := e.signUp("bob")
	key := newAuthenticator(t)
	registerPasskey(t, alice, key)
	deviceAuthority, deviceKeys := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)
	must(alice.acct.PutGossip(ctx, req(&symbolonv1.PutGossipRequest{AuthorityId: alice.authority[:], Record: []byte("g")})))

	// Shared org and vault with bob, a machine with a grant.
	org, vault := orgOf(alice), vaultOf(alice)
	join(alice, bob, org)
	must(alice.share.SetVaultMember(ctx, req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], AccountId: bob.account[:], Role: "read"})))
	machine, mkeys := alice.registerMachine()
	must(alice.machine.GrantMachine(ctx, req(&symbolonv1.GrantMachineRequest{VaultId: vault[:], MachineId: machine[:]})))
	m := must(alice.machineSignIn(machine, mkeys))
	// One row in every table read below: the injected failure is evaluated per row.
	item := randBytes(16)
	must(alice.acct.PutEnvelope(ctx, req(&symbolonv1.PutEnvelopeRequest{EnvelopeId: randBytes(16), Recipient: []byte("r"), Payload: []byte("p")})))
	must(alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], Seq: 0, HeadHash: randBytes(32), Head: []byte("h0")})))
	must(alice.vault.PutItemBlob(ctx, req(&symbolonv1.PutItemBlobRequest{VaultId: vault[:], ItemId: item, Rev: 0, Blob: []byte("b")})))
	must(alice.machine.OpenMachineWindow(ctx, req(&symbolonv1.OpenMachineWindowRequest{})))
	must(e.anonymous().machine.CreateMachineRequest(ctx, req(&symbolonv1.CreateMachineRequestRequest{MachineId: randBytes(16),
		AccountId: alice.account[:], Request: []byte("r")})))
	must(alice.machine.PutMachineEnvelope(ctx, req(&symbolonv1.PutMachineEnvelopeRequest{VaultId: vault[:], MachineId: machine[:],
		EnvelopeId: randBytes(16), Payload: []byte("tk")})))
	must(alice.share.PutVaultEnvelope(ctx, req(&symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:], AccountId: bob.account[:],
		EnvelopeId: randBytes(16), Payload: []byte("tk")})))

	type call func() error
	rpc := func(f func() (any, error)) call { return func() error { _, err := f(); return err } }
	cases := []struct {
		name, table, role string
		do                call
	}{
		// Sign-in and sessions.
		{"authority sign-in: session", "sessions", "app_owner", rpc(func() (any, error) { return alice.signIn(deviceAuthority, deviceKeys) })},
		{"machine sign-in: session", "sessions", "app_owner", rpc(func() (any, error) { return alice.machineSignIn(machine, mkeys) })},
		{"passkey login: credentials", "webauthn_credentials", "app_owner", func() error { return passkeyLogin(alice, key, nil) }},
		{"passkey login: session", "sessions", "app_owner", func() error {
			return passkeyLogin(alice, key, nil)
		}},
		{"passkey registration: handle", "accounts", "app_rw", rpc(func() (any, error) {
			return alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{}))
		})},
		{"passkey registration: credentials", "webauthn_credentials", "app_rw", rpc(func() (any, error) {
			return alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{}))
		})},
		{"sign-out", "sessions", "app_rw", rpc(func() (any, error) {
			return alice.withPrivileges(store.AccountRead).auth.SignOut(ctx, req(&symbolonv1.SignOutRequest{}))
		})},
		// Account data.
		{"account log", "log_entries", "app_rw", rpc(func() (any, error) {
			return alice.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		})},
		{"envelopes", "envelopes", "app_owner", rpc(func() (any, error) {
			return alice.acct.GetEnvelopes(ctx, req(&symbolonv1.GetEnvelopesRequest{Recipient: []byte("r")}))
		})},
		{"gossip", "gossip", "app_rw", rpc(func() (any, error) {
			return alice.acct.GetGossip(ctx, req(&symbolonv1.GetGossipRequest{}))
		})},
		// Vault data.
		{"vault access", "vaults", "app_rw", rpc(func() (any, error) {
			return alice.vault.GetHeads(ctx, req(&symbolonv1.GetHeadsRequest{VaultId: vault[:]}))
		})},
		{"vault log", "log_entries", "app_rw", rpc(func() (any, error) {
			return alice.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
		})},
		{"heads", "vault_heads", "app_rw", rpc(func() (any, error) {
			return alice.vault.GetHeads(ctx, req(&symbolonv1.GetHeadsRequest{VaultId: vault[:]}))
		})},
		{"item blobs", "item_blobs", "app_owner", rpc(func() (any, error) {
			return alice.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: vault[:],
				Refs: []*symbolonv1.ItemRef{{ItemId: item, BlobHash: blobHash("b")}}}))
		})},
		// Machines.
		{"machine requests", "pairing_sessions", "app_rw", rpc(func() (any, error) {
			return alice.machine.ListMachineRequests(ctx, req(&symbolonv1.ListMachineRequestsRequest{}))
		})},
		{"machine window", "machine_windows", "app_owner", rpc(func() (any, error) {
			return alice.machine.OpenMachineWindow(ctx, req(&symbolonv1.OpenMachineWindowRequest{}))
		})},
		{"machines", "machines", "app_rw", rpc(func() (any, error) {
			return alice.machine.ListMachines(ctx, req(&symbolonv1.ListMachinesRequest{}))
		})},
		{"machine access", "machine_grants", "app_owner", rpc(func() (any, error) {
			return m.machine.GetGrantedHeads(ctx, req(&symbolonv1.GetGrantedHeadsRequest{VaultId: vault[:]}))
		})},
		{"machine grants", "machine_grants", "app_rw", rpc(func() (any, error) {
			return m.machine.ListMachineGrants(ctx, req(&symbolonv1.ListMachineGrantsRequest{}))
		})},
		{"machine envelopes", "machine_envelopes", "app_owner", rpc(func() (any, error) {
			return m.machine.GetMachineEnvelopes(ctx, req(&symbolonv1.GetMachineEnvelopesRequest{VaultId: vault[:]}))
		})},
		{"owner log", "log_entries", "app_rw", rpc(func() (any, error) {
			return m.machine.GetOwnerLog(ctx, req(&symbolonv1.GetOwnerLogRequest{}))
		})},
		{"granted vault log", "log_entries", "app_rw", rpc(func() (any, error) {
			return m.machine.GetGrantedVaultLog(ctx, req(&symbolonv1.GetGrantedVaultLogRequest{VaultId: vault[:]}))
		})},
		{"granted heads", "vault_heads", "app_rw", rpc(func() (any, error) {
			return m.machine.GetGrantedHeads(ctx, req(&symbolonv1.GetGrantedHeadsRequest{VaultId: vault[:]}))
		})},
		{"granted item blobs", "item_blobs", "app_owner", rpc(func() (any, error) {
			return m.machine.GetGrantedItemBlobs(ctx, req(&symbolonv1.GetGrantedItemBlobsRequest{VaultId: vault[:],
				Refs: []*symbolonv1.ItemRef{{ItemId: item, BlobHash: blobHash("b")}}}))
		})},
		// Sharing.
		{"peer visibility", "vault_members", "app_owner", rpc(func() (any, error) {
			return alice.share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: bob.account[:]}))
		})},
		{"peer log", "log_entries", "app_rw", rpc(func() (any, error) {
			return alice.share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: bob.account[:]}))
		})},
		{"vault list", "vault_members", "app_rw", rpc(func() (any, error) {
			return bob.share.ListVaults(ctx, req(&symbolonv1.ListVaultsRequest{}))
		})},
		{"vault members", "vault_members", "app_rw", rpc(func() (any, error) {
			return alice.share.ListVaultMembers(ctx, req(&symbolonv1.ListVaultMembersRequest{VaultId: vault[:]}))
		})},
		{"org list", "org_members", "app_rw", rpc(func() (any, error) {
			return bob.share.ListOrgs(ctx, req(&symbolonv1.ListOrgsRequest{}))
		})},
		{"vault envelopes", "vault_envelopes", "app_owner", rpc(func() (any, error) {
			return bob.share.GetVaultEnvelopes(ctx, req(&symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:]}))
		})},
		{"org access", "orgs", "app_rw", rpc(func() (any, error) {
			return alice.share.GetOrgLog(ctx, req(&symbolonv1.GetOrgLogRequest{OrgId: org[:]}))
		})},
		{"org log", "log_entries", "app_rw", rpc(func() (any, error) {
			return alice.share.GetOrgLog(ctx, req(&symbolonv1.GetOrgLogRequest{OrgId: org[:]}))
		})},
		{"org invitations", "org_invites", "app_rw", rpc(func() (any, error) {
			return alice.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.do(); err != nil {
				t.Fatalf("before: %v", err)
			}
			restore := e.sabotage(tc.table, tc.role)
			err := tc.do()
			restore()
			expect(t, "with "+tc.table+" broken for "+tc.role, err, connect.CodeInternal)
		})
	}

	// A passkey registration whose account lookup fails after the ceremony began stores nothing.
	t.Run("passkey registration finish: handle", func(t *testing.T) {
		begin := must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{})))
		restore := e.sabotage("accounts", "app_rw")
		_, err := alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
			ChallengeId: begin.Msg.GetChallengeId(), AttestationJson: newAuthenticator(t).attest(begin.Msg.GetOptionsJson(), nil)}))
		restore()
		expect(t, "finish", err, connect.CodeInternal)
	})
}
