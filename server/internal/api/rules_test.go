package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// Server rules of spec/05 §17 (SV-5, SV-7), spec/05 §8 (SH-3, server part) and spec/04 §4.1 (AT-12), each checked
// end to end through the handler and the database. The expected hashes are computed here from the spec's labels,
// not with the server's helpers, so a wrong label in the server fails the test.

// specHash is H(LABEL(label) ‖ secret) as the spec writes it.
func specHash(label string, secret []byte) []byte {
	h := crypto.Hash(crypto.Label(label), secret)
	return h[:]
}

// rawToken decodes a base64url token as the server hands it out.
func rawToken(t *testing.T, token string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token %q: %v", token, err)
	}
	return b
}

// dbContains counts the rows of all tables in schema app whose text form contains needle (hex of a byte string or
// plain text), ignoring case. bytea columns render as hex, also inside composite and jsonb values, so a stored secret
// shows up whatever column it went to.
func (e *env) dbContains(t *testing.T, needle string) int {
	t.Helper()
	ctx := context.Background()
	rows, err := e.db.Admin.Query(ctx, `select format('%I.%I', table_schema, table_name) from information_schema.tables
	                                     where table_schema = 'app' and table_type = 'BASE TABLE' order by 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(tables) == 0 {
		t.Fatalf("tables of schema app: %d, %v", len(tables), err)
	}
	total := 0
	for _, table := range tables {
		var n int
		q := "select count(*) from " + table + " x where strpos(lower(x::text), lower($1)) > 0"
		if err := e.db.Admin.QueryRow(ctx, q, needle).Scan(&n); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		total += n
	}
	return total
}

// expectSecretOnlyHashed checks that the database holds hash (positive control of the search) and neither the raw
// secret nor, if given, its text form.
func (e *env) expectSecretOnlyHashed(t *testing.T, what string, raw, hash []byte, text string) {
	t.Helper()
	if n := e.dbContains(t, hex.EncodeToString(hash)); n == 0 {
		t.Errorf("%s: the hash is not stored", what)
	}
	if n := e.dbContains(t, hex.EncodeToString(raw)); n != 0 {
		t.Errorf("%s: the raw secret is stored in %d rows", what, n)
	}
	if text != "" {
		if n := e.dbContains(t, text); n != 0 {
			t.Errorf("%s: the secret's text form is stored in %d rows", what, n)
		}
	}
}

// lives checks that expires lies d from now (within a minute).
func lives(t *testing.T, what string, expires time.Time, d time.Duration) {
	t.Helper()
	if got := time.Until(expires); got < d-time.Minute || got > d+time.Minute {
		t.Errorf("%s: lives %v, want %v", what, got, d)
	}
}

// storedExpiry reads the expiry of the session with the given token from the database.
func (e *env) storedExpiry(t *testing.T, token string) time.Time {
	t.Helper()
	var exp time.Time
	if err := e.db.Admin.QueryRow(context.Background(), "select expires_at from app.sessions where token_hash = $1",
		specHash("session-token", rawToken(t, token))).Scan(&exp); err != nil {
		t.Fatalf("stored session: %v", err)
	}
	return exp
}

// TestRule_SV5_SessionToken: a session token is 32 random bytes; the server stores only H(LABEL("session-token") ‖
// token); a session lives at most 7 days (default 24 hours) and ends earlier when its authority or credential is
// revoked, the account is disabled or the client signs out; there is no refresh.
func TestRule_SV5_SessionToken(t *testing.T) {
	ctx := context.Background()
	alive := func(c *client) error {
		_, err := c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		return err
	}

	t.Run("32 random bytes, stored only as their labelled hash", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		other, err := alice.signIn(alice.authority, alice.keys)
		if err != nil {
			t.Fatal(err)
		}
		raw := rawToken(t, alice.token)
		if len(raw) != 32 {
			t.Fatalf("token of %d bytes", len(raw))
		}
		if bytes.Equal(raw, rawToken(t, other.token)) {
			t.Fatal("two sign-ins got the same token")
		}
		var n int
		if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.sessions where token_hash = $1",
			specHash("session-token", raw)).Scan(&n); err != nil || n != 1 {
			t.Fatalf("sessions under H(LABEL(\"session-token\") ‖ token): %d %v", n, err)
		}
		e.expectSecretOnlyHashed(t, "session token", raw, specHash("session-token", raw), alice.token)
		// Whoever reads the stored hash cannot use it as a token.
		stolen := *alice
		stolen.token = base64.RawURLEncoding.EncodeToString(specHash("session-token", raw))
		stolen.connect()
		expect(t, "the stored hash as token", alive(&stolen), connect.CodeUnauthenticated)
		expect(t, "the real token", alive(alice), 0)
	})

	t.Run("default 24 hours", func(t *testing.T) {
		e := newEnv(t)
		res := e.signUp("alice")
		lives(t, "default", e.storedExpiry(t, res.token), 24*time.Hour)
	})

	t.Run("at most 7 days, also with a longer configured lifetime", func(t *testing.T) {
		e := newEnvWith(t, func(c *api.Config) { c.SessionTTL = 30 * 24 * time.Hour })
		alice := e.signUp("alice")
		lives(t, "CreateAccount", e.storedExpiry(t, alice.token), 7*24*time.Hour)

		anon := e.anonymous()
		begin := must(anon.auth.BeginAuthoritySignIn(ctx, req(&symbolonv1.BeginAuthoritySignInRequest{
			AccountId: alice.account[:], AuthorityId: alice.authority[:]})))
		session := crypto.GenerateSessionKey()
		sig := must(alice.keys.Sign(auth.LabelSignIn, auth.SignInMessage(origin, alice.account[:], alice.authority[:],
			begin.Msg.GetChallenge(), session.Public().Bytes())))
		fin := must(anon.auth.FinishAuthoritySignIn(ctx, req(&symbolonv1.FinishAuthoritySignInRequest{
			ChallengeId: begin.Msg.GetChallengeId(), AuthoritySignature: sig.Bytes(), SessionKey: session.Public().Bytes()})))
		lives(t, "FinishAuthoritySignIn, reported", fin.Msg.GetExpiresAt().AsTime(), 7*24*time.Hour)
		lives(t, "FinishAuthoritySignIn, stored", e.storedExpiry(t, fin.Msg.GetSessionToken()), 7*24*time.Hour)

		machine, mkeys := alice.registerMachine()
		m, err := alice.machineSignIn(machine, mkeys)
		if err != nil {
			t.Fatal(err)
		}
		lives(t, "machine sign-in", e.storedExpiry(t, m.token), 7*24*time.Hour)
	})

	t.Run("ends at its expiry", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		if _, err := e.db.Admin.Exec(ctx, "update app.sessions set expires_at = now() - interval '1 second' where token_hash = $1",
			specHash("session-token", rawToken(t, alice.token))); err != nil {
			t.Fatal(err)
		}
		expect(t, "expired session", alive(alice), connect.CodeUnauthenticated)
	})

	t.Run("ends when its authority is revoked", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		id, keys := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)
		c, err := alice.signIn(id, keys)
		if err != nil {
			t.Fatal(err)
		}
		expect(t, "before the revocation", alive(c), 0)
		must(alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: id[:]})))
		expect(t, "session of the revoked authority", alive(c), connect.CodeUnauthenticated)
		expect(t, "session of another authority", alive(alice), 0)
	})

	t.Run("ends when its credential is revoked", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		passkey := randID()
		full := store.Identity{Account: alice.account, Authority: alice.authority, Privileges: store.AllPrivileges}
		cred := store.Credential{CredentialID: randBytes(16), AuthorityID: passkey, JSON: []byte(`{}`)}
		if err := e.st.AddCredential(ctx, full, cred); err != nil {
			t.Fatal(err)
		}
		if err := e.st.RegisterAuthority(ctx, full, passkey, "passkey", randBytes(32), randBytes(64)); err != nil {
			t.Fatal(err)
		}
		// A passkey login session (as FinishWebAuthnLogin stores it): it names the credential, not the authority.
		token, hash := auth.NewToken()
		session := crypto.GenerateSessionKey()
		if _, err := e.st.LoginSession(ctx, alice.account, cred, store.NewSession{TokenHash: hash, Method: "webauthn",
			CredentialID: cred.CredentialID, SessionKey: session.Public().Bytes(), Privileges: store.AllPrivileges,
			TTL: time.Hour}); err != nil {
			t.Fatal(err)
		}
		c := &client{e: e, account: alice.account, session: session, token: token}
		c.connect()
		expect(t, "passkey session before the revocation", alive(c), 0)
		must(alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: passkey[:]})))
		expect(t, "session of the removed credential", alive(c), connect.CodeUnauthenticated)
		// The session row itself was not revoked (it names no authority): the removed credential ends it.
		var revoked bool
		if err := e.db.Admin.QueryRow(ctx, "select revoked_at is not null from app.sessions where token_hash = $1",
			hash).Scan(&revoked); err != nil || revoked {
			t.Fatalf("passkey session row revoked=%v (%v), want it ended through its credential", revoked, err)
		}
	})

	t.Run("ends when its login-only credential is revoked", func(t *testing.T) {
		// OI-298: a login-only credential (02 §3.5) has no authority; RevokeCredential ends it (RV-6).
		e := newEnv(t)
		alice := e.signUp("alice")
		full := store.Identity{Account: alice.account, Authority: alice.authority, Privileges: store.AllPrivileges}
		cred := store.Credential{CredentialID: randBytes(16), JSON: []byte(`{}`)}
		if err := e.st.AddCredential(ctx, full, cred); err != nil {
			t.Fatal(err)
		}
		token, hash := auth.NewToken()
		session := crypto.GenerateSessionKey()
		if _, err := e.st.LoginSession(ctx, alice.account, cred, store.NewSession{TokenHash: hash, Method: "webauthn",
			CredentialID: cred.CredentialID, SessionKey: session.Public().Bytes(), Privileges: store.AllPrivileges,
			TTL: time.Hour}); err != nil {
			t.Fatal(err)
		}
		c := &client{e: e, account: alice.account, session: session, token: token}
		c.connect()
		expect(t, "login-only session before the revocation", alive(c), 0)
		must(alice.auth.RevokeCredential(ctx, req(&symbolonv1.RevokeCredentialRequest{CredentialId: cred.CredentialID})))
		expect(t, "session of the removed login-only credential", alive(c), connect.CodeUnauthenticated)
		expect(t, "session of the device", alive(alice), 0)
		var revoked bool
		if err := e.db.Admin.QueryRow(ctx, "select revoked_at is not null from app.sessions where token_hash = $1",
			hash).Scan(&revoked); err != nil || !revoked {
			t.Fatalf("login-only session row revoked=%v (%v), want it ended at once", revoked, err)
		}
	})

	t.Run("ends when the account is disabled", func(t *testing.T) {
		// OI-299: the operator disables an account with symbolon-admin account disable (store.Admin).
		e := newEnv(t)
		alice, bob := e.signUp("alice"), e.signUp("bob")
		owner, err := store.OpenAdmin(ctx, e.db.OwnerURL, false)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = owner.Close(ctx) }()
		if s, err := owner.SetAccountDisabled(ctx, bob.account, true); err != nil || !s.Changed || s.Ended != 1 {
			t.Fatalf("disable: %+v %v", s, err)
		}
		expect(t, "session of the disabled account", alive(bob), connect.CodeUnauthenticated)
		expect(t, "session of another account", alive(alice), 0)
		_, err = bob.signIn(bob.authority, bob.keys)
		expect(t, "sign-in to the disabled account", err, connect.CodeUnauthenticated)
		_, err = e.anonymous().auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "bob"}))
		expect(t, "the disabled account's handle", err, connect.CodeNotFound)

		if s, err := owner.SetAccountDisabled(ctx, bob.account, false); err != nil || !s.Changed {
			t.Fatalf("enable: %+v %v", s, err)
		}
		expect(t, "a session ended by the disable stays ended", alive(bob), connect.CodeUnauthenticated)
		again, err := bob.signIn(bob.authority, bob.keys)
		if err != nil {
			t.Fatalf("sign-in after the enable: %v", err)
		}
		expect(t, "a new session after the enable", alive(again), 0)
	})

	t.Run("ends when the client signs out", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		other, err := alice.signIn(alice.authority, alice.keys)
		if err != nil {
			t.Fatal(err)
		}
		must(other.auth.SignOut(ctx, req(&symbolonv1.SignOutRequest{})))
		expect(t, "signed-out session", alive(other), connect.CodeUnauthenticated)
		expect(t, "the other session of the account", alive(alice), 0)
	})

	t.Run("no refresh", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		before := e.storedExpiry(t, alice.token)
		for range 3 {
			expect(t, "authenticated call", alive(alice), 0)
		}
		if after := e.storedExpiry(t, alice.token); !after.Equal(before) {
			t.Errorf("using the session moved its expiry from %v to %v", before, after)
		}
		// Signing in again is a new session with a new token; the old one keeps its expiry.
		again, err := alice.signIn(alice.authority, alice.keys)
		if err != nil {
			t.Fatal(err)
		}
		if again.token == alice.token {
			t.Error("a new sign-in returned the old token")
		}
		if after := e.storedExpiry(t, alice.token); !after.Equal(before) {
			t.Errorf("a new sign-in moved the old session's expiry from %v to %v", before, after)
		}
		// The runtime role cannot move an expiry, and no database function does.
		var mayUpdate bool
		if err := e.db.Admin.QueryRow(ctx, "select has_column_privilege('app_rw', 'app.sessions', 'expires_at', 'UPDATE')").
			Scan(&mayUpdate); err != nil || mayUpdate {
			t.Errorf("app_rw may update sessions.expires_at: %v %v", mayUpdate, err)
		}
		count := func(pattern string) int {
			var n int
			if err := e.db.Admin.QueryRow(ctx, `select count(*) from pg_proc
			     where pronamespace = 'app'::regnamespace and prosrc ~* $1`, pattern).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		if count(`insert\s+into\s+app\.sessions[^;]*expires_at`) == 0 {
			t.Fatal("the function search finds no session creation (positive control)")
		}
		if n := count(`update\s+app\.sessions\s+set[^;]*expires_at`); n != 0 {
			t.Errorf("%d database functions move a session's expiry", n)
		}
	})
}

// TestRule_SV7_PollTokens: pairing, confirmation and machine rendezvous hand the creator a random 32-byte poll
// token; the server stores H(LABEL("poll-token") ‖ token) and releases the response only against that token.
func TestRule_SV7_PollTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	anon := e.anonymous()

	type rendezvous struct {
		id       []byte
		poll     []byte
		complete func()
		take     func(poll []byte) (ready bool, response []byte, err error)
	}
	kinds := map[string]func() rendezvous{
		"pairing": func() rendezvous {
			// A pairing request needs an open pairing window (05 PR-11); completing a pairing closes it.
			must(alice.pairing.OpenPairingWindow(ctx, req(&symbolonv1.OpenPairingWindowRequest{})))
			id := randBytes(16)
			res := must(anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: id,
				AccountId: alice.account[:], Request: []byte("U")})))
			return rendezvous{id: id, poll: res.Msg.GetPollToken(),
				complete: func() {
					must(alice.pairing.CompletePairing(ctx, req(&symbolonv1.CompletePairingRequest{PairingId: id, Response: []byte("R")})))
				},
				take: func(poll []byte) (bool, []byte, error) {
					r, err := anon.pairing.TakePairingResponse(ctx, req(&symbolonv1.TakePairingResponseRequest{PairingId: id, PollToken: poll}))
					if err != nil {
						return false, nil, err
					}
					return r.Msg.GetReady(), r.Msg.GetResponse(), nil
				}}
		},
		"confirmation": func() rendezvous {
			id := randBytes(16)
			res := must(alice.pairing.CreateConfirmation(ctx, req(&symbolonv1.CreateConfirmationRequest{ConfirmationId: id,
				Request: []byte("Q")})))
			return rendezvous{id: id, poll: res.Msg.GetPollToken(),
				complete: func() {
					must(alice.pairing.CompleteConfirmation(ctx, req(&symbolonv1.CompleteConfirmationRequest{ConfirmationId: id, Response: []byte("R")})))
				},
				take: func(poll []byte) (bool, []byte, error) {
					r, err := alice.pairing.TakeConfirmationResponse(ctx, req(&symbolonv1.TakeConfirmationResponseRequest{
						ConfirmationId: id, PollToken: poll}))
					if err != nil {
						return false, nil, err
					}
					return r.Msg.GetReady(), r.Msg.GetResponse(), nil
				}}
		},
		"machine": func() rendezvous {
			// A machine request needs an open machine window (05 MA-7); answering it closes the window.
			must(alice.machine.OpenMachineWindow(ctx, req(&symbolonv1.OpenMachineWindowRequest{})))
			id := randBytes(16)
			res := must(anon.machine.CreateMachineRequest(ctx, req(&symbolonv1.CreateMachineRequestRequest{MachineId: id,
				AccountId: alice.account[:], Request: []byte("M")})))
			return rendezvous{id: id, poll: res.Msg.GetPollToken(),
				complete: func() {
					must(alice.machine.CompleteMachineRequest(ctx, req(&symbolonv1.CompleteMachineRequestRequest{MachineId: id, Response: []byte("R")})))
				},
				take: func(poll []byte) (bool, []byte, error) {
					r, err := anon.machine.TakeMachineResponse(ctx, req(&symbolonv1.TakeMachineResponseRequest{MachineId: id, PollToken: poll}))
					if err != nil {
						return false, nil, err
					}
					return r.Msg.GetReady(), r.Msg.GetResponse(), nil
				}}
		},
	}
	for kind, create := range kinds {
		t.Run(kind, func(t *testing.T) {
			r := create()
			if len(r.poll) != 32 {
				t.Fatalf("poll token of %d bytes", len(r.poll))
			}
			if again := create(); bytes.Equal(again.poll, r.poll) {
				t.Fatal("two rendezvous got the same poll token")
			}
			var stored []byte
			if err := e.db.Admin.QueryRow(ctx, "select poll_token_hash from app.pairing_sessions where id = $1", r.id).
				Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stored, specHash("poll-token", r.poll)) {
				t.Fatalf("stored poll hash %x, want H(LABEL(\"poll-token\") ‖ token)", stored)
			}
			e.expectSecretOnlyHashed(t, kind+" poll token", r.poll, stored, "")

			ready, _, err := r.take(r.poll)
			if err != nil || ready {
				t.Fatalf("take before completion: ready %v, %v", ready, err)
			}
			r.complete()
			for name, wrong := range map[string][]byte{
				"another token":                     randBytes(32),
				"the stored hash":                   stored,
				"the hash under the session label":  specHash("session-token", r.poll),
				"the token with one bit flipped":    append([]byte{r.poll[0] ^ 1}, r.poll[1:]...),
				"the token of another rendezvous":   create().poll,
				"the token hashed again as a token": specHash("poll-token", stored),
			} {
				_, resp, err := r.take(wrong)
				expect(t, name, err, connect.CodeNotFound)
				if resp != nil {
					t.Errorf("%s: response %q released", name, resp)
				}
			}
			ready, resp, err := r.take(r.poll)
			if err != nil || !ready || string(resp) != "R" {
				t.Fatalf("take with the poll token: ready %v, %q, %v", ready, resp, err)
			}
		})
	}
}

// TestRule_MA7_MachineWindow (OI-301, 05 MA-7): anyone who knows an account id may send machine requests for it
// (the machine has no session), from as many addresses as a botnet has. The server takes them only while a device
// of the account holds the machine window open, so bots occupy nothing outside it; a window that bots filled is
// replaced when the user starts the approval again; an answered request closes the window. The pairing window
// (PR-11) and the machine window admit only their own kind.
func TestRule_MA7_MachineWindow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	bob := e.signUp("bob")
	request := func(id []byte) (*connect.Response[symbolonv1.CreateMachineRequestResponse], error) {
		return e.anonymous().machine.CreateMachineRequest(ctx, req(&symbolonv1.CreateMachineRequestRequest{MachineId: id,
			AccountId: alice.account[:], Request: []byte("M")}))
	}
	bots := func(what string, n int, want connect.Code) {
		t.Helper()
		for range n {
			_, err := request(randBytes(16))
			expect(t, what, err, want)
		}
	}
	open := func(c *client) time.Time {
		t.Helper()
		return must(c.machine.OpenMachineWindow(ctx, req(&symbolonv1.OpenMachineWindowRequest{}))).Msg.GetExpiresAt().AsTime()
	}
	listed := func() [][]byte {
		t.Helper()
		var ids [][]byte
		for _, r := range must(alice.machine.ListMachineRequests(ctx, req(&symbolonv1.ListMachineRequestsRequest{}))).Msg.GetRequests() {
			ids = append(ids, r.GetMachineId())
		}
		return ids
	}

	// Without a window no request is stored, however many clients send.
	bots("request without a window", 24, connect.CodePermissionDenied)
	if ids := listed(); len(ids) != 0 {
		t.Fatalf("%d requests stored without a window", len(ids))
	}
	// Only a session of the account opens the window; another account's window or the pairing window admit nothing.
	_, err := e.anonymous().machine.OpenMachineWindow(ctx, req(&symbolonv1.OpenMachineWindowRequest{}))
	expect(t, "window without a session", err, connect.CodeUnauthenticated)
	open(bob)
	must(alice.pairing.OpenPairingWindow(ctx, req(&symbolonv1.OpenPairingWindowRequest{})))
	bots("request with bob's window or alice's pairing window", 1, connect.CodePermissionDenied)
	_, err = e.anonymous().pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: randBytes(16),
		AccountId: bob.account[:], Request: []byte("U")}))
	expect(t, "pairing with bob's machine window", err, connect.CodePermissionDenied)

	// The user starts the approval: the window opens for 10 minutes and the machine's request is stored.
	if left := time.Until(open(alice)); left > 10*time.Minute+5*time.Second || left < 9*time.Minute {
		t.Fatalf("window open for %v", left)
	}
	machine := randBytes(16)
	created := must(request(machine))
	// Bots that hit the open window fill at most its 8 places ...
	bots("bots in the window", 7, 0)
	bots("request beyond the window's places", 3, connect.CodeResourceExhausted)
	// ... and starting the approval again opens a new window whose places they do not hold.
	open(alice)
	late := randBytes(16)
	must(request(late))
	// The device lists the newest 8 open requests: the machine that asked in the new window is among them.
	if ids := listed(); len(ids) != 8 || !bytes.Equal(ids[0], late) {
		t.Errorf("listed %d requests, the newest first: %x (want %x)", len(ids), ids, late)
	}
	// Answering a request closes the window; the machine takes its answer with the poll token.
	must(alice.machine.CompleteMachineRequest(ctx, req(&symbolonv1.CompleteMachineRequestRequest{MachineId: machine, Response: []byte("R")})))
	bots("request after the answer", 1, connect.CodePermissionDenied)
	took := must(e.anonymous().machine.TakeMachineResponse(ctx, req(&symbolonv1.TakeMachineResponseRequest{MachineId: machine,
		PollToken: created.Msg.GetPollToken()})))
	if !took.Msg.GetReady() || string(took.Msg.GetResponse()) != "R" {
		t.Fatalf("take: %v %q", took.Msg.GetReady(), took.Msg.GetResponse())
	}
}

// TestRule_AT12_RemovedMemberChunks: a removed member of a shared vault loses server access to the vault's
// attachment chunks with its role; the audited fetch itself checks the role, not only the handler.
func TestRule_AT12_RemovedMemberChunks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	org := orgOf(alice)
	join(alice, bob, org)
	vault, item, att := vaultOf(alice), randID(), randID()
	must(0, putChunk(alice, vault, item, att, 0, smallChunk))
	must(0, commit(alice, vault, att, 1))
	must(0, setMember(alice, vault, bob.account, "read"))

	bobID := store.Identity{Account: bob.account, Authority: bob.authority, Privileges: store.AllPrivileges}
	fetches := func() int {
		var n int
		if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.access_log where kind = 'attachment-chunk' and account_id = $1",
			bob.account).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if c, err := getChunk(bob, vault, att, 0); err != nil || len(c) != smallChunk {
		t.Fatalf("member fetch: %d bytes, %v", len(c), err)
	}
	if c, err := e.st.GetAttachmentChunk(ctx, bobID, vault, att, 0); err != nil || len(c) != smallChunk {
		t.Fatalf("member fetch at the store: %d bytes, %v", len(c), err)
	}
	if n := fetches(); n != 2 {
		t.Fatalf("audited member fetches: %d, want 2", n)
	}

	// Alice removes bob from the vault's mirror; bob keeps his session.
	must(0, setMember(alice, vault, bob.account, ""))
	c, err := getChunk(bob, vault, att, 0)
	expect(t, "removed member fetches a chunk", err, connect.CodePermissionDenied)
	if c != nil {
		t.Errorf("removed member got %d bytes", len(c))
	}
	// Past the handler's check, the database's fetch function refuses as well.
	c, err = e.st.GetAttachmentChunk(ctx, bobID, vault, att, 0)
	if err == nil || c != nil {
		t.Errorf("removed member fetches at the store: %d bytes, %v", len(c), err)
	}
	if n := fetches(); n != 2 {
		t.Errorf("audited fetches after the removal: %d, want still 2", n)
	}
	// Attachments written after the removal are out of reach as well, while the remaining member reads both.
	later := randID()
	must(0, putChunk(alice, vault, item, later, 0, smallChunk))
	must(0, commit(alice, vault, later, 1))
	_, err = getChunk(bob, vault, later, 0)
	expect(t, "removed member fetches a later chunk", err, connect.CodePermissionDenied)
	for _, a := range []store.ID{att, later} {
		if _, err := getChunk(alice, vault, a, 0); err != nil {
			t.Errorf("remaining member: %v", err)
		}
	}
	// Access follows the role: re-added, bob reads again.
	must(0, setMember(alice, vault, bob.account, "read"))
	if _, err := getChunk(bob, vault, att, 0); err != nil {
		t.Errorf("re-added member: %v", err)
	}
}

// TestRule_SH3_OrgInvitations (server part): the server stores H(LABEL("org-invite") ‖ secret) and checks a
// presented secret against it; an org admin creates invitations, at most 32 open per org, valid 7 days,
// redeemable once; the redeemer becomes a mirror member with role invited and admins see who redeemed.
func TestRule_SH3_OrgInvitations(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob, carol, dave := e.signUp("alice"), e.signUp("bob"), e.signUp("carol"), e.signUp("dave")
	org := orgOf(alice)
	create := func(c *client, hash []byte) (store.ID, *symbolonv1.CreateOrgInviteResponse, error) {
		id := randID()
		res, err := c.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: id[:],
			TokenHash: hash}))
		if err != nil {
			return id, nil, err
		}
		return id, res.Msg, nil
	}
	redeem := func(c *client, secret []byte) error {
		_, err := c.share.RedeemOrgInvite(ctx, req(&symbolonv1.RedeemOrgInviteRequest{OrgId: org[:], Secret: secret}))
		return err
	}

	// Stored as the labelled hash; the server hashes the presented secret with the label "org-invite".
	secret := randBytes(16)
	id, res, err := create(alice, specHash("org-invite", secret))
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	var expires time.Time
	if err := e.db.Admin.QueryRow(ctx, "select token_hash, expires_at from app.org_invites where id = $1", id).
		Scan(&stored, &expires); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, specHash("org-invite", secret)) {
		t.Fatalf("stored %x, want H(LABEL(\"org-invite\") ‖ secret)", stored)
	}
	e.expectSecretOnlyHashed(t, "org invitation", secret, stored, "")
	lives(t, "invitation, stored", expires, 7*24*time.Hour)
	lives(t, "invitation, reported", res.GetExpiresAt().AsTime(), 7*24*time.Hour)

	other := randBytes(16)
	if _, _, err := create(alice, specHash("session-token", other)); err != nil {
		t.Fatal(err)
	}
	expect(t, "secret of an invitation stored under another label", redeem(bob, other), connect.CodeNotFound)
	expect(t, "wrong secret", redeem(bob, randBytes(16)), connect.CodeNotFound)

	// Redeemable once.
	expect(t, "redeem", redeem(bob, secret), 0)
	expect(t, "redeem again by another account", redeem(carol, secret), connect.CodeNotFound)
	expect(t, "redeem again by the same account", redeem(bob, secret), connect.CodeNotFound)
	orgs := must(bob.share.ListOrgs(ctx, req(&symbolonv1.ListOrgsRequest{}))).Msg.GetOrgs()
	if len(orgs) != 1 || store.ID(orgs[0].GetId()) != org || orgs[0].GetRole() != "invited" {
		t.Fatalf("redeemer's orgs: %v, want role invited", orgs)
	}
	if orgs := must(carol.share.ListOrgs(ctx, req(&symbolonv1.ListOrgsRequest{}))).Msg.GetOrgs(); len(orgs) != 0 {
		t.Fatalf("second redeemer joined: %v", orgs)
	}
	invites := must(alice.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))).Msg.GetInvites()
	redeemedBy := map[string][]byte{}
	for _, inv := range invites {
		redeemedBy[string(inv.GetInviteId())] = inv.GetRedeemedBy()
	}
	if !bytes.Equal(redeemedBy[string(id[:])], bob.account[:]) {
		t.Fatalf("admin's list: %v, want the invitation redeemed by bob", invites)
	}

	// Only owners and admins create invitations; an invited or admitted member does not.
	_, _, err = create(bob, randBytes(32))
	expect(t, "invited account creates an invitation", err, connect.CodePermissionDenied)
	join(alice, dave, org)
	_, _, err = create(dave, randBytes(32))
	expect(t, "member creates an invitation", err, connect.CodePermissionDenied)

	// Valid 7 days: an expired invitation is not redeemable.
	late := randBytes(16)
	lateID, _, err := create(alice, specHash("org-invite", late))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Admin.Exec(ctx, "update app.org_invites set expires_at = now() - interval '1 second' where id = $1",
		lateID); err != nil {
		t.Fatal(err)
	}
	expect(t, "redeem an expired invitation", redeem(carol, late), connect.CodeNotFound)

	// At most 32 open per org; redeemed and expired invitations are not open. Open now: the one under another label.
	var open []store.ID
	for len(open) < 31 {
		id, _, err := create(alice, randBytes(32))
		if err != nil {
			t.Fatalf("open invitation %d: %v", len(open)+2, err)
		}
		open = append(open, id)
	}
	_, _, err = create(alice, randBytes(32))
	expect(t, "33rd open invitation", err, connect.CodeResourceExhausted)
	if _, err := e.db.Admin.Exec(ctx, "update app.org_invites set expires_at = now() - interval '1 second' where id = $1",
		open[0]); err != nil {
		t.Fatal(err)
	}
	_, _, err = create(alice, specHash("org-invite", late))
	expect(t, "after one of 32 expired", err, 0)
	_, _, err = create(alice, randBytes(32))
	expect(t, "32 open again", err, connect.CodeResourceExhausted)
	expect(t, "redeem one of 32", redeem(carol, late), 0)
	_, _, err = create(alice, randBytes(32))
	expect(t, "after one of 32 was redeemed", err, 0)
	other2 := e.signUp("erin")
	org2 := orgOf(other2)
	_, err = other2.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org2[:], InviteId: randBytes(16),
		TokenHash: randBytes(32)}))
	expect(t, "the limit is per org", err, 0)
}
