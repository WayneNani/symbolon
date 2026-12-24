package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// TestCreateAccountIsAtomic: every step of the account creation runs in one transaction. A failure in any step
// leaves no account behind and the invite unused, so the same invite still works afterwards.
func TestCreateAccountIsAtomic(t *testing.T) {
	w := newWorld(t)
	base := w.newAccount("alice")
	for _, tc := range []struct {
		name   string
		change func(*store.NewAccount)
		want   error
	}{
		{"unknown invite", func(a *store.NewAccount) { a.InviteHash = rnd(32) }, store.ErrInvite},
		{"handle format", func(a *store.NewAccount) { a.Handle = "A" }, store.ErrInvalid},
		{"empty authority bundle", func(a *store.NewAccount) { a.Bundle = nil }, store.ErrInvalid},
		{"authority kid size", func(a *store.NewAccount) { a.Kid = rnd(31) }, store.ErrInvalid},
		{"genesis with a predecessor", func(a *store.NewAccount) { a.Genesis.PrevHash = rnd(32) }, store.ErrInvalid},
		{"genesis not at 0", func(a *store.NewAccount) { a.Genesis.Seq, a.Genesis.PrevHash = 1, rnd(32) }, store.ErrSequence},
		{"unknown session privilege", func(a *store.NewAccount) { a.Session.Privileges = []string{"admin"} }, store.ErrInvalid},
		{"no session privilege", func(a *store.NewAccount) { a.Session.Privileges = []string{} }, store.ErrInvalid},
		{"session key size", func(a *store.NewAccount) { a.Session.SessionKey = rnd(33) }, store.ErrInvalid},
	} {
		a := base
		tc.change(&a)
		_, err := w.st.CreateAccount(w.ctx, a)
		is(t, tc.name, err, tc.want)
	}
	// A handle the database cannot even encode (NUL) fails as well.
	a := base
	a.Handle = "ali\x00ce"
	_, err := w.st.CreateAccount(w.ctx, a)
	fails(t, "NUL in handle", err)

	if n := w.count("select count(*) from app.accounts"); n != 0 {
		t.Fatalf("%d accounts left by failed creations", n)
	}
	expires, err := w.st.CreateAccount(w.ctx, base)
	if err != nil {
		t.Fatalf("invite unusable after failed attempts: %v", err)
	}
	if time.Until(expires) <= 0 {
		t.Errorf("session expires at %v", expires)
	}
	again := w.newAccount("alice2")
	again.InviteHash = base.InviteHash
	_, err = w.st.CreateAccount(w.ctx, again)
	is(t, "invite used twice", err, store.ErrInvite)
	taken := w.newAccount("alice")
	_, err = w.st.CreateAccount(w.ctx, taken)
	is(t, "handle taken", err, store.ErrConflict)
}

func TestResolveAndHandle(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	id, err := w.st.ResolveAccount(w.ctx, "alice")
	if err != nil || id != alice.id {
		t.Fatalf("ResolveAccount: %v", err)
	}
	_, err = w.st.ResolveAccount(w.ctx, "nobody")
	is(t, "unknown handle", err, store.ErrNotFound)
	_, err = w.st.ResolveAccount(w.ctx, "nul\x00")
	fails(t, "NUL in handle", err)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set disabled_at = now() where id = $1", bob.id[:]); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.ResolveAccount(w.ctx, "bob")
	is(t, "disabled account", err, store.ErrNotFound)

	h, err := w.st.AccountHandle(w.ctx, alice.full)
	if err != nil || h != "alice" {
		t.Errorf("AccountHandle: %q %v", h, err)
	}
	_, err = w.st.AccountHandle(w.ctx, store.Identity{Account: rid(), Privileges: store.AllPrivileges})
	is(t, "handle of an unknown account", err, store.ErrNotFound)
}

// TestSessions: a session is found by its token hash only while it is valid; sign-out ends only the caller's own
// session.
func TestSessions(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	s, err := w.st.SessionByToken(w.ctx, alice.token)
	if err != nil {
		t.Fatal(err)
	}
	if s.Account != alice.id || s.AuthorityID != alice.authority || s.Machine != (store.ID{}) ||
		!bytes.Equal(s.SessionKey, alice.key) || len(s.Privileges) != len(store.AllPrivileges) {
		t.Errorf("session: %+v", s)
	}
	_, err = w.st.SessionByToken(w.ctx, rnd(32))
	is(t, "unknown token", err, store.ErrNotFound)

	reader := rnd(32)
	if _, err := w.st.CreateSession(w.ctx, alice.id, store.NewSession{TokenHash: reader, Method: "authority",
		AuthorityID: alice.authority, SessionKey: rnd(32), Privileges: []string{store.AccountRead}, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.CreateSession(w.ctx, alice.id, store.NewSession{TokenHash: reader, Method: "authority",
		AuthorityID: alice.authority, SessionKey: rnd(32), Privileges: []string{store.AccountRead}, TTL: time.Hour})
	is(t, "token hash reused", err, store.ErrConflict)
	if s, err := w.st.SessionByToken(w.ctx, reader); err != nil || len(s.Privileges) != 1 {
		t.Errorf("reader session: %+v %v", s, err)
	}

	is(t, "bob signs out alice's session", w.st.RevokeSession(w.ctx, bob.full, reader), store.ErrNotFound)
	if _, err := w.st.SessionByToken(w.ctx, reader); err != nil {
		t.Errorf("alice's session ended by bob: %v", err)
	}
	is(t, "sign-out", w.st.RevokeSession(w.ctx, alice.with(store.AccountRead), reader), nil)
	_, err = w.st.SessionByToken(w.ctx, reader)
	is(t, "revoked session", err, store.ErrNotFound)
	is(t, "second sign-out", w.st.RevokeSession(w.ctx, alice.full, reader), store.ErrNotFound)

	// An expired session is gone as well.
	if _, err := w.db.Admin.Exec(w.ctx, "update app.sessions set expires_at = now() - interval '1 second' where token_hash = $1",
		bob.token); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.SessionByToken(w.ctx, bob.token)
	is(t, "expired session", err, store.ErrNotFound)
}

// TestAuthorities: registering needs account.write; revoking an authority removes its passkey credentials and
// ends the sessions it created; nobody revokes another account's authority.
func TestAuthorities(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	passkey := rid()
	is(t, "register without account.write",
		w.st.RegisterAuthority(w.ctx, alice.with(store.AccountRead), passkey, "passkey", rnd(32), rnd(64)), store.ErrForbidden)
	cred := store.Credential{CredentialID: rnd(16), AuthorityID: passkey, JSON: []byte(`{"id":"x"}`)}
	is(t, "add credential", w.st.AddCredential(w.ctx, alice.full, cred), nil)
	is(t, "register", w.st.RegisterAuthority(w.ctx, alice.full, passkey, "passkey", rnd(32), rnd(64)), nil)
	is(t, "register again", w.st.RegisterAuthority(w.ctx, alice.full, passkey, "passkey", rnd(32), rnd(64)), store.ErrConflict)
	is(t, "unknown kind", w.st.RegisterAuthority(w.ctx, alice.full, rid(), "root", rnd(32), rnd(64)), store.ErrInvalid)

	kind, bundle, err := w.st.SigninAuthority(w.ctx, alice.id, passkey)
	if err != nil || kind != "passkey" || len(bundle) != 64 {
		t.Fatalf("SigninAuthority: %q %d %v", kind, len(bundle), err)
	}
	_, _, err = w.st.SigninAuthority(w.ctx, bob.id, passkey)
	is(t, "authority of another account", err, store.ErrNotFound)

	session := rnd(32)
	if _, err := w.st.CreateSession(w.ctx, alice.id, store.NewSession{TokenHash: session, Method: "authority",
		AuthorityID: passkey, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}

	is(t, "bob revokes alice's authority", w.st.RevokeAuthority(w.ctx, bob.full, passkey), store.ErrNotFound)
	is(t, "revoke without account.write", w.st.RevokeAuthority(w.ctx, alice.with(store.AccountRead), passkey), store.ErrNotFound)
	is(t, "revoke", w.st.RevokeAuthority(w.ctx, alice.full, passkey), nil)
	is(t, "revoke again", w.st.RevokeAuthority(w.ctx, alice.full, passkey), store.ErrNotFound)
	_, _, err = w.st.SigninAuthority(w.ctx, alice.id, passkey)
	is(t, "sign-in with a revoked authority", err, store.ErrNotFound)
	_, err = w.st.SessionByToken(w.ctx, session)
	is(t, "session of a revoked authority", err, store.ErrNotFound)
	if creds, err := w.st.LoginCredentials(w.ctx, alice.id); err != nil || len(creds) != 0 {
		t.Errorf("credential of a revoked authority still usable: %v %v", creds, err)
	}
	if _, err := w.st.SessionByToken(w.ctx, alice.token); err != nil {
		t.Errorf("device session ended with the passkey: %v", err)
	}
}

// TestRevokeCredential (spec/05 RV-6, OI-298): revoking a login-only credential needs account.write, removes the
// credential from sign-in and ends the sessions it signed in; the credential of a passkey authority, a foreign, an
// unknown or an already removed credential is not found.
func TestRevokeCredential(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	passkey := rid()
	loginOnly := store.Credential{CredentialID: rnd(16), JSON: []byte(`{"id":"l"}`)}
	bound := store.Credential{CredentialID: rnd(16), AuthorityID: passkey, JSON: []byte(`{"id":"p"}`)}
	is(t, "login-only credential", w.st.AddCredential(w.ctx, alice.full, loginOnly), nil)
	is(t, "passkey credential", w.st.AddCredential(w.ctx, alice.full, bound), nil)
	is(t, "register", w.st.RegisterAuthority(w.ctx, alice.full, passkey, "passkey", rnd(32), rnd(64)), nil)
	session := rnd(32)
	if _, err := w.st.LoginSession(w.ctx, alice.id, loginOnly, store.NewSession{TokenHash: session, Method: "webauthn",
		CredentialID: loginOnly.CredentialID, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}

	is(t, "bob revokes alice's credential", w.st.RevokeCredential(w.ctx, bob.full, loginOnly.CredentialID), store.ErrNotFound)
	is(t, "revoke without account.write",
		w.st.RevokeCredential(w.ctx, alice.with(store.AccountRead), loginOnly.CredentialID), store.ErrNotFound)
	is(t, "credential of a passkey authority", w.st.RevokeCredential(w.ctx, alice.full, bound.CredentialID), store.ErrNotFound)
	is(t, "unknown credential", w.st.RevokeCredential(w.ctx, alice.full, rnd(16)), store.ErrNotFound)
	if _, err := w.st.SessionByToken(w.ctx, session); err != nil {
		t.Fatalf("session ended by a refused revocation: %v", err)
	}

	is(t, "revoke", w.st.RevokeCredential(w.ctx, alice.full, loginOnly.CredentialID), nil)
	is(t, "revoke again", w.st.RevokeCredential(w.ctx, alice.full, loginOnly.CredentialID), store.ErrNotFound)
	_, err := w.st.SessionByToken(w.ctx, session)
	is(t, "session of the removed credential", err, store.ErrNotFound)
	var revoked bool
	if err := w.db.Admin.QueryRow(w.ctx, "select revoked_at is not null from app.sessions where token_hash = $1",
		session).Scan(&revoked); err != nil || !revoked {
		t.Errorf("session row revoked=%v (%v), want it ended at once", revoked, err)
	}
	creds, err := w.st.LoginCredentials(w.ctx, alice.id)
	if err != nil || len(creds) != 1 || creds[0].AuthorityID != passkey {
		t.Errorf("credentials after the revocation: %v %v, want only the passkey's", creds, err)
	}
	if _, err := w.st.SessionByToken(w.ctx, alice.token); err != nil {
		t.Errorf("device session ended with the credential: %v", err)
	}
	is(t, "register the removed id again", w.st.AddCredential(w.ctx, alice.full, loginOnly), store.ErrConflict)
}

// TestChallenges: a challenge is single use, bound to its kind, and an account has at most 32 open ones.
func TestChallenges(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	c := store.Challenge{ID: rid(), Kind: "authority", Account: alice.id, AuthorityID: alice.authority,
		SessionKey: rnd(32), Challenge: rnd(32), Data: []byte("data")}
	expires, err := w.st.CreateChallenge(w.ctx, c, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(expires); d > 5*time.Minute+time.Second {
		t.Errorf("challenge lives %v, capped at 5 minutes", d)
	}
	_, err = w.st.TakeChallenge(w.ctx, c.ID, "webauthn-login")
	is(t, "other kind", err, store.ErrNotFound)
	_, err = w.st.TakeChallenge(w.ctx, c.ID, "auth\x00rity")
	fails(t, "NUL in kind", err)
	got, err := w.st.TakeChallenge(w.ctx, c.ID, "authority")
	if err != nil || got.Account != alice.id || got.AuthorityID != alice.authority || !bytes.Equal(got.Challenge, c.Challenge) ||
		!bytes.Equal(got.SessionKey, c.SessionKey) || string(got.Data) != "data" {
		t.Fatalf("TakeChallenge: %+v %v", got, err)
	}
	_, err = w.st.TakeChallenge(w.ctx, c.ID, "authority")
	is(t, "second take", err, store.ErrNotFound)

	_, err = w.st.CreateChallenge(w.ctx, store.Challenge{ID: rid(), Kind: "authority", Account: alice.id, Challenge: rnd(31)}, time.Minute)
	is(t, "short challenge", err, store.ErrInvalid)
	for i := range 32 {
		if _, err := w.st.CreateChallenge(w.ctx, store.Challenge{ID: rid(), Kind: "webauthn-login", Account: alice.id,
			Challenge: rnd(32)}, time.Minute); err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
	}
	_, err = w.st.CreateChallenge(w.ctx, store.Challenge{ID: rid(), Kind: "webauthn-login", Account: alice.id, Challenge: rnd(32)}, time.Minute)
	is(t, "33rd open challenge", err, store.ErrRateLimited)
}

// TestChallengeKeys (05 SV-2a): the first read stores the candidate; later candidates are ignored while a key is
// younger than a day; after a day a new key comes first and the old one stays for 10 minutes more.
func TestChallengeKeys(t *testing.T) {
	w := newWorld(t)
	first, second, third := rnd(32), rnd(32), rnd(32)
	keys, err := w.st.ChallengeKeys(w.ctx, first)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Key, first) || keys[0].ID <= 0 {
		t.Fatalf("first read: %+v %v", keys, err)
	}
	keys, err = w.st.ChallengeKeys(w.ctx, second)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Key, first) {
		t.Fatalf("second read: %+v %v", keys, err)
	}
	age := func(d string) {
		t.Helper()
		if _, err := w.db.Admin.Exec(w.ctx, "update app.challenge_keys set created_at = created_at - $1::interval", d); err != nil {
			t.Fatal(err)
		}
	}
	age("1 day")
	keys, err = w.st.ChallengeKeys(w.ctx, third)
	if err != nil || len(keys) != 2 || !bytes.Equal(keys[0].Key, third) || !bytes.Equal(keys[1].Key, first) ||
		keys[0].ID <= keys[1].ID {
		t.Fatalf("after a day: %+v %v", keys, err)
	}
	age("11 minutes") // the first key is now older than a day and 10 minutes
	keys, err = w.st.ChallengeKeys(w.ctx, rnd(32))
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Key, third) {
		t.Fatalf("after the overlap: %+v %v", keys, err)
	}
	_, err = w.st.ChallengeKeys(w.ctx, rnd(31))
	if err != nil {
		t.Fatalf("a short candidate that is not needed: %v", err)
	}
	age("1 day")
	_, err = w.st.ChallengeKeys(w.ctx, rnd(31))
	is(t, "short candidate", err, store.ErrInvalid)
}

// TestUseChallenge (05 SV-2a): a tag is accepted once until it expires.
func TestUseChallenge(t *testing.T) {
	w := newWorld(t)
	tag := rnd(32)
	until := time.Now().Add(5 * time.Minute)
	if fresh, err := w.st.UseChallenge(w.ctx, tag, until); err != nil || !fresh {
		t.Fatalf("first use: %v %v", fresh, err)
	}
	if fresh, err := w.st.UseChallenge(w.ctx, tag, until); err != nil || fresh {
		t.Fatalf("replay: %v %v", fresh, err)
	}
	var expires time.Time
	if err := w.db.Admin.QueryRow(w.ctx, "select expires_at from app.used_challenges where tag = $1", tag).Scan(&expires); err != nil ||
		expires.Before(until) || expires.After(until.Add(time.Minute+time.Second)) {
		t.Fatalf("kept until %v (%v)", expires, err)
	}
	if fresh, err := w.st.UseChallenge(w.ctx, rnd(32), time.Now().Add(time.Hour)); err != nil || !fresh {
		t.Fatalf("far expiry: %v %v", fresh, err)
	}
	if err := w.db.Admin.QueryRow(w.ctx, "select max(expires_at) from app.used_challenges").Scan(&expires); err != nil ||
		time.Until(expires) > 10*time.Minute+time.Second {
		t.Fatalf("kept until %v, capped at 10 minutes (%v)", expires, err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.used_challenges set expires_at = now() - interval '1 second' where tag = $1", tag); err != nil {
		t.Fatal(err)
	}
	if fresh, err := w.st.UseChallenge(w.ctx, rnd(32), until); err != nil || !fresh { // removes the expired tag
		t.Fatalf("another tag: %v %v", fresh, err)
	}
	var n int
	if err := w.db.Admin.QueryRow(w.ctx, "select count(*) from app.used_challenges where tag = $1", tag).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired tag kept: %d %v", n, err)
	}
	_, err := w.st.UseChallenge(w.ctx, rnd(31), until)
	is(t, "short tag", err, store.ErrInvalid)
}

// TestCredentials: passkey credentials are listed for login (pre-authentication) and for the owner only; a
// login records the use and creates a session in one step.
func TestCredentials(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	login := store.Credential{CredentialID: rnd(16), JSON: []byte(`{"n":1}`)}
	is(t, "add without account.write", w.st.AddCredential(w.ctx, alice.with(store.AccountRead), login), store.ErrForbidden)
	is(t, "add", w.st.AddCredential(w.ctx, alice.full, login), nil)
	is(t, "add the same id for bob", w.st.AddCredential(w.ctx, bob.full, login), store.ErrConflict)

	creds, err := w.st.LoginCredentials(w.ctx, alice.id)
	if err != nil || len(creds) != 1 || !bytes.Equal(creds[0].CredentialID, login.CredentialID) || creds[0].AuthorityID != (store.ID{}) {
		t.Fatalf("LoginCredentials: %+v %v", creds, err)
	}
	if mine, err := w.st.AccountCredentials(w.ctx, alice.full); err != nil || len(mine) != 1 {
		t.Errorf("AccountCredentials: %+v %v", mine, err)
	}
	if theirs, err := w.st.AccountCredentials(w.ctx, bob.full); err != nil || len(theirs) != 0 {
		t.Errorf("bob sees credentials: %+v %v", theirs, err)
	}

	token := rnd(32)
	used := store.Credential{CredentialID: login.CredentialID, JSON: []byte(`{"n":2}`)}
	if _, err := w.st.LoginSession(w.ctx, alice.id, used, store.NewSession{TokenHash: token, Method: "webauthn",
		CredentialID: login.CredentialID, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	creds, _ = w.st.LoginCredentials(w.ctx, alice.id)
	if len(creds) != 1 || string(creds[0].JSON) != `{"n": 2}` {
		t.Errorf("use not recorded: %+v", creds)
	}
	if s, err := w.st.SessionByToken(w.ctx, token); err != nil || s.Account != alice.id {
		t.Errorf("login session: %+v %v", s, err)
	}
	_, err = w.st.LoginSession(w.ctx, alice.id, store.Credential{CredentialID: login.CredentialID, JSON: []byte("not json")},
		store.NewSession{TokenHash: rnd(32), Method: "webauthn", SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour})
	fails(t, "credential that is not JSON", err)
}

// TestStoreFailures: the store reports a database it cannot use instead of running without an identity.
func TestStoreFailures(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	// An identity the database cannot store (NUL in a privilege) fails before any query runs.
	_, err := w.st.AccountHandle(w.ctx, store.Identity{Account: alice.id, Privileges: []string{"account.read\x00"}})
	fails(t, "unencodable identity", err)

	st, err := store.Open(w.ctx, w.db.AppURL+"&pool_max_conns=2", false)
	if err != nil {
		t.Fatalf("Open with pool_max_conns: %v", err)
	}
	if err := st.Ping(w.ctx); err != nil {
		t.Fatal(err)
	}
	st.Close()
	_, err = st.ResolveAccount(w.ctx, "alice")
	fails(t, "closed store", err)

	// verify-full passes the TLS rule; the unreachable server then fails the connection.
	for name, err := range map[string]error{
		"Open": func() error {
			_, err := store.Open(w.ctx, "postgres://u@127.0.0.1:1/x?sslmode=verify-full&connect_timeout=1", true)
			return err
		}(),
		"OpenAdmin": func() error {
			_, err := store.OpenAdmin(w.ctx, "postgres://u@127.0.0.1:1/x?sslmode=verify-full&connect_timeout=1", true)
			return err
		}(),
		"MigrationVersion": func() error {
			_, err := store.MigrationVersion(w.ctx, "postgres://u@127.0.0.1:1/x?sslmode=verify-full&connect_timeout=1", true)
			return err
		}(),
		"Migrate": func() error {
			_, err := store.Migrate(w.ctx, "postgres://u@127.0.0.1:1/x?sslmode=disable&connect_timeout=1", false)
			return err
		}(),
		"MigrationVersion of a malformed URL": func() error {
			_, err := store.MigrationVersion(w.ctx, "postgres://u@127.0.0.1:1/x?sslmode=bogus", false)
			return err
		}(),
	} {
		if err == nil {
			t.Errorf("%s: succeeded", name)
		}
	}
}

// TestMigrateAndAdmin: migrating an up-to-date database is a no-op that reports the version; the owner role sees
// counts only.
func TestMigrateAndAdmin(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	v, err := store.Migrate(ctx, db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.MigrationVersion(ctx, db.OwnerURL, false); err != nil || got != v || v < 5 {
		t.Errorf("version %d after migrate, %d (%v) reported", v, got, err)
	}
	a, err := store.OpenAdmin(ctx, db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close(ctx) }()
	if _, err := a.CreateInvite(ctx, rnd(32), time.Hour); err != nil {
		t.Fatal(err)
	}
	_, err = a.CreateInvite(ctx, rnd(31), time.Hour)
	if !errors.Is(err, store.ErrInvalid) {
		t.Errorf("short invite hash: %v", err)
	}
	st, err := a.Status(ctx)
	if err != nil || st.OpenInvites != 1 || st.Accounts != 0 {
		t.Errorf("status: %+v %v", st, err)
	}
}

// TestCheckSchema (docs/betrieb.md, "Upgrade"): the server accepts exactly the schema of its own migrations. One whose
// version app_rw cannot read is older than migration 00040.
func TestCheckSchema(t *testing.T) {
	ctx := context.Background()
	check := func(url string) error {
		st, err := store.Open(ctx, url, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		return st.CheckSchema(ctx)
	}
	db := testdb.New(t)
	if err := check(db.AppURL); err != nil {
		t.Fatalf("schema of today: %v", err)
	}
	for _, step := range []struct {
		sql  string
		want error
	}{
		{"insert into goose_db_version (version_id, is_applied) select max(version_id) + 1, true from goose_db_version", store.ErrSchemaNew},
		{"delete from goose_db_version where version_id >= (select max(version_id) - 1 from goose_db_version)", store.ErrSchemaOld},
		{"delete from goose_db_version", store.ErrSchemaOld},
		{"revoke select (version_id) on goose_db_version from app_rw", store.ErrSchemaOld},
		{"drop table goose_db_version", store.ErrSchemaOld}, // never migrated
	} {
		testdb.Exec(t, db.OwnerURL, step.sql)
		if err := check(db.AppURL); !errors.Is(err, step.want) {
			t.Errorf("after %q: %v", step.sql, err)
		}
	}
	// A database that does not answer is neither.
	st, err := store.Open(ctx, db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := st.CheckSchema(ctx); err == nil || errors.Is(err, store.ErrSchemaOld) || errors.Is(err, store.ErrSchemaNew) {
		t.Errorf("closed pool: %v", err)
	}
}
