package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// sabotage makes the given command (select, update, all) of roles on table fail with an error the store does not
// map, until the returned function restores it. A restrictive policy calls a function that raises, so the failure
// hits exactly the statements that touch a row of that table; it needs at least one row there.
func (w *world) sabotage(table, command, roles string) func() {
	w.t.Helper()
	for _, sql := range []string{
		`create or replace function app.sabotaged() returns boolean language plpgsql set search_path = app, pg_temp
		 as $$ begin raise exception 'sabotaged by the test'; end $$`,
		"grant execute on function app.sabotaged() to app_rw, app_owner",
		"create policy sabotage on app." + table + " as restrictive for " + command + " to " + roles +
			" using (app.sabotaged())",
	} {
		if _, err := w.db.Admin.Exec(w.ctx, sql); err != nil {
			w.t.Fatal(err)
		}
	}
	return func() {
		if _, err := w.db.Admin.Exec(w.ctx, "drop policy sabotage on app."+table); err != nil {
			w.t.Fatal(err)
		}
	}
}

// TestRevokeAuthorityIsAtomic: when ending the passkey credentials of a revoked authority fails, the revocation
// is rolled back as a whole; the authority, its credential and its session stay usable until a revocation
// succeeds.
func TestRevokeAuthorityIsAtomic(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	passkey := rid()
	is(t, "credential", w.st.AddCredential(w.ctx, alice.full,
		store.Credential{CredentialID: rnd(16), AuthorityID: passkey, JSON: []byte(`{"id":"x"}`)}), nil)
	is(t, "register", w.st.RegisterAuthority(w.ctx, alice.full, passkey, "passkey", rnd(32), rnd(64)), nil)
	session := rnd(32)
	if _, err := w.st.CreateSession(w.ctx, alice.id, store.NewSession{TokenHash: session, Method: "authority",
		AuthorityID: passkey, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}

	restore := w.sabotage("webauthn_credentials", "update", "app_rw")
	err := w.st.RevokeAuthority(w.ctx, alice.full, passkey)
	restore()
	fails(t, "revoke with the credentials broken", err)
	if errorsIsTyped(err) {
		t.Errorf("an injected failure was reported as %v", err)
	}
	if _, _, err := w.st.SigninAuthority(w.ctx, alice.id, passkey); err != nil {
		t.Errorf("authority removed by a failed revocation: %v", err)
	}
	if creds, err := w.st.LoginCredentials(w.ctx, alice.id); err != nil || len(creds) != 1 {
		t.Errorf("credential ended by a failed revocation: %d %v", len(creds), err)
	}
	if _, err := w.st.SessionByToken(w.ctx, session); err != nil {
		t.Errorf("session ended by a failed revocation: %v", err)
	}

	is(t, "revoke", w.st.RevokeAuthority(w.ctx, alice.full, passkey), nil)
	if creds, err := w.st.LoginCredentials(w.ctx, alice.id); err != nil || len(creds) != 0 {
		t.Errorf("credential of a revoked authority: %d %v", len(creds), err)
	}
}

// TestRevokeCredentialIsAtomic: when ending the sessions of a removed login-only credential fails, the removal is
// rolled back as a whole; the credential and its session stay usable until a revocation succeeds (RV-6).
func TestRevokeCredentialIsAtomic(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	cred := store.Credential{CredentialID: rnd(16), JSON: []byte(`{"id":"l"}`)}
	is(t, "credential", w.st.AddCredential(w.ctx, alice.full, cred), nil)
	session := rnd(32)
	if _, err := w.st.LoginSession(w.ctx, alice.id, cred, store.NewSession{TokenHash: session, Method: "webauthn",
		CredentialID: cred.CredentialID, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}

	restore := w.sabotage("sessions", "update", "app_rw")
	err := w.st.RevokeCredential(w.ctx, alice.full, cred.CredentialID)
	restore()
	fails(t, "revoke with the sessions broken", err)
	if errorsIsTyped(err) {
		t.Errorf("an injected failure was reported as %v", err)
	}
	if creds, err := w.st.LoginCredentials(w.ctx, alice.id); err != nil || len(creds) != 1 {
		t.Errorf("credential removed by a failed revocation: %d %v", len(creds), err)
	}
	if _, err := w.st.SessionByToken(w.ctx, session); err != nil {
		t.Errorf("session ended by a failed revocation: %v", err)
	}

	is(t, "revoke", w.st.RevokeCredential(w.ctx, alice.full, cred.CredentialID), nil)
	if _, err := w.st.SessionByToken(w.ctx, session); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("session of the removed credential: %v", err)
	}
}

// errorsIsTyped reports whether err is one of the store's typed errors; an injected database failure must not be
// mistaken for a refusal (for example ErrConflict or ErrNotFound).
func errorsIsTyped(err error) bool {
	for _, typed := range []error{store.ErrForbidden, store.ErrNotFound, store.ErrConflict, store.ErrSequence,
		store.ErrInvalid, store.ErrInvite, store.ErrRateLimited, store.ErrBlocked} {
		if errors.Is(err, typed) {
			return true
		}
	}
	return false
}

// TestRegisterMachineRecheckFailure: registering a machine id again is idempotent only after the store has
// checked that the existing row is the same machine; when that check fails, the call fails instead of reporting
// success or a conflict.
func TestRegisterMachineRecheckFailure(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	m, kid := rid(), rnd(32)
	is(t, "register", w.st.RegisterMachine(w.ctx, alice.full, m, kid, rnd(64)), nil)
	restore := w.sabotage("machines", "select", "app_rw")
	err := w.st.RegisterMachine(w.ctx, alice.full, m, kid, rnd(64))
	restore()
	fails(t, "register again with the check broken", err)
	if errorsIsTyped(err) {
		t.Errorf("an injected failure was reported as %v", err)
	}
	is(t, "register again", w.st.RegisterMachine(w.ctx, alice.full, m, kid, rnd(64)), nil)
}

// TestListOrgProposalsFailures: a failing admin check or a failing read of the proposals fails the list; neither
// is mistaken for a refusal or an empty relay.
func TestListOrgProposalsFailures(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	org := rid()
	is(t, "org", w.st.CreateOrg(w.ctx, alice.full, org), nil)
	is(t, "propose", w.st.PutOrgProposal(w.ctx, alice.full, org, rid(), []byte{1}, time.Now().Add(time.Hour)), nil)
	for _, tc := range []struct{ name, table string }{
		{"admin check", "org_members"},
		{"proposals", "org_proposals"},
	} {
		restore := w.sabotage(tc.table, "select", "app_rw, app_owner")
		list, err := w.st.ListOrgProposals(w.ctx, alice.full, org)
		restore()
		fails(t, tc.name, err)
		if errorsIsTyped(err) || list != nil {
			t.Errorf("%s: %v %v", tc.name, list, err)
		}
	}
	if list, err := w.st.ListOrgProposals(w.ctx, alice.full, org); err != nil || len(list) != 1 {
		t.Fatalf("list after restoring: %d %v", len(list), err)
	}
}

// TestPreviewDeletionFailure: symbolon-admin's preview fails when the blockers cannot be read, rather than
// reporting an account without blockers.
func TestPreviewDeletionFailure(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	is(t, "vault", w.st.CreateVault(w.ctx, alice.full, rid()), nil)
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(w.ctx) })
	if _, err := a.PreviewDeletion(w.ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	restore := w.sabotage("vault_members", "select", "app_owner")
	p, err := a.PreviewDeletion(w.ctx, "alice")
	restore()
	fails(t, "preview with the memberships broken", err)
	if len(p.Blockers) != 0 {
		t.Errorf("blockers %v", p.Blockers)
	}
}
