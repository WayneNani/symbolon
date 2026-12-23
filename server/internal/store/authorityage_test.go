package store_test

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestAuthorityAgeInDatabase (spec/05 AD-1, migration 00037): the database alone decides which authority may delete an
// account, and the runtime role can neither set nor change the time of a registration.
func TestAuthorityAgeInDatabase(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	added := w.addDevice(alice)

	is(t, "fresh device", w.st.DeleteAccount(w.ctx, alice.full, added), store.ErrTooYoung)
	is(t, "unknown authority", w.st.DeleteAccount(w.ctx, alice.full, rid()), store.ErrForbidden)
	is(t, "bob's authority", w.st.DeleteAccount(w.ctx, alice.full, bob.authority), store.ErrForbidden)
	if from, err := w.st.DeletionAllowedFrom(w.ctx, alice.full, added); err != nil ||
		(time.Until(from)-7*24*time.Hour).Abs() > time.Minute {
		t.Errorf("fresh device: allowed from %v (%v)", from, err)
	}
	if from, err := w.st.DeletionAllowedFrom(w.ctx, alice.full, alice.authority); err != nil || time.Until(from) > 0 {
		t.Errorf("founding device: allowed from %v (%v)", from, err)
	}
	_, err := w.st.DeletionAllowedFrom(w.ctx, alice.full, bob.authority)
	is(t, "bob's authority", err, store.ErrNotFound)

	for _, stmt := range []string{
		"update app.authorities set created_at = now() - interval '8 days'",
		"update app.authorities set kind = 'device'",
		"update app.authorities set bundle = 'x'",
		"insert into app.authorities (account_id, id, kind, kid, bundle, created_at) select account_id, gen_random_uuid(), 'device', sha256('x'), 'b', created_at from app.authorities limit 1",
		"update app.webauthn_credentials set created_at = now()",
		"update app.webauthn_credentials set authority_id = null",
	} {
		tx := w.begin(w.db.AppURL)
		if _, err := tx.Exec(w.ctx, "select set_config('app.account_id', $1, true), set_config('app.privileges', 'account.read,account.write', true)",
			uuidText(alice.id)); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(w.ctx, stmt); err == nil {
			t.Errorf("app_rw may: %s", stmt)
		}
		is(t, "rollback", tx.Rollback(w.ctx), nil)
	}

	// The boundary, and a revocation in progress: the deletion waits for it and is refused.
	w.exec("update app.authorities set created_at = now() - interval '7 days' where id = $1", uidOf(added))
	tx := w.begin(w.db.OwnerURL)
	if _, err := tx.Exec(w.ctx, "update app.authorities set removed_at = now() where id = $1", uidOf(added)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.st.DeleteAccount(w.ctx, alice.full, added) }()
	w.waitBlocked()
	is(t, "commit the revocation", tx.Commit(w.ctx), nil)
	is(t, "deletion that waited", <-done, store.ErrForbidden)
	w.exec("update app.authorities set removed_at = null where id = $1", uidOf(added))
	is(t, "after 7 days", w.st.DeleteAccount(w.ctx, alice.full, added), nil)
}

// TestBoundCredential (spec/05 SK-4, RV-5): one credential per passkey authority, registered before the authority; an
// enrolment that stopped in between is cleaned up by revoking the authority id.
func TestBoundCredential(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	add := func(m *member, authority store.ID) ([]byte, error) {
		id := rnd(16)
		return id, w.st.AddCredential(w.ctx, m.full, store.Credential{CredentialID: id, AuthorityID: authority, JSON: []byte(`{}`)})
	}
	key := rid()
	_, err := add(alice, key)
	is(t, "credential of a new authority", err, nil)
	_, err = add(alice, key)
	is(t, "second credential", err, store.ErrConflict)
	_, err = add(bob, key)
	is(t, "the same id in another account", err, nil)
	is(t, "register", w.st.RegisterAuthority(w.ctx, alice.full, key, "passkey", rnd(32), rnd(64)), nil)
	other := rid()
	is(t, "register without a credential", w.st.RegisterAuthority(w.ctx, alice.full, other, "passkey", rnd(32), rnd(64)), nil)
	_, err = add(alice, other)
	is(t, "credential of a registered authority", err, store.ErrConflict)

	stopped := rid()
	cred, err := add(alice, stopped)
	is(t, "enrolment", err, nil)
	token := rnd(32)
	_, err = w.st.LoginSession(w.ctx, alice.id, store.Credential{CredentialID: cred, JSON: []byte(`{}`)}, store.NewSession{TokenHash: token,
		Method: "webauthn", CredentialID: cred, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour})
	is(t, "sign-in", err, nil)
	is(t, "bob revokes it", w.st.RevokeAuthority(w.ctx, bob.full, stopped), store.ErrNotFound)
	is(t, "revoke the authority that was never registered", w.st.RevokeAuthority(w.ctx, alice.full, stopped), nil)
	is(t, "revoke again", w.st.RevokeAuthority(w.ctx, alice.full, stopped), store.ErrNotFound)
	_, err = w.st.SessionByToken(w.ctx, token)
	is(t, "its session", err, store.ErrNotFound)
	_, _, _, err = w.st.ListAuthorities(w.ctx, alice.full, store.ID{}, nil, -2)
	fails(t, "negative limit", err)
	if as, cs, more, err := w.st.ListAuthorities(w.ctx, alice.with(store.AccountWrite), store.ID{}, nil, 9); err != nil || len(as) != 0 || len(cs) != 1 || more {
		t.Errorf("without account.read: %d authorities, %d credentials, %v (%v)", len(as), len(cs), more, err)
	}
}
