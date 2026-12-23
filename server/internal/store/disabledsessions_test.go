package store_test

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// Sign-ins, rendezvous responses and push pings of a disabled account (spec/05 SV-5, migration 00035).

// signIns returns every way to create a session for m: with an authority, with a login passkey and as a machine.
func (w *world) signIns(m *member) map[string]func(token []byte) error {
	w.t.Helper()
	cred := store.Credential{CredentialID: rnd(16), JSON: []byte(`{}`)}
	is(w.t, "AddCredential", w.st.AddCredential(w.ctx, m.full, cred), nil)
	machine := w.agentOf(m).Machine
	return map[string]func([]byte) error{
		"authority": func(token []byte) error {
			_, err := w.st.CreateSession(w.ctx, m.id, store.NewSession{TokenHash: token, Method: "authority",
				AuthorityID: m.authority, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour})
			return err
		},
		"passkey": func(token []byte) error {
			_, err := w.st.LoginSession(w.ctx, m.id, cred, store.NewSession{TokenHash: token, Method: "webauthn",
				CredentialID: cred.CredentialID, SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour})
			return err
		},
		"machine": func(token []byte) error {
			_, err := w.st.CreateMachineSession(w.ctx, m.id, machine, token, rnd(32), time.Hour)
			return err
		},
	}
}

// TestDisabledAccountSignIn: the last step of a sign-in refuses a disabled account, so that no session waits for the
// enable; sessions that existed before the disable stay ended.
func TestDisabledAccountSignIn(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	op := w.operator()
	for name, signIn := range w.signIns(alice) {
		t.Run(name, func(t *testing.T) {
			before, during, after := rnd(32), rnd(32), rnd(32)
			is(t, "active", signIn(before), nil)
			w.disable(op, alice, true)
			is(t, "disabled", signIn(during), store.ErrNotFound)
			w.disable(op, alice, false)
			for what, token := range map[string][]byte{"ended by the disable": before, "refused": during} {
				_, err := w.st.SessionByToken(w.ctx, token)
				is(t, what, err, store.ErrNotFound)
			}
			is(t, "enabled again", signIn(after), nil)
			_, err := w.st.SessionByToken(w.ctx, after)
			is(t, "session after the enable", err, nil)
		})
	}
	is(t, "unknown account", func() error {
		_, err := w.st.CreateSession(w.ctx, rid(), store.NewSession{TokenHash: rnd(32), Method: "authority",
			AuthorityID: rid(), SessionKey: rnd(32), Privileges: store.AllPrivileges, TTL: time.Hour})
		return err
	}(), store.ErrNotFound)
}

// TestDisabledAccountSignInRace: a sign-in that waits for a disable or an erasure in progress sees it, and a disable
// that waits for a sign-in in progress ends its session. Neither order deadlocks.
func TestDisabledAccountSignInRace(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	op := w.operator()
	signIns := w.signIns(alice)
	done := make(chan error, 1)
	for name, signIn := range signIns {
		t.Run(name, func(t *testing.T) {
			tx := w.begin(w.db.OwnerURL)
			if _, err := tx.Exec(w.ctx, "select app.operator_set_account_disabled($1, true)", uidOf(alice.id)); err != nil {
				t.Fatal(err)
			}
			token := rnd(32)
			go func() { done <- signIn(token) }()
			w.waitBlocked()
			is(t, "commit the disable", tx.Commit(w.ctx), nil)
			is(t, "sign-in that waited for the disable", <-done, store.ErrNotFound)
			w.disable(op, alice, false)
			_, err := w.st.SessionByToken(w.ctx, token)
			is(t, "its session after the enable", err, store.ErrNotFound)
		})
	}

	t.Run("the disable waits", func(t *testing.T) {
		tx := w.begin(w.db.AppURL)
		token := rnd(32)
		if _, err := tx.Exec(w.ctx, "select app.create_session($1, $2, 'authority', $3, null, $4, $5, interval '1 hour')",
			token, uidOf(alice.id), uidOf(alice.authority), rnd(32), store.AllPrivileges); err != nil {
			t.Fatal(err)
		}
		go func() {
			_, err := op.SetAccountDisabled(w.ctx, alice.id, true)
			done <- err
		}()
		w.waitBlocked()
		is(t, "commit the sign-in", tx.Commit(w.ctx), nil)
		is(t, "disable", <-done, nil)
		w.disable(op, alice, false)
		_, err := w.st.SessionByToken(w.ctx, token)
		is(t, "the session after the enable", err, store.ErrNotFound)
	})

	// A passkey login takes the account before the credential, as the erasure does: the login in progress holds the
	// account, the erasure waits for it without holding the credential.
	t.Run("erasure during a passkey login", func(t *testing.T) {
		cred := rnd(16)
		is(t, "AddCredential", w.st.AddCredential(w.ctx, alice.full, store.Credential{CredentialID: cred, JSON: []byte(`{}`)}), nil)
		tx := w.begin(w.db.AppURL)
		if _, err := tx.Exec(w.ctx, "select app.record_credential_use($1, $2, '{}')", uidOf(alice.id), cred); err != nil {
			t.Fatal(err)
		}
		go func() { done <- op.DeleteAccount(w.ctx, "alice") }()
		w.waitBlocked()
		if _, err := tx.Exec(w.ctx, "select app.create_session($1, $2, 'webauthn', null, $3, $4, $5, interval '1 hour')",
			rnd(32), uidOf(alice.id), cred, rnd(32), store.AllPrivileges); err != nil {
			t.Errorf("session of the login: %v", err)
		}
		is(t, "commit the login", tx.Commit(w.ctx), nil)
		is(t, "erasure", <-done, nil)
		for name, signIn := range signIns {
			is(t, name+" after the erasure", signIn(rnd(32)), store.ErrNotFound)
		}
		if n := w.count("select count(*) from app.sessions where account_id = $1", uidOf(alice.id)); n != 0 {
			t.Errorf("%d sessions of an erased account", n)
		}
	})
}

// TestDisabledAccountRendezvous: a waiting response is not handed out while the account is disabled, with the answer
// for an unknown request; afterwards it is, until the request expires.
func TestDisabledAccountRendezvous(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	op := w.operator()
	for _, kind := range []string{store.Pairing, store.MachineRequestKind} {
		t.Run(kind, func(t *testing.T) {
			id, poll := rid(), rnd(32)
			create, window := w.st.CreatePairing, w.st.OpenPairingWindow
			if kind == store.MachineRequestKind {
				create, window = w.st.CreateMachineRequest, w.st.OpenMachineWindow
			}
			_, err := window(w.ctx, alice.full)
			is(t, "window", err, nil)
			_, err = create(w.ctx, id, alice.id, []byte("request"), poll)
			is(t, "request", err, nil)
			take := func() (bool, []byte, error) { return w.st.TakeRendezvousResponse(w.ctx, nil, kind, id, poll) }
			w.disable(op, alice, true)
			_, _, err = take()
			is(t, "unanswered, disabled", err, store.ErrNotFound)
			w.disable(op, alice, false)
			is(t, "answer", w.st.CompleteRendezvous(w.ctx, alice.full, kind, id, []byte("response")), nil)
			w.disable(op, alice, true)
			_, _, err = take()
			is(t, "answered, disabled", err, store.ErrNotFound)
			w.disable(op, alice, false)
			if ready, res, err := take(); err != nil || !ready || string(res) != "response" {
				t.Errorf("after the enable: %v %q %v", ready, res, err)
			}
		})
	}
}

// TestDisabledAccountPush: the notifier leaves the marks of a disabled account and does not let them take the place of
// others in its batch; the ping goes out after the enable.
func TestDisabledAccountPush(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	op := w.operator()
	a, b := w.subscribe(alice, alice.authority), w.subscribe(bob, bob.authority)
	w.exec("update app.push_delivery set queued_at = now() - case when subscription_id = $1 then interval '2 minutes' else interval '1 minute' end", uidOf(a))
	w.disable(op, alice, true)
	claim := func(what string, want ...store.ID) {
		t.Helper()
		got, err := w.st.ClaimPush(w.ctx, 0, 0, 1)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%s: %d targets, want %d (%v)", what, len(got), len(want), err)
		}
		for i, id := range want {
			if got[i].ID != id {
				t.Errorf("%s: target %x, want %x", what, got[i].ID, id)
			}
		}
	}
	claim("alice disabled", b)
	claim("nothing else is due")
	w.disable(op, alice, false)
	claim("alice enabled", a)
}
