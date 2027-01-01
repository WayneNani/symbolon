package store_test

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestMachines covers the machine life cycle (spec/05 §10): requests without a session, registration, grants by
// vault admins, TK envelopes, sign-in, machine sessions with read access to granted vaults only, and revocation.
func TestMachines(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")

	// Requests, only while the account's machine window is open (MA-7).
	req := rid()
	_, err := w.st.CreateMachineRequest(w.ctx, req, alice.id, []byte("hello"), rnd(32))
	is(t, "request without a window", err, store.ErrForbidden)
	_, err = w.st.OpenMachineWindow(w.ctx, alice.with(store.AccountRead))
	is(t, "window without account.write", err, store.ErrForbidden)
	_, err = w.st.OpenMachineWindow(w.ctx, store.Identity{})
	is(t, "window without a session", err, store.ErrForbidden)
	if _, err := w.st.OpenMachineWindow(w.ctx, bob.full); err != nil {
		t.Fatal(err)
	}
	if _, err := w.st.OpenPairingWindow(w.ctx, alice.full); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.CreateMachineRequest(w.ctx, req, alice.id, []byte("hello"), rnd(32))
	is(t, "request with bob's window or alice's pairing window", err, store.ErrForbidden)
	if until, err := w.st.OpenMachineWindow(w.ctx, alice.full); err != nil || time.Until(until) > 10*time.Minute+time.Second ||
		time.Until(until) < 9*time.Minute {
		t.Fatalf("OpenMachineWindow: %v %v", until, err)
	}
	if _, err := w.st.CreateMachineRequest(w.ctx, req, alice.id, []byte("hello"), rnd(32)); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.CreateMachineRequest(w.ctx, rid(), rid(), []byte("hello"), rnd(32))
	is(t, "request for an unknown account", err, store.ErrNotFound)
	if open, err := w.st.ListMachineRequests(w.ctx, alice.full); err != nil || len(open) != 1 || open[0].ID != req || string(open[0].Request) != "hello" {
		t.Errorf("ListMachineRequests: %+v %v", open, err)
	}
	if open, err := w.st.ListMachineRequests(w.ctx, bob.full); err != nil || len(open) != 0 {
		t.Errorf("bob sees alice's machine requests: %+v %v", open, err)
	}
	for i := 1; i < 8; i++ {
		if _, err := w.st.CreateMachineRequest(w.ctx, rid(), alice.id, []byte("r"), rnd(32)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	_, err = w.st.CreateMachineRequest(w.ctx, rid(), alice.id, []byte("r"), rnd(32))
	is(t, "9th machine request of the window", err, store.ErrRateLimited)
	// A new window: the 8 requests of the last one (still open) no longer count, and the listing shows the newest.
	if _, err := w.st.OpenMachineWindow(w.ctx, alice.full); err != nil {
		t.Fatal(err)
	}
	late := rid()
	if _, err := w.st.CreateMachineRequest(w.ctx, late, alice.id, []byte("late"), rnd(32)); err != nil {
		t.Fatalf("request in the renewed window: %v", err)
	}
	if open, err := w.st.ListMachineRequests(w.ctx, alice.full); err != nil || len(open) != 8 || open[0].ID != late {
		t.Errorf("ListMachineRequests after the renewal: %d %v", len(open), err)
	}
	// An expired request is no longer listed.
	if _, err := w.db.Admin.Exec(w.ctx, "update app.pairing_sessions set expires_at = now() - interval '1 second' where id = $1",
		late); err != nil {
		t.Fatal(err)
	}
	if open, err := w.st.ListMachineRequests(w.ctx, alice.full); err != nil || len(open) != 8 || open[0].ID == late {
		t.Errorf("ListMachineRequests lists an expired request: %d %v", len(open), err)
	}
	// Answering a request closes the window.
	is(t, "answer", w.st.CompleteRendezvous(w.ctx, alice.full, store.MachineRequestKind, req, []byte("A")), nil)
	_, err = w.st.CreateMachineRequest(w.ctx, rid(), alice.id, []byte("r"), rnd(32))
	is(t, "an answered request closes the window", err, store.ErrForbidden)
	// The window ends with its time, and with the account (disabled or deleted).
	if _, err := w.st.OpenMachineWindow(w.ctx, bob.full); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.machine_windows set expires_at = now() - interval '1 second' where account_id = $1",
		bob.id); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.CreateMachineRequest(w.ctx, rid(), bob.id, []byte("r"), rnd(32))
	is(t, "request after the window expired", err, store.ErrForbidden)
	if _, err := w.st.OpenMachineWindow(w.ctx, bob.full); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set disabled_at = now() where id = $1", bob.id); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := w.db.Admin.QueryRow(w.ctx, "select count(*) from app.machine_windows where account_id = $1", bob.id).Scan(&left); err != nil || left != 0 {
		t.Fatalf("machine window of a disabled account: %d %v", left, err)
	}
	_, err = w.st.OpenMachineWindow(w.ctx, bob.full)
	fails(t, "window of a disabled account", err)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set disabled_at = null where id = $1", bob.id); err != nil {
		t.Fatal(err)
	}

	// Registration: idempotent for the same kid, a conflict for anything else.
	m1, m2, kid := rid(), rid(), rnd(32)
	is(t, "register", w.st.RegisterMachine(w.ctx, alice.full, m1, kid, rnd(64)), nil)
	is(t, "register again", w.st.RegisterMachine(w.ctx, alice.full, m1, kid, rnd(64)), nil)
	is(t, "same id, other kid", w.st.RegisterMachine(w.ctx, alice.full, m1, rnd(32), rnd(64)), store.ErrConflict)
	is(t, "bob takes alice's machine id", w.st.RegisterMachine(w.ctx, bob.full, m1, kid, rnd(64)), store.ErrConflict)
	is(t, "without account.write", w.st.RegisterMachine(w.ctx, alice.with(store.AccountRead), rid(), rnd(32), rnd(64)), store.ErrForbidden)
	is(t, "invalid kid", w.st.RegisterMachine(w.ctx, alice.full, rid(), rnd(3), rnd(64)), store.ErrInvalid)
	is(t, "second machine", w.st.RegisterMachine(w.ctx, alice.full, m2, rnd(32), rnd(64)), nil)

	first, more, err := w.st.ListMachines(w.ctx, alice.full, store.ID{}, 1)
	if err != nil || len(first) != 1 || !more {
		t.Fatalf("first page: %+v %v %v", first, more, err)
	}
	rest, more, err := w.st.ListMachines(w.ctx, alice.full, first[0].ID, 1)
	if err != nil || len(rest) != 1 || more || rest[0].ID == first[0].ID {
		t.Errorf("second page: %+v %v %v", rest, more, err)
	}
	if theirs, _, err := w.st.ListMachines(w.ctx, bob.full, store.ID{}, 9); err != nil || len(theirs) != 0 {
		t.Errorf("bob lists alice's machines: %d %v", len(theirs), err)
	}
	_, _, err = w.st.ListMachines(w.ctx, alice.full, store.ID{}, -2)
	fails(t, "negative limit", err)

	// Grants: only vault admins grant their own machines.
	vault, other := rid(), rid()
	for _, v := range []store.ID{vault, other} {
		if err := w.st.CreateVault(w.ctx, alice.full, v); err != nil {
			t.Fatal(err)
		}
	}
	bobVault := rid()
	if err := w.st.CreateVault(w.ctx, bob.full, bobVault); err != nil {
		t.Fatal(err)
	}
	is(t, "grant", w.st.GrantMachine(w.ctx, alice.full, vault, m1), nil)
	is(t, "grant again", w.st.GrantMachine(w.ctx, alice.full, vault, m1), nil)
	is(t, "bob grants alice's vault", w.st.GrantMachine(w.ctx, bob.full, vault, m1), store.ErrForbidden)
	is(t, "bob grants alice's machine his vault", w.st.GrantMachine(w.ctx, bob.full, bobVault, m1), store.ErrForbidden)
	is(t, "grant without vault.write", w.st.GrantMachine(w.ctx, alice.with(store.VaultRead), other, m1), store.ErrForbidden)

	var cursor int64
	for i := range 3 {
		c, err := w.st.PutMachineEnvelope(w.ctx, alice.full, vault, m1, store.MachineEnvelope{ID: rid(), LogSeq: int64(i), Payload: []byte{byte(i)}})
		if err != nil || c <= cursor {
			t.Fatalf("PutMachineEnvelope %d: %d %v", i, c, err)
		}
		cursor = c
	}
	_, err = w.st.PutMachineEnvelope(w.ctx, bob.full, vault, m1, store.MachineEnvelope{ID: rid(), Payload: []byte("x")})
	is(t, "bob puts a machine envelope", err, store.ErrForbidden)

	// Sign-in and machine session.
	bundle, err := w.st.SigninMachine(w.ctx, alice.id, m1)
	if err != nil || len(bundle) != 64 {
		t.Fatalf("SigninMachine: %d %v", len(bundle), err)
	}
	for name, ids := range map[string][2]store.ID{"unknown machine": {alice.id, rid()}, "other account": {bob.id, m1}} {
		_, err := w.st.SigninMachine(w.ctx, ids[0], ids[1])
		is(t, name, err, store.ErrNotFound)
	}
	token := rnd(32)
	if _, err := w.st.CreateMachineSession(w.ctx, alice.id, m1, token, rnd(32), time.Hour); err != nil {
		t.Fatal(err)
	}
	s, err := w.st.SessionByToken(w.ctx, token)
	if err != nil || s.Machine != m1 || s.Account != alice.id || len(s.Privileges) != 2 || s.Privileges[0] != store.MachineRead {
		t.Fatalf("machine session: %+v %v", s, err)
	}
	machine := store.Identity{Account: alice.id, Machine: m1, Privileges: []string{store.MachineRead}}

	for v, want := range map[store.ID]bool{vault: true, other: false, bobVault: false} {
		if got, err := w.st.MachineAccess(w.ctx, machine, store.ID{}, v); err != nil || got.Vault != want {
			t.Errorf("MachineAccess: %v %v, want %v", got, err, want)
		}
	}
	if grants, err := w.st.ListMachineGrants(w.ctx, machine); err != nil || len(grants) != 1 || grants[0] != vault {
		t.Errorf("ListMachineGrants: %v %v", grants, err)
	}
	page, more, err := w.st.GetMachineEnvelopes(w.ctx, machine, vault, 0, 2)
	if err != nil || len(page) != 2 || !more || page[0].LogSeq != 0 {
		t.Fatalf("machine envelopes: %+v %v %v", page, more, err)
	}
	last, more, err := w.st.GetMachineEnvelopes(w.ctx, machine, vault, page[1].Cursor, 2)
	if err != nil || len(last) != 1 || more || last[0].Cursor != cursor || !bytes.Equal(last[0].Payload, []byte{2}) {
		t.Errorf("last machine envelope: %+v %v %v", last, more, err)
	}
	if e, _, err := w.st.GetMachineEnvelopes(w.ctx, machine, other, 0, 9); err != nil || len(e) != 0 {
		t.Errorf("envelopes of an ungranted vault: %d %v", len(e), err)
	}
	_, _, err = w.st.GetMachineEnvelopes(w.ctx, machine, vault, 0, math.MaxInt32)
	fails(t, "limit beyond the integer range", err)
	// The machine reads; it never writes, and its identity is no account identity.
	is(t, "machine puts a head", w.st.PutHead(w.ctx, machine, vault, store.Head{Seq: 0, HeadHash: rnd(32), Head: []byte("h")}), store.ErrForbidden)
	if _, err := w.st.AccountHandle(w.ctx, machine); err == nil {
		t.Error("machine identity acts as its owner account")
	}

	// Revocation ends sign-in, the session and the grants' effect.
	is(t, "bob revokes alice's machine", w.st.RevokeMachine(w.ctx, bob.full, m1), store.ErrNotFound)
	is(t, "revoke", w.st.RevokeMachine(w.ctx, alice.full, m1), nil)
	is(t, "revoke again", w.st.RevokeMachine(w.ctx, alice.full, m1), store.ErrNotFound)
	_, err = w.st.SigninMachine(w.ctx, alice.id, m1)
	is(t, "sign-in of a revoked machine", err, store.ErrNotFound)
	_, err = w.st.SessionByToken(w.ctx, token)
	is(t, "session of a revoked machine", err, store.ErrNotFound)
	if got, err := w.st.MachineAccess(w.ctx, machine, store.ID{}, vault); err != nil || got.Vault {
		t.Errorf("revoked machine still granted: %v %v", got, err)
	}
	is(t, "re-register a revoked machine", w.st.RegisterMachine(w.ctx, alice.full, m1, kid, rnd(64)), store.ErrConflict)
}
