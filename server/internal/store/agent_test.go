package store_test

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// agentOf registers a machine of m and returns its machine-session identity (spec/23 AG-1, AG-2).
func (w *world) agentOf(m *member) store.Identity {
	w.t.Helper()
	id := rid()
	is(w.t, "RegisterMachine", w.st.RegisterMachine(w.ctx, m.full, id, rnd(32), rnd(64)), nil)
	return store.Identity{Account: m.id, Machine: id, Privileges: []string{store.MachineRead, store.AgentRequestPrivilege}}
}

// TestAgentRequests covers the relay of agent requests and decisions (spec/23 §3.1).
func TestAgentRequests(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	dev := w.addDevice(alice)
	sub := w.subscribe(alice, dev)
	w.exec("update app.push_delivery set queued_at = null")
	a1, a2, b1 := w.agentOf(alice), w.agentOf(alice), w.agentOf(bob)

	// Machine sessions carry both privileges.
	token := rnd(32)
	if _, err := w.st.CreateMachineSession(w.ctx, alice.id, a1.Machine, token, rnd(32), time.Hour); err != nil {
		t.Fatal(err)
	}
	if s, err := w.st.SessionByToken(w.ctx, token); err != nil || len(s.Privileges) != 2 ||
		s.Privileges[1] != store.AgentRequestPrivilege {
		t.Fatalf("machine session: %+v %v", s, err)
	}

	r1 := rid()
	exp, err := w.st.CreateAgentRequest(w.ctx, a1, r1, []byte("env1"), nil)
	if err != nil || exp.Before(time.Now().Add(9*time.Minute)) || exp.After(time.Now().Add(11*time.Minute)) {
		t.Fatalf("create: %v %v", exp, err)
	}
	w.wantPending("a request pings the account", sub)
	_, err = w.st.CreateAgentRequest(w.ctx, a1, r1, []byte("again"), nil)
	is(t, "taken id", err, store.ErrConflict)
	_, err = w.st.CreateAgentRequest(w.ctx, store.Identity{Account: alice.id, Machine: a1.Machine,
		Privileges: []string{store.MachineRead}}, rid(), []byte("x"), nil)
	is(t, "without agent.request", err, store.ErrForbidden)
	_, err = w.st.CreateAgentRequest(w.ctx, alice.full, rid(), []byte("x"), nil)
	is(t, "an account session", err, store.ErrForbidden)
	_, err = w.st.CreateAgentRequest(w.ctx, a1, rid(), nil, nil)
	is(t, "empty envelope", err, store.ErrInvalid)

	// Listing: the account's own open requests only.
	list, err := w.st.ListAgentRequests(w.ctx, alice.full)
	if err != nil || len(list) != 1 || list[0].ID != r1 || list[0].Machine != a1.Machine || string(list[0].Envelope) != "env1" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if list, err := w.st.ListAgentRequests(w.ctx, bob.full); err != nil || len(list) != 0 {
		t.Fatalf("bob lists alice's requests: %+v %v", list, err)
	}
	_, err = w.st.ListAgentRequests(w.ctx, alice.with(store.AccountWrite))
	is(t, "list without account.read", err, store.ErrForbidden)
	_, err = w.st.ListAgentRequests(w.ctx, a1)
	is(t, "a machine lists", err, store.ErrForbidden)

	// Decisions: once, by the account, for the requesting machine only.
	ready, _, err := w.st.GetAgentDecision(w.ctx, a1, r1)
	if err != nil || ready {
		t.Fatalf("undecided: %v %v", ready, err)
	}
	_, _, err = w.st.GetAgentDecision(w.ctx, a2, r1)
	is(t, "another machine's request", err, store.ErrNotFound)
	_, _, err = w.st.GetAgentDecision(w.ctx, a1, rid())
	is(t, "unknown request", err, store.ErrNotFound)
	_, _, err = w.st.GetAgentDecision(w.ctx, alice.full, r1)
	is(t, "an account session fetches", err, store.ErrForbidden)
	_, _, err = w.st.GetAgentDecision(w.ctx, store.Identity{Account: alice.id, Machine: a1.Machine,
		Privileges: []string{store.MachineRead}}, r1)
	is(t, "fetch without agent.request", err, store.ErrForbidden)
	is(t, "bob decides", w.st.PutAgentDecision(w.ctx, bob.full, r1, []byte("d")), store.ErrNotFound)
	is(t, "decide without account.write", w.st.PutAgentDecision(w.ctx, alice.with(store.AccountRead), r1, []byte("d")),
		store.ErrForbidden)
	is(t, "a machine decides", w.st.PutAgentDecision(w.ctx, a1, r1, []byte("d")), store.ErrForbidden)
	is(t, "decide", w.st.PutAgentDecision(w.ctx, alice.full, r1, []byte("dec")), nil)
	is(t, "decide again", w.st.PutAgentDecision(w.ctx, alice.full, r1, []byte("dec2")), store.ErrNotFound)
	ready, dec, err := w.st.GetAgentDecision(w.ctx, a1, r1)
	if err != nil || !ready || string(dec) != "dec" {
		t.Fatalf("decided: %v %q %v", ready, dec, err)
	}
	if list, _ := w.st.ListAgentRequests(w.ctx, alice.full); len(list) != 0 {
		t.Fatal("a decided request is still listed")
	}

	// Limits: 4 open per machine, 32 per account.
	for i := 1; i < 4; i++ {
		if _, err := w.st.CreateAgentRequest(w.ctx, a1, rid(), []byte("x"), nil); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	_, err = w.st.CreateAgentRequest(w.ctx, a1, rid(), []byte("x"), nil)
	is(t, "5th open request of a machine", err, store.ErrRateLimited)
	for n := 4; n < 32; n += 4 {
		m := w.agentOf(alice)
		for range 4 {
			if _, err := w.st.CreateAgentRequest(w.ctx, m, rid(), []byte("x"), nil); err != nil {
				t.Fatalf("request %d: %v", n, err)
			}
		}
	}
	_, err = w.st.CreateAgentRequest(w.ctx, a2, rid(), []byte("x"), nil)
	is(t, "33rd open request of the account", err, store.ErrRateLimited)
	if _, err := w.st.CreateAgentRequest(w.ctx, b1, rid(), []byte("x"), nil); err != nil {
		t.Fatalf("bob's agent is not limited by alice's: %v", err)
	}

	// Expiry: an expired request is gone for everyone and purged.
	w.exec("update app.agent_requests set expires_at = now() - interval '1 second' where id = $1", r1)
	_, _, err = w.st.GetAgentDecision(w.ctx, a1, r1)
	is(t, "expired", err, store.ErrNotFound)
	w.purge()
	if n := w.count("select count(*) from app.agent_requests where id = $1", r1); n != 0 {
		t.Fatal("the expired request survived the purge")
	}
	r2 := rid()
	w.exec("delete from app.agent_requests where machine_id = $1", a1.Machine)
	if _, err := w.st.CreateAgentRequest(w.ctx, a1, r2, []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	w.exec("update app.agent_requests set expires_at = now() - interval '1 second' where id = $1", r2)
	is(t, "decide an expired request", w.st.PutAgentDecision(w.ctx, alice.full, r2, []byte("d")), store.ErrNotFound)

	// Revocation deletes the machine's requests; a revoked machine is not listed.
	before := w.count("select count(*) from app.agent_requests where account_id = $1", alice.id)
	is(t, "revoke", w.st.RevokeMachine(w.ctx, alice.full, a1.Machine), nil)
	if w.count("select count(*) from app.agent_requests where machine_id = $1", a1.Machine) != 0 ||
		w.count("select count(*) from app.agent_requests where account_id = $1", alice.id) != before-1 {
		t.Fatal("revocation left the machine's requests")
	}
	if w.count("select count(*) from app.audit_log where table_name = 'agent_requests'") == 0 {
		t.Fatal("agent requests are not audited")
	}
}
