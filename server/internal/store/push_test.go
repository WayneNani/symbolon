package store_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// Push subscriptions and delivery (spec/17).

const pushEndpoint = "https://push.example.org/up"

// device returns m's identity as a session of authority a (05 §17).
func (m *member) device(a store.ID) store.Identity {
	return store.Identity{Account: m.id, Authority: a, Privileges: store.AllPrivileges}
}

// addDevice registers a further device authority of m.
func (w *world) addDevice(m *member) store.ID {
	w.t.Helper()
	a := rid()
	is(w.t, "RegisterAuthority", w.st.RegisterAuthority(w.ctx, m.full, a, "device", rnd(32), rnd(64)), nil)
	return a
}

// subscribe registers a subscription for m's device a and returns its id.
func (w *world) subscribe(m *member, a store.ID) store.ID {
	w.t.Helper()
	is(w.t, "RegisterPush", w.st.RegisterPush(w.ctx, m.device(a), pushEndpoint+"/"+hex.EncodeToString(a[:]), rnd(65),
		rnd(16)), nil)
	var id store.ID
	if err := w.db.Admin.QueryRow(w.ctx, "select id from app.push_subscriptions where authority_id = $1", a).Scan(&id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// pending returns the subscriptions marked pending.
func (w *world) pending() map[store.ID]bool {
	w.t.Helper()
	rows, _ := w.db.Admin.Query(w.ctx, "select subscription_id from app.push_delivery where queued_at is not null")
	ids, err := pgx.CollectRows(rows, pgx.RowTo[store.ID])
	if err != nil {
		w.t.Fatal(err)
	}
	out := map[store.ID]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// wantPending checks the pending set and clears it.
func (w *world) wantPending(what string, subs ...store.ID) {
	w.t.Helper()
	got := w.pending()
	if len(got) != len(subs) {
		w.t.Errorf("%s: %d pending, want %d", what, len(got), len(subs))
	}
	for _, s := range subs {
		if !got[s] {
			w.t.Errorf("%s: %x not pending", what, s[:4])
		}
	}
	w.exec("update app.push_delivery set queued_at = null")
}

func TestPushRegister(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	phone := alice.device(alice.authority)
	key, auth := rnd(65), rnd(16)
	is(t, "register", w.st.RegisterPush(w.ctx, phone, pushEndpoint, key, auth), nil)
	ok, err := w.st.PushSubscribed(w.ctx, phone)
	if err != nil || !ok {
		t.Fatalf("subscribed: %v %v", ok, err)
	}
	laptop := w.addDevice(alice)
	if ok, _ := w.st.PushSubscribed(w.ctx, alice.device(laptop)); ok {
		t.Error("another device of the account counts as subscribed")
	}
	if ok, _ := w.st.PushSubscribed(w.ctx, bob.device(alice.authority)); ok {
		t.Error("another account sees the subscription")
	}

	// Re-registering the same subscription changes nothing (no audit row); a new one replaces it and resets delivery.
	audit := func() int {
		return w.count("select count(*) from app.audit_log where table_name = 'push_subscriptions' and op = 'UPDATE'")
	}
	is(t, "register again", w.st.RegisterPush(w.ctx, phone, pushEndpoint, key, auth), nil)
	if audit() != 0 {
		t.Error("unchanged subscription was rewritten")
	}
	w.exec("update app.push_delivery set failures = 3, queued_at = now()")
	is(t, "rotate", w.st.RegisterPush(w.ctx, phone, pushEndpoint+"/new", rnd(65), rnd(16)), nil)
	if audit() != 1 || w.count("select count(*) from app.push_subscriptions") != 1 ||
		w.count("select count(*) from app.push_delivery where failures = 0 and queued_at is null") != 1 {
		t.Error("rotation did not replace the subscription and reset its delivery")
	}

	// Only a full device session of an active device authority subscribes (NT-7).
	is(t, "no authority", w.st.RegisterPush(w.ctx, alice.full, pushEndpoint, key, auth), store.ErrForbidden)
	is(t, "read only", w.st.RegisterPush(w.ctx, store.Identity{Account: alice.id, Authority: alice.authority,
		Privileges: []string{store.AccountRead}}, pushEndpoint, key, auth), store.ErrForbidden)
	is(t, "foreign authority", w.st.RegisterPush(w.ctx, bob.device(alice.authority), pushEndpoint, key, auth), store.ErrForbidden)
	recovery := rid()
	is(t, "recovery authority", w.st.RegisterAuthority(w.ctx, alice.full, recovery, "recovery", rnd(32), rnd(64)), nil)
	is(t, "recovery session", w.st.RegisterPush(w.ctx, alice.device(recovery), pushEndpoint, key, auth), store.ErrForbidden)
	w.exec("update app.authorities set removed_at = now() where id = $1", laptop)
	is(t, "removed device", w.st.RegisterPush(w.ctx, alice.device(laptop), pushEndpoint, key, auth), store.ErrForbidden)
	is(t, "invalid key", w.st.RegisterPush(w.ctx, phone, pushEndpoint, key[:64], auth), store.ErrInvalid)
	is(t, "machine identity", w.st.RegisterPush(w.ctx, store.Identity{Machine: rid(), Authority: alice.authority,
		Privileges: store.AllPrivileges}, pushEndpoint, key, auth), store.ErrForbidden)

	// At most 32 subscriptions per account.
	for range 31 {
		w.subscribe(bob, w.addDevice(bob))
	}
	w.subscribe(bob, bob.authority)
	is(t, "33rd", w.st.RegisterPush(w.ctx, bob.device(w.addDevice(bob)), pushEndpoint, key, auth), store.ErrRateLimited)

	// Unregister deletes the own device's subscription only; without one it succeeds as well.
	is(t, "unregister read only", w.st.UnregisterPush(w.ctx, alice.with(store.AccountRead)), store.ErrForbidden)
	is(t, "unregister", w.st.UnregisterPush(w.ctx, phone), nil)
	is(t, "unregister again", w.st.UnregisterPush(w.ctx, phone), nil)
	if n := w.count("select count(*) from app.push_subscriptions"); n != 32 {
		t.Errorf("%d subscriptions left", n)
	}

	// The export lists subscriptions without endpoint and keys (NT-18).
	w.subscribe(alice, alice.authority)
	doc, err := w.st.ExportAccount(w.ctx, alice.full)
	if err != nil || !strings.Contains(string(doc), `"push_subscriptions": [{"created_at"`) || strings.Contains(string(doc), "push.example.org") {
		t.Errorf("export: %s %v", doc, err)
	}
}

// TestPushTriggers: every write of NT-1 marks exactly the subscriptions of the accounts that can read it, except
// the writing device (NT-3); writes of NT-2 mark nothing; a mark is a flag (coalescing, NT-15).
func TestPushTriggers(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	laptop := w.addDevice(alice)
	aPhone, aLaptop := w.subscribe(alice, alice.authority), w.subscribe(alice, laptop)
	bPhone, cPhone := w.subscribe(bob, bob.authority), w.subscribe(carol, carol.authority)
	w.wantPending("registration")
	phone := alice.device(alice.authority)

	// Account log: the account's other devices.
	prev := genesisHash(w, alice)
	h1, h2 := rnd(32), rnd(32)
	is(t, "append", w.st.AppendLog(w.ctx, phone, store.KindAccount, alice.id, store.LogAppend{Seq: 1, PrevHash: prev,
		EntryHash: h1, Entry: []byte("e")}), nil)
	is(t, "append", w.st.AppendLog(w.ctx, phone, store.KindAccount, alice.id, store.LogAppend{Seq: 2, PrevHash: h1,
		EntryHash: h2, Entry: []byte("e")}), nil)
	if w.count("select count(*) from app.push_delivery where queued_at is not null") != 1 {
		t.Error("two writes, not one mark")
	}
	w.wantPending("account log", aLaptop)
	// A session without an authority (WebAuthn) pings every device.
	is(t, "append", w.st.AppendLog(w.ctx, alice.full, store.KindAccount, alice.id, store.LogAppend{Seq: 3, PrevHash: h2,
		EntryHash: rnd(32), Entry: []byte("e")}), nil)
	w.wantPending("account log without authority", aPhone, aLaptop)

	// Vaults: creation makes the creator a member, log entries and heads ping the members.
	v := rid()
	is(t, "CreateVault", w.st.CreateVault(w.ctx, phone, v), nil)
	w.wantPending("vault created", aLaptop)
	vh := rnd(32)
	is(t, "vault log", w.st.AppendLog(w.ctx, phone, "vault", v, store.LogAppend{Seq: 0, EntryHash: vh, Entry: []byte("g")}), nil)
	w.wantPending("vault log", aLaptop)
	w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')", v, bob.id)
	w.wantPending("added to the vault", bPhone)
	is(t, "head", w.st.PutHead(w.ctx, phone, v, store.Head{Seq: 0, HeadHash: rnd(32), Head: []byte("h")}), nil)
	w.wantPending("head", aLaptop, bPhone)
	w.exec(`insert into app.access_requests (vault_id, id, requester_id, payload, expires_at)
	        values ($1, gen_random_uuid(), $2, 'r', now() + interval '1 day')`, v, carol.id)
	w.wantPending("access request: the vault's admins", aPhone, aLaptop)
	is(t, "blob", w.st.PutItemBlobs(w.ctx, phone, v, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: rid()}, Blob: []byte("b")}), nil)
	w.wantPending("item blob (NT-2)")

	// Envelopes: the recipient account.
	_, err := w.st.PutEnvelope(w.ctx, phone, store.Envelope{ID: rid(), Recipient: rnd(32), Payload: []byte("p")})
	is(t, "envelope", err, nil)
	w.wantPending("envelope", aLaptop)
	_, err = w.st.PutVaultEnvelope(w.ctx, phone, v, bob.id, store.VaultEnvelope{ID: rid(), LogSeq: 0, Payload: []byte("p")})
	is(t, "vault envelope", err, nil)
	w.wantPending("vault envelope", bPhone)

	// Orgs: members, the org log, the relay for owners and admins.
	o := w.org(alice, map[*member]string{bob: "member"})
	w.wantPending("org", aPhone, aLaptop, bPhone) // superuser inserts carry no authority
	is(t, "org log", w.st.AppendLog(w.ctx, phone, "org", o, store.LogAppend{Seq: 0, EntryHash: rnd(32), Entry: []byte("g")}), nil)
	w.wantPending("org log", aLaptop, bPhone)
	p := rid()
	is(t, "proposal", w.st.PutOrgProposal(w.ctx, phone, o, p, []byte("p"), time.Now().Add(time.Hour)), nil)
	w.wantPending("proposal", aLaptop)
	is(t, "approval", w.st.PutOrgApproval(w.ctx, phone, o, p, []byte("a")), nil)
	is(t, "approval replaced", w.st.PutOrgApproval(w.ctx, phone, o, p, []byte("b")), nil)
	w.wantPending("approval", aLaptop)

	// Confirmation requests ping, pairing rendezvous and gossip do not (NT-2).
	_, err = w.st.CreateConfirmation(w.ctx, phone, rid(), []byte("r"), rnd(32))
	is(t, "confirmation", err, nil)
	w.wantPending("confirmation", aLaptop)
	_, err = w.st.OpenPairingWindow(w.ctx, phone)
	is(t, "pairing window", err, nil)
	_, err = w.st.CreatePairing(w.ctx, rid(), alice.id, []byte("r"), rnd(32))
	is(t, "pairing", err, nil)
	is(t, "gossip", w.st.PutGossip(w.ctx, phone, store.Gossip{Authority: alice.authority, Record: []byte("g")}), nil)
	w.wantPending("pairing and gossip")

	// Emergency access: shares ping the trustees, requests and vetoes the owner and the trustees, releases the
	// requester.
	ea, _ := w.emergencyAuthority(alice)
	w.wantPending("emergency authority")
	w.knows(alice, bob, carol)
	is(t, "setup", w.st.CreateEmergencySetup(w.ctx, phone, setup(ea, bob, carol)), nil)
	w.wantPending("shares", bPhone, cPhone)
	req := rid()
	_, err = w.st.CreateEmergencyRequest(w.ctx, bob.device(bob.authority), req, alice.id, ea, []byte("r"))
	is(t, "request", err, nil)
	w.wantPending("request", aPhone, aLaptop, cPhone)
	w.exec("insert into app.emergency_releases (request_id, trustee_id, idx, envelope) values ($1, $2, 2, 'e')", req, carol.id)
	w.wantPending("release", bPhone)
	is(t, "veto", w.st.VetoEmergencyRequest(w.ctx, phone, req), nil)
	w.wantPending("veto", aLaptop, bPhone, cPhone)
	w.exec("update app.emergency_requests set request = 'x' where id = $1", req)
	w.wantPending("other update of a request")

	// Removing the device deletes its subscription (NT-11); erasing the account deletes the rest.
	w.exec("update app.authorities set removed_at = now() where id = $1", laptop)
	if w.count("select count(*) from app.push_subscriptions where id = $1", aLaptop) != 0 {
		t.Error("subscription of a removed device kept")
	}
	is(t, "erase", w.st.DeleteAccount(w.ctx, carol.full, carol.authority), nil)
	if w.count("select count(*) from app.push_subscriptions where account_id = $1", carol.id) != 0 {
		t.Error("subscription of an erased account kept")
	}
}

// TestPushClaim: the notifier's claim honours delay, interval and deferral, clears the marks, and runs only
// without an account or machine identity; outcomes reset, count, defer or delete (NT-15, NT-16).
func TestPushClaim(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	sub := w.subscribe(alice, alice.authority)
	mark := func() { w.exec("update app.push_delivery set queued_at = now() - interval '10 seconds'") }
	claim := func(delay, interval time.Duration, limit int) []store.PushTarget {
		t.Helper()
		got, err := w.st.ClaimPush(w.ctx, delay, interval, limit)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if len(claim(0, 0, 64)) != 0 {
		t.Fatal("claimed without a mark")
	}
	mark()
	if len(claim(time.Minute, 0, 64)) != 0 {
		t.Error("claimed before the delay")
	}
	if len(claim(0, 0, 0)) != 0 || len(claim(0, 0, -1)) != 0 {
		t.Error("claimed beyond the limit")
	}
	got := claim(5*time.Second, time.Minute, 64)
	if len(got) != 1 || got[0].ID != sub || got[0].Endpoint == "" || len(got[0].P256dh) != 65 || len(got[0].Auth) != 16 {
		t.Fatalf("claim %+v", got)
	}
	if len(w.pending()) != 0 || len(claim(0, 0, 64)) != 0 {
		t.Error("claim kept the mark")
	}
	mark()
	if len(claim(0, time.Minute, 64)) != 0 {
		t.Error("claimed within the interval")
	}
	w.exec("update app.push_delivery set sent_at = now() - interval '2 minutes'")
	is(t, "deferred", w.st.PushResult(w.ctx, sub, store.PushDeferred, 1500*time.Millisecond), nil)
	if w.count("select count(*) from app.push_delivery where not_before between now() + interval '1 second' and now() + interval '3 seconds'") != 1 {
		t.Error("deferral not rounded up to seconds")
	}
	is(t, "deferred long", w.st.PushResult(w.ctx, sub, store.PushDeferred, 5*time.Hour), nil)
	if len(claim(0, time.Minute, 64)) != 0 {
		t.Error("claimed while deferred")
	}
	if w.count("select count(*) from app.push_delivery where not_before <= now() + interval '1 hour'") != 1 {
		t.Error("deferral above an hour")
	}
	w.exec("update app.push_delivery set not_before = now() - interval '1 second'")
	if len(claim(0, time.Minute, 64)) != 1 {
		t.Error("not claimed after the deferral")
	}

	// The slot of the newest open agent request of the account: machine id and hint (NT-4, spec/23 AG-29).
	ag, bob := w.agentOf(alice), w.agentOf(w.signUp("bob"))
	hint := func(b byte) []byte { return bytes.Repeat([]byte{b}, 1097) }
	slot := func(name string, want []byte) {
		t.Helper()
		w.exec("update app.push_delivery set queued_at = now(), sent_at = null")
		got := claim(0, 0, 64)
		if len(got) != 1 || !bytes.Equal(got[0].Slot, want) {
			t.Errorf("%s: %d claims, slot of %d bytes", name, len(got), len(got[0].Slot))
		}
	}
	slot("without a request", nil)
	ask := func(m store.Identity, h []byte, want error) store.ID {
		t.Helper()
		id := rid()
		_, err := w.st.CreateAgentRequest(w.ctx, m, id, []byte("E"), h)
		is(t, "request", err, want)
		return id
	}
	ask(bob, hint(9), nil)
	ask(ag, hint(1)[1:], store.ErrInvalid)
	slot("another account's", nil)
	old, last := ask(ag, hint(1), nil), ask(ag, hint(2), nil)
	slot("the newest", append(bytes.Clone(ag.Machine[:]), hint(2)...))
	is(t, "decide", w.st.PutAgentDecision(w.ctx, alice.full, last, []byte("D")), nil)
	slot("the newest open", append(bytes.Clone(ag.Machine[:]), hint(1)...))
	w.exec("update app.agent_requests set expires_at = now() - interval '1 second' where id = $1", old)
	slot("expired", nil)
	ask(ag, hint(3), nil)
	ask(ag, nil, nil)
	slot("the newest has none", nil)

	for range 15 {
		is(t, "failed", w.st.PushResult(w.ctx, sub, store.PushFailed, 0), nil)
	}
	is(t, "ok", w.st.PushResult(w.ctx, sub, store.PushOK, 0), nil)
	if w.count("select failures from app.push_delivery") != 0 {
		t.Error("ok did not reset the failures")
	}
	for range 16 {
		is(t, "failed", w.st.PushResult(w.ctx, sub, store.PushFailed, 0), nil)
	}
	if w.count("select count(*) from app.push_subscriptions") != 0 {
		t.Error("16 consecutive failures kept the subscription")
	}
	sub = w.subscribe(alice, alice.authority)
	is(t, "gone", w.st.PushResult(w.ctx, sub, store.PushGone, 0), nil)
	if w.count("select count(*) from app.push_subscriptions") != 0 {
		t.Error("gone kept the subscription")
	}
	is(t, "unknown outcome", w.st.PushResult(w.ctx, sub, "maybe", 0), store.ErrInvalid)

	// Requests never claim: with an account or machine identity the functions refuse.
	conn, err := pgx.Connect(w.ctx, w.db.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, setting := range []string{"app.account_id", "app.machine_id"} {
		for _, q := range []string{"select count(*) from app.claim_push('0', '0', 1)",
			"select count(*) from (select app.push_result(gen_random_uuid(), 'ok', 0)) x"} {
			tx, err := conn.Begin(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(w.ctx, "select set_config($1, $2::uuid::text, true)", setting, alice.id); err != nil {
				t.Fatal(err)
			}
			var n int
			if err := tx.QueryRow(w.ctx, q).Scan(&n); err == nil {
				t.Errorf("%s with %s succeeded", q, setting)
			}
			_ = tx.Rollback(w.ctx)
		}
	}
	// The runtime role reads no endpoint or key and cannot call the internal helper.
	for _, q := range []string{"select endpoint from app.push_subscriptions", "select * from app.push_delivery",
		"select app.push_queue_accounts(array[gen_random_uuid()])"} {
		if _, err := conn.Exec(w.ctx, q); err == nil {
			t.Errorf("%s succeeded", q)
		}
	}
	closed := w.closed()
	_, err = closed.ClaimPush(w.ctx, 0, 0, 1)
	fails(t, "claim on a closed store", err)
}

// TestPushRequestSubmission: a request-link submission pings the devices of the request's owner (17 NT-1, 18 §7).
func TestPushRequestSubmission(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	aPhone := w.subscribe(alice, alice.authority)
	w.subscribe(bob, bob.authority) // not pinged: the request is alice's
	w.wantPending("registration")
	access := rnd(32)
	l := newRequest(2, access)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, l), nil)
	w.wantPending("request created")
	is(t, "submit", w.st.SubmitRequestLink(w.ctx, l.ID, access, nil, rnd(32), rnd(300)), nil)
	w.wantPending("submission", aPhone)
}
