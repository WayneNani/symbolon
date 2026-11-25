package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// dev returns the member's full identity with its device authority (the IdP records are per authority, IP-11).
func (m *member) dev() store.Identity {
	return store.Identity{Account: m.id, Authority: m.authority, Privileges: store.AllPrivileges}
}

var testMirror = store.OrgIdP{Issuer: "https://idp.example.org/realms/team", ClientID: "symbolon", MaxAge: 3600,
	Group: "team", PolicySeq: 4}

func (w *world) login(m *member, org store.ID, sub byte) (time.Time, error) {
	return w.st.PutIdPLogin(w.ctx, m.dev(), org, store.IdPLogin{Issuer: testMirror.Issuer, ClientID: testMirror.ClientID,
		Subject: append(make([]byte, 31), sub), ValidUntil: time.Now().Add(2 * time.Hour)})
}

// TestIdPGate covers migrations 00025 and 00026 (spec/24 IP-11…IP-16): the mirror (never back to an older policy
// position), the gate in the role functions for the org log and linked vaults (the member's own TK envelopes
// included), logins per device authority with the subject binding, links, the reset and the operator's escape.
func TestIdPGate(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol, dave := w.signUp("alice"), w.signUp("bob"), w.signUp("carol"), w.signUp("dave")
	org := w.org(alice, map[*member]string{bob: "member", carol: "invited"})
	is(t, "org genesis", w.st.AppendLog(w.ctx, alice.dev(), "org", org, store.LogAppend{Seq: 0, EntryHash: rnd(32),
		Entry: []byte("org g")}), nil)
	v := w.shareVault(alice, bob, "read")
	own := w.shareVault(bob, nil, "")

	// Without a mirror nothing is gated and the view is empty.
	view, err := w.st.GetOrgIdP(w.ctx, bob.dev(), org)
	if err != nil || view.IdP != nil {
		t.Fatalf("view without mirror: %+v %v", view, err)
	}
	_, err = w.st.GetOrgIdP(w.ctx, carol.dev(), org)
	is(t, "invited reads the mirror", err, store.ErrForbidden)
	_, err = w.st.GetOrgIdP(w.ctx, dave.dev(), org)
	is(t, "stranger reads the mirror", err, store.ErrForbidden)
	_, err = w.st.IdPMirror(w.ctx, bob.dev(), org)
	is(t, "mirror without one", err, store.ErrNotFound)
	if _, gated, err := w.st.IdPGate(w.ctx, bob.dev(), org, v); err != nil || gated {
		t.Fatalf("gate without mirror: %v %v", gated, err)
	}
	_, err = w.login(bob, org, 1)
	is(t, "login without mirror", err, store.ErrNotFound)

	// Links: a vault admin who is an admitted org member, once.
	is(t, "link by a reader", w.st.LinkVaultOrg(w.ctx, bob.dev(), v, org), store.ErrForbidden)
	is(t, "link by a non-member", w.st.LinkVaultOrg(w.ctx, dave.dev(), v, org), store.ErrForbidden)
	is(t, "link", w.st.LinkVaultOrg(w.ctx, alice.dev(), v, org), nil)
	is(t, "link again", w.st.LinkVaultOrg(w.ctx, alice.dev(), v, org), nil)
	other := w.org(bob, nil)
	is(t, "link own vault", w.st.LinkVaultOrg(w.ctx, bob.dev(), own, other), nil)
	is(t, "move a link", w.st.LinkVaultOrg(w.ctx, bob.dev(), own, org), store.ErrConflict)
	is(t, "link without vault.write", w.st.LinkVaultOrg(w.ctx, alice.with(store.VaultRead), v, org), store.ErrForbidden)

	// The mirror: owners and admins.
	is(t, "member sets", w.st.SetOrgIdP(w.ctx, bob.dev(), org, testMirror), store.ErrForbidden)
	is(t, "set without vault.write", w.st.SetOrgIdP(w.ctx, alice.with(store.VaultRead), org, testMirror), store.ErrForbidden)
	bad := testMirror
	bad.MaxAge = 60
	is(t, "max_age out of range", w.st.SetOrgIdP(w.ctx, alice.dev(), org, bad), store.ErrInvalid)
	is(t, "set", w.st.SetOrgIdP(w.ctx, alice.dev(), org, testMirror), nil)
	m, err := w.st.IdPMirror(w.ctx, bob.dev(), org)
	if err != nil || m != testMirror {
		t.Fatalf("mirror %+v %v", m, err)
	}

	// The gate: no role in the org and the linked vault without a login; unlinked vaults are not affected.
	if g, gated, err := w.st.IdPGate(w.ctx, bob.dev(), org, store.ID{}); err != nil || !gated || g != org {
		t.Fatalf("org gate: %v %v %v", g, gated, err)
	}
	if g, gated, err := w.st.IdPGate(w.ctx, bob.dev(), store.ID{}, v); err != nil || !gated || g != org {
		t.Fatalf("vault gate: %v %v %v", g, gated, err)
	}
	if _, gated, _ := w.st.IdPGate(w.ctx, bob.dev(), store.ID{}, own); gated {
		t.Fatal("a vault linked to an org without mirror is gated")
	}
	if _, gated, _ := w.st.IdPGate(w.ctx, carol.dev(), org, store.ID{}); gated {
		t.Fatal("an invited account is reported as gated")
	}
	if _, gated, _ := w.st.IdPGate(w.ctx, dave.dev(), org, v); gated {
		t.Fatal("a stranger is reported as gated")
	}
	logLen := func(id store.Identity, kind string, log store.ID) int {
		l, _, err := w.st.GetLog(w.ctx, id, kind, log, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	if logLen(bob.dev(), "vault", v) != 0 {
		t.Fatal("gated vault log readable")
	}
	// The member's own TK envelopes of the linked vault are gated too (migration 00026), the metadata included.
	w.exec("insert into app.vault_envelopes (vault_id, account_id, id, log_seq, payload, sender_account) "+
		"values ($1, $2, $3, 0, $4, $5)", v, bob.id, rid(), rnd(16), alice.id)
	if n := w.asSession(bob.dev(), "select count(*) from app.vault_envelopes where vault_id = $1", v); n != 0 {
		t.Fatalf("gated member reads %d own envelopes", n)
	}
	// Org-log reads are not gated (the signed policy names the issuer); the invited account reads the genesis.
	if logLen(bob.dev(), "org", org) != 1 || logLen(alice.dev(), "org", org) != 1 || logLen(carol.dev(), "org", org) != 1 {
		t.Fatal("org log not readable while gated")
	}
	is(t, "gated owner appends to the org log", w.st.AppendLog(w.ctx, alice.dev(), "org", org, store.LogAppend{Seq: 1,
		PrevHash: orgHead(t, w, org), EntryHash: rnd(32), Entry: []byte("org 1")}), store.ErrForbidden)
	if logLen(bob.dev(), "vault", own) != 1 {
		t.Fatal("unlinked vault gated")
	}
	is(t, "gated admin clears", w.st.ClearOrgIdP(w.ctx, alice.dev(), org), store.ErrForbidden)
	is(t, "gated admin resets", w.st.ResetIdPSubject(w.ctx, alice.dev(), org, bob.id), store.ErrForbidden)

	// Logins: device sessions of admitted members, for the mirror's issuer and client id.
	_, err = w.st.PutIdPLogin(w.ctx, bob.full, org, store.IdPLogin{Issuer: testMirror.Issuer,
		ClientID: testMirror.ClientID, Subject: make([]byte, 32), ValidUntil: time.Now().Add(time.Hour)})
	is(t, "login without authority", err, store.ErrForbidden)
	_, err = w.login(carol, org, 1)
	is(t, "invited logs in", err, store.ErrForbidden)
	_, err = w.st.PutIdPLogin(w.ctx, bob.dev(), org, store.IdPLogin{Issuer: "https://other.example.org",
		ClientID: testMirror.ClientID, Subject: make([]byte, 32), ValidUntil: time.Now().Add(time.Hour)})
	is(t, "login for another issuer", err, store.ErrNotFound)
	_, err = w.st.PutIdPLogin(w.ctx, bob.dev(), org, store.IdPLogin{Issuer: testMirror.Issuer,
		ClientID: "other", Subject: make([]byte, 32), ValidUntil: time.Now().Add(time.Hour)})
	is(t, "login for another client", err, store.ErrNotFound)
	_, err = w.st.PutIdPLogin(w.ctx, bob.dev(), org, store.IdPLogin{Issuer: testMirror.Issuer,
		ClientID: testMirror.ClientID, Subject: make([]byte, 32), ValidUntil: time.Now().Add(-time.Minute)})
	is(t, "expired login", err, store.ErrIdPRefused)
	until, err := w.login(bob, org, 1)
	if err != nil || until.After(time.Now().Add(time.Hour+time.Minute)) || until.Before(time.Now().Add(59*time.Minute)) {
		t.Fatalf("login not capped at max_age: %v %v", until, err)
	}
	_, err = w.login(bob, org, 2)
	is(t, "another subject", err, store.ErrIdPRefused)
	if logLen(bob.dev(), "vault", v) != 1 {
		t.Fatal("logged-in member gated")
	}
	if n := w.asSession(bob.dev(), "select count(*) from app.vault_envelopes where vault_id = $1", v); n != 1 {
		t.Fatalf("logged-in member reads %d own envelopes", n)
	}
	if _, gated, _ := w.st.IdPGate(w.ctx, bob.dev(), org, v); gated {
		t.Fatal("logged-in member reported as gated")
	}
	// Another device of bob needs its own login.
	second := rid()
	w.exec("insert into app.authorities (account_id, id, kind, kid, bundle) values ($1, $2, 'device', $3, $4)",
		bob.id, second, rnd(32), rnd(64))
	bob2 := store.Identity{Account: bob.id, Authority: second, Privileges: store.AllPrivileges}
	if logLen(bob2, "vault", v) != 0 {
		t.Fatal("the login of one device opens another")
	}

	// The view.
	view, err = w.st.GetOrgIdP(w.ctx, bob.dev(), org)
	if err != nil || view.IdP == nil || view.ValidUntil.IsZero() || !view.SubjectBound || len(view.Vaults) != 1 ||
		view.Vaults[0] != v || len(view.Members) != 1 || view.Members[0].Account != bob.id {
		t.Fatalf("member view %+v %v", view, err)
	}
	view, _ = w.st.GetOrgIdP(w.ctx, bob2, org)
	if !view.ValidUntil.IsZero() {
		t.Fatal("second device shows the first device's login")
	}
	view, _ = w.st.GetOrgIdP(w.ctx, alice.dev(), org)
	if len(view.Members) != 0 || len(view.Vaults) != 1 {
		t.Fatalf("gated admin sees member logins: %+v", view)
	}
	_, err = w.login(alice, org, 9)
	is(t, "admin logs in", err, nil)
	view, _ = w.st.GetOrgIdP(w.ctx, alice.dev(), org)
	if len(view.Members) != 2 {
		t.Fatalf("admin view %+v", view)
	}

	// Reset of the subject binding by an owner, then another subject binds.
	is(t, "member resets", w.st.ResetIdPSubject(w.ctx, bob.dev(), org, alice.id), store.ErrForbidden)
	is(t, "reset", w.st.ResetIdPSubject(w.ctx, alice.dev(), org, bob.id), nil)
	is(t, "reset again", w.st.ResetIdPSubject(w.ctx, alice.dev(), org, bob.id), store.ErrNotFound)
	_, err = w.login(bob, org, 2)
	is(t, "new subject after reset", err, nil)

	// The same mirror again keeps the logins; a change ends them, a new issuer also the subjects.
	same := testMirror
	same.PolicySeq = 5
	is(t, "same mirror", w.st.SetOrgIdP(w.ctx, alice.dev(), org, same), nil)
	// The mirror never goes back to an older policy position (migration 00026); the same position is a repair.
	older := same
	older.PolicySeq, older.Group = 4, "old"
	is(t, "older policy position", w.st.SetOrgIdP(w.ctx, alice.dev(), org, older), store.ErrSequence)
	if m, _ := w.st.IdPMirror(w.ctx, bob.dev(), org); m != same {
		t.Fatalf("mirror rolled back: %+v", m)
	}
	if w.count("select count(*) from app.idp_logins where org_id = $1", org) != 2 {
		t.Fatal("logins ended by an unchanged mirror")
	}
	longer := same
	longer.MaxAge = 7200
	is(t, "longer max_age", w.st.SetOrgIdP(w.ctx, alice.dev(), org, longer), nil)
	if w.count("select count(*) from app.idp_logins where org_id = $1", org) != 0 ||
		w.count("select count(*) from app.idp_subjects where org_id = $1", org) != 2 {
		t.Fatal("a changed mirror kept logins or dropped subjects")
	}
	is(t, "admin set while gated", w.st.SetOrgIdP(w.ctx, alice.dev(), org, testMirror), store.ErrForbidden)
	_, err = w.st.PutIdPLogin(w.ctx, alice.dev(), org, store.IdPLogin{Issuer: testMirror.Issuer,
		ClientID: testMirror.ClientID, Subject: append(make([]byte, 31), 9), ValidUntil: time.Now().Add(time.Hour)})
	is(t, "admin logs in again", err, nil)
	moved := longer
	moved.Issuer = "https://idp2.example.org"
	is(t, "new issuer", w.st.SetOrgIdP(w.ctx, alice.dev(), org, moved), nil)
	if w.count("select count(*) from app.idp_subjects where org_id = $1", org) != 0 {
		t.Fatal("subjects kept across issuers")
	}

	// Leaving the org ends logins and the binding; clearing needs a login.
	_, err = w.st.PutIdPLogin(w.ctx, alice.dev(), org, store.IdPLogin{Issuer: moved.Issuer, ClientID: moved.ClientID,
		Subject: make([]byte, 32), ValidUntil: time.Now().Add(time.Hour)})
	is(t, "admin logs in at the new issuer", err, nil)
	_, err = w.st.PutIdPLogin(w.ctx, bob.dev(), org, store.IdPLogin{Issuer: moved.Issuer, ClientID: moved.ClientID,
		Subject: make([]byte, 32), ValidUntil: time.Now().Add(time.Hour)})
	is(t, "bob logs in at the new issuer", err, nil)
	is(t, "bob leaves", w.st.SetOrgMember(w.ctx, alice.dev(), org, bob.id, ""), nil)
	if w.count("select count(*) from app.idp_logins where account_id = $1", bob.id) != 0 ||
		w.count("select count(*) from app.idp_subjects where account_id = $1", bob.id) != 0 {
		t.Fatal("records of a former member kept")
	}
	is(t, "member clears", w.st.ClearOrgIdP(w.ctx, carol.dev(), org), store.ErrForbidden)
	is(t, "clear", w.st.ClearOrgIdP(w.ctx, alice.dev(), org), nil)
	is(t, "clear again", w.st.ClearOrgIdP(w.ctx, alice.dev(), org), store.ErrNotFound)
	if w.count("select count(*) from app.idp_logins where org_id = $1", org) != 0 {
		t.Fatal("logins kept after clear")
	}

	// The operator's escape.
	is(t, "set for the operator", w.st.SetOrgIdP(w.ctx, alice.dev(), org, testMirror), nil)
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	if found, err := a.ClearOrgIdP(w.ctx, org); err != nil || !found {
		t.Fatalf("operator clear: %v %v", found, err)
	}
	if found, err := a.ClearOrgIdP(w.ctx, org); err != nil || found {
		t.Fatalf("operator clear again: %v %v", found, err)
	}
	_ = a.Close(w.ctx)
	_, err = a.ClearOrgIdP(context.Background(), org)
	fails(t, "operator clear on a closed connection", err)

	// The export lists logins and subjects.
	is(t, "set for the export", w.st.SetOrgIdP(w.ctx, alice.dev(), org, testMirror), nil)
	_, err = w.login(alice, org, 9)
	is(t, "login for the export", err, nil)
	doc := w.export(alice)
	if l, _ := doc["idp_logins"].([]any); len(l) != 1 {
		t.Fatalf("export idp_logins: %v", doc["idp_logins"])
	}
	if l, _ := doc["idp_subjects"].([]any); len(l) != 1 {
		t.Fatalf("export idp_subjects: %v", doc["idp_subjects"])
	}

	// Closed store.
	st := w.closed()
	_, err = st.GetOrgIdP(w.ctx, alice.dev(), org)
	fails(t, "view on a closed store", err)
	_, _, err = st.IdPGate(w.ctx, alice.dev(), org, v)
	fails(t, "gate on a closed store", err)
}

// asSession runs a counting query as the runtime role in a transaction with the identity of a session (the row
// policies apply as for the store).
func (w *world) asSession(id store.Identity, sql string, args ...any) int {
	w.t.Helper()
	conn, err := pgx.Connect(w.ctx, w.db.AppURL)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = conn.Close(w.ctx) }()
	tx, err := conn.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(w.ctx) }()
	if _, err := tx.Exec(w.ctx, `select set_config('app.account_id', $1, true), set_config('app.privileges', $2, true),
		set_config('app.authority_id', $3, true)`, uuidText(id.Account), strings.Join(id.Privileges, ","),
		uuidText(id.Authority)); err != nil {
		w.t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow(w.ctx, sql, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// orgHead returns the entry hash of the newest entry of an org log.
func orgHead(t *testing.T, w *world, org store.ID) []byte {
	t.Helper()
	var h []byte
	if err := w.db.Admin.QueryRow(w.ctx, "select entry_hash from app.log_entries where log_kind = 'org' and log_id = $1 "+
		"order by seq desc limit 1", org).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

// TestIdPStoreFailures: a failing read of the mirror, the logins, the links or the gate helpers fails the operation
// (never an empty view or an open gate).
func TestIdPStoreFailures(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	org := w.org(alice, map[*member]string{bob: "member"})
	v := w.shareVault(alice, bob, "read")
	is(t, "link", w.st.LinkVaultOrg(w.ctx, alice.dev(), v, org), nil)
	is(t, "set", w.st.SetOrgIdP(w.ctx, alice.dev(), org, testMirror), nil)
	_, err := w.login(alice, org, 1)
	is(t, "login", err, nil)
	for _, c := range []struct{ table, roles string }{
		{"org_members", "app_rw, app_owner"}, {"org_idp", "app_rw"}, {"idp_logins", "app_rw"}, {"vault_orgs", "app_rw"},
	} {
		restore := w.sabotage(c.table, "select", c.roles)
		_, err := w.st.GetOrgIdP(w.ctx, alice.dev(), org)
		_, merr := w.st.IdPMirror(w.ctx, alice.dev(), org)
		restore()
		fails(t, "view with "+c.table+" broken", err)
		fails(t, "mirror with "+c.table+" broken", merr)
	}
	for _, c := range []struct{ table, roles string }{{"vault_orgs", "app_owner"}, {"org_idp", "app_owner"}} {
		restore := w.sabotage(c.table, "select", c.roles)
		_, _, err := w.st.IdPGate(w.ctx, bob.dev(), org, v)
		restore()
		fails(t, "gate with "+c.table+" broken", err)
	}
}
