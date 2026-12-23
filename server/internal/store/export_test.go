package store_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// uuidText is the text form of an id as Postgres writes it into JSON.
func uuidText(id store.ID) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// export returns m's server export (EX-1) decoded into a generic document.
func (w *world) export(m *member) map[string]any {
	w.t.Helper()
	doc, err := w.st.ExportAccount(w.ctx, m.full)
	if err != nil {
		w.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(doc, &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// rows returns the objects of the list at path (keys separated by dots) and checks that each has exactly keys.
func rows(t *testing.T, doc map[string]any, path string, keys ...string) []map[string]any {
	t.Helper()
	var v any = doc
	for _, k := range strings.Split(path, ".") {
		v = v.(map[string]any)[k]
	}
	list, ok := v.([]any)
	if !ok {
		t.Fatalf("%s is %T", path, v)
	}
	out := make([]map[string]any, 0, len(list))
	slices.Sort(keys)
	for _, r := range list {
		o := r.(map[string]any)
		got := make([]string, 0, len(o))
		for k := range o {
			got = append(got, k)
		}
		slices.Sort(got)
		if !slices.Equal(got, keys) {
			t.Fatalf("%s: keys %v, want %v", path, got, keys)
		}
		out = append(out, o)
	}
	return out
}

// TestExportPhase3 covers EX-1 (spec/05 §15.2) for the tables of phase 3 (migration 00019, OI-174): request links,
// emergency access, the org proposal relay, access requests and push subscriptions, each without secrets (no terms,
// forms, verifiers, states, envelopes, payloads, endpoints or keys) and only what the account can already see.
func TestExportPhase3(t *testing.T) {
	w := newWorld(t)
	owner, a, b, c := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("trustee-b"), w.signUp("trustee-c")
	later := time.Now().Add(time.Hour)

	// Request links: one active, one used, one revoked.
	access := rnd(32)
	open, used, revoked := newRequest(3, access), newRequest(1, access), newRequest(2, access)
	for _, l := range []store.NewRequestLink{open, used, revoked} {
		is(t, "request link", w.st.CreateRequestLink(w.ctx, owner.full, l), nil)
	}
	is(t, "submit", w.st.SubmitRequestLink(w.ctx, open.ID, access, nil, rnd(32), rnd(272)), nil)
	is(t, "submit", w.st.SubmitRequestLink(w.ctx, used.ID, access, nil, rnd(32), rnd(272)), nil)
	is(t, "revoke", w.st.RevokeRequestLink(w.ctx, owner.full, revoked.ID), nil)
	_, _, err := w.st.OpenRequestLink(w.ctx, open.ID, rnd(32), nil)
	is(t, "wrong access", err, store.ErrForbidden)

	// Emergency access: owner's setup with three trustees, a's request, b's release.
	auth, _ := w.emergencyAuthority(owner)
	w.knows(owner, a, b, c)
	is(t, "setup", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, a, b, c)), nil)
	q := rid()
	_, err = w.st.CreateEmergencyRequest(w.ctx, a.full, q, owner.id, auth, []byte("signed request"))
	is(t, "emergency request", err, nil)
	w.exec("update app.emergency_requests set created_at = created_at - interval '8 days' where id = $1", q)
	is(t, "release", w.st.PutEmergencyRelease(w.ctx, b.full, q, []byte("release envelope")), nil)

	// Org relay and access requests.
	org, vault := rid(), rid()
	is(t, "org", w.st.CreateOrg(w.ctx, owner.full, org), nil)
	w.exec("insert into app.org_members (org_id, account_id, role) values ($1, $2, 'admin')", org, a.id)
	p := rid()
	is(t, "propose", w.st.PutOrgProposal(w.ctx, owner.full, org, p, []byte("proposal payload"), later), nil)
	is(t, "approve", w.st.PutOrgApproval(w.ctx, a.full, org, p, []byte("approval payload")), nil)
	is(t, "vault", w.st.CreateVault(w.ctx, owner.full, vault), nil)
	ar := rid()
	is(t, "access request", w.st.PutAccessRequest(w.ctx, a.full, vault, ar, []byte("access payload"), later), nil)

	w.subscribe(owner, owner.authority)

	// The owner's export.
	doc := w.export(owner)
	links := rows(t, doc, "request_links", "log_ref", "created_at", "expires_at", "max_submissions", "submissions",
		"pending", "failed_attempts", "state", "revoked_at", "ended_at", "email", "codes_sent", "code_failures")
	want := map[string]string{uuidText(open.ID)[:8]: "active", uuidText(used.ID)[:8]: "used",
		uuidText(revoked.ID)[:8]: "revoked"}
	if len(links) != 3 {
		t.Fatalf("request links %v", links)
	}
	for _, l := range links {
		if want[l["log_ref"].(string)] != l["state"] {
			t.Errorf("request link %v", l)
		}
		if l["log_ref"] == uuidText(open.ID)[:8] && (l["submissions"] != 1.0 || l["pending"] != 1.0 ||
			l["failed_attempts"] != 1.0 || l["max_submissions"] != 3.0 || l["ended_at"] != nil) {
			t.Errorf("open request link %v", l)
		}
		if l["log_ref"] == uuidText(revoked.ID)[:8] && (l["revoked_at"] == nil || l["ended_at"] == nil) {
			t.Errorf("revoked request link %v", l)
		}
	}
	setups := rows(t, doc, "emergency.setups", "authority_id", "threshold", "wait_seconds", "created_at", "trustees")
	if len(setups) != 1 || setups[0]["authority_id"] != uuidText(auth) || setups[0]["threshold"] != 2.0 ||
		setups[0]["wait_seconds"] != float64(week) {
		t.Fatalf("setups %v", setups)
	}
	trustees := rows(t, setups[0], "trustees", "trustee_id", "index")
	if len(trustees) != 3 || trustees[0]["trustee_id"] != uuidText(a.id) || trustees[2]["index"] != 3.0 {
		t.Errorf("trustees %v", trustees)
	}
	requestKeys := []string{"id", "account_id", "authority_id", "requester_id", "created_at", "vetoed_at"}
	if r := rows(t, doc, "emergency.requests", requestKeys...); len(r) != 1 || r[0]["id"] != uuidText(q) ||
		r[0]["requester_id"] != uuidText(a.id) || r[0]["vetoed_at"] != nil {
		t.Errorf("owner's emergency requests %v", r)
	}
	if r := rows(t, doc, "emergency.shares", "account_id", "authority_id", "index"); len(r) != 0 {
		t.Errorf("owner holds shares %v", r)
	}
	if r := rows(t, doc, "org_proposals", "org_id", "id", "created_at", "expires_at"); len(r) != 1 ||
		r[0]["id"] != uuidText(p) || r[0]["org_id"] != uuidText(org) {
		t.Errorf("org proposals %v", r)
	}
	if r := rows(t, doc, "push_subscriptions", "authority_id", "created_at", "updated_at"); len(r) != 1 ||
		r[0]["authority_id"] != uuidText(owner.authority) {
		t.Errorf("push subscriptions %v", r)
	}

	// Trustee a: its request, its share, its approval and access request; trustee b: its share and release.
	doc = w.export(a)
	if r := rows(t, doc, "emergency.requests", requestKeys...); len(r) != 1 || r[0]["account_id"] != uuidText(owner.id) {
		t.Errorf("requester's emergency requests %v", r)
	}
	if r := rows(t, doc, "emergency.shares", "account_id", "authority_id", "index"); len(r) != 1 ||
		r[0]["account_id"] != uuidText(owner.id) || r[0]["authority_id"] != uuidText(auth) || r[0]["index"] != 1.0 {
		t.Errorf("a's shares %v", r)
	}
	if r := rows(t, doc, "org_approvals", "org_id", "proposal_id", "created_at"); len(r) != 1 || r[0]["proposal_id"] != uuidText(p) {
		t.Errorf("org approvals %v", r)
	}
	if r := rows(t, doc, "access_requests", "vault_id", "id", "created_at", "expires_at"); len(r) != 1 ||
		r[0]["id"] != uuidText(ar) || r[0]["vault_id"] != uuidText(vault) {
		t.Errorf("access requests %v", r)
	}
	if r := rows(t, doc, "request_links", "log_ref"); len(r) != 0 {
		t.Errorf("a lists the owner's request links %v", r)
	}
	doc = w.export(b)
	if r := rows(t, doc, "emergency.releases", "request_id", "index", "created_at"); len(r) != 1 || r[0]["request_id"] != uuidText(q) ||
		r[0]["index"] != 2.0 {
		t.Errorf("b's releases %v", r)
	}
	// Requests are listed to their requester and the setup's owner, not to the other trustees.
	for _, s := range []string{"emergency.requests", "emergency.setups", "org_proposals", "org_approvals", "access_requests", "push_subscriptions"} {
		if r := rows(t, doc, s); len(r) != 0 {
			t.Errorf("b's %s: %v", s, r)
		}
	}

	// A stranger sees nothing of it.
	doc = w.export(w.signUp("stranger"))
	for _, s := range []string{"request_links", "emergency.setups", "emergency.shares", "emergency.requests",
		"emergency.releases", "org_proposals", "org_approvals", "access_requests", "push_subscriptions"} {
		if r := rows(t, doc, s); len(r) != 0 {
			t.Errorf("stranger's %s: %v", s, r)
		}
	}
}
