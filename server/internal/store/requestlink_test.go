package store_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// newRequest returns a request with a random id, sealed form and verifier hash (the store does not interpret them).
func newRequest(max int, access []byte) store.NewRequestLink {
	return store.NewRequestLink{ID: rid(), Terms: []byte("terms"), Blob: rnd(60), Verifier: access, State: rnd(100),
		Expires: time.Now().Add(24 * time.Hour), MaxSubmissions: max}
}

func (w *world) listRequests(m *member) []store.RequestLinkInfo {
	w.t.Helper()
	out, _, err := w.st.ListRequestLinks(w.ctx, m.full, store.ID{}, 128)
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) requestState(m *member, id store.ID) store.RequestLinkInfo {
	w.t.Helper()
	for _, l := range w.listRequests(m) {
		if l.ID == id {
			return l
		}
	}
	w.t.Fatalf("request %x not listed", id)
	return store.RequestLinkInfo{}
}

// TestRequestLinks covers spec/18 §7: create (RL-10), list, open, submissions with the end of the request at the
// last one (RL-12), the inbox and deleting submissions, failed attempts and the lock, expiry and purge (RL-13),
// revocation (RL-14) and the audit trail without ids (RL-16).
func TestRequestLinks(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	access := rnd(32)

	one := newRequest(1, access)
	is(t, "create without account.write", w.st.CreateRequestLink(w.ctx, alice.with(store.AccountRead), one), store.ErrForbidden)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, one), nil)
	is(t, "same id again", w.st.CreateRequestLink(w.ctx, bob.full, one), store.ErrConflict)
	past := newRequest(1, access)
	past.Expires = time.Now().Add(-time.Second)
	is(t, "expired on creation", w.st.CreateRequestLink(w.ctx, alice.full, past), store.ErrInvalid)
	far := newRequest(1, access)
	far.Expires = time.Now().Add(30*24*time.Hour + 2*time.Hour)
	is(t, "beyond 30 days", w.st.CreateRequestLink(w.ctx, alice.full, far), store.ErrInvalid)
	is(t, "zero submissions", w.st.CreateRequestLink(w.ctx, alice.full, newRequest(0, access)), store.ErrInvalid)
	is(t, "eleven submissions", w.st.CreateRequestLink(w.ctx, alice.full, newRequest(11, access)), store.ErrInvalid)

	if l := w.requestState(alice, one.ID); l.State != store.RequestActive || l.MaxSubmissions != 1 || l.Submissions != 0 {
		t.Errorf("new request: %+v", l)
	}
	if got := w.listRequests(bob); len(got) != 0 {
		t.Errorf("bob sees alice's requests: %+v", got)
	}
	if got, _, err := w.st.ListRequestLinks(w.ctx, alice.with(store.AccountWrite), store.ID{}, 9); err != nil || len(got) != 0 {
		t.Errorf("list without account.read: %+v %v", got, err)
	}

	// Open: a wrong access secret is counted, the right one returns terms and form and counts nothing.
	_, _, err := w.st.OpenRequestLink(w.ctx, one.ID, rnd(32), nil)
	is(t, "wrong access", err, store.ErrForbidden)
	for range 2 {
		terms, blob, err := w.st.OpenRequestLink(w.ctx, one.ID, access, nil)
		if err != nil || !bytes.Equal(terms, one.Terms) || !bytes.Equal(blob, one.Blob) {
			t.Fatalf("open: %v", err)
		}
	}
	_, _, err = w.st.OpenRequestLink(w.ctx, rid(), access, nil)
	is(t, "unknown request", err, store.ErrNotFound)

	// One submission ends a one-shot request in the same transaction.
	enc, ct := rnd(32), rnd(272)
	is(t, "submit with a wrong access", w.st.SubmitRequestLink(w.ctx, one.ID, rnd(32), nil, enc, ct), store.ErrForbidden)
	is(t, "submit", w.st.SubmitRequestLink(w.ctx, one.ID, access, nil, enc, ct), nil)
	is(t, "second submission", w.st.SubmitRequestLink(w.ctx, one.ID, access, nil, enc, ct), store.ErrNotFound)
	_, _, err = w.st.OpenRequestLink(w.ctx, one.ID, access, nil)
	is(t, "open a used request", err, store.ErrNotFound)
	if l := w.requestState(alice, one.ID); l.State != store.RequestUsed || l.Submissions != 1 || l.Pending != 1 || l.Failed != 2 {
		t.Errorf("used request: %+v", l)
	}
	if n := w.count("select count(*) from app.request_links where id = $1 and blob is null and verifier is null and ended_at is not null", one.ID); n != 1 {
		t.Error("sealed form kept after the last submission")
	}
	is(t, "submit to an unknown request", w.st.SubmitRequestLink(w.ctx, rid(), access, nil, enc, ct), store.ErrNotFound)

	// The inbox: the owner reads state and submissions; others do not.
	state, subs, err := w.st.RequestInbox(w.ctx, alice.full, one.ID)
	if err != nil || !bytes.Equal(state, one.State) || len(subs) != 1 || subs[0].Seq != 1 ||
		!bytes.Equal(subs[0].Enc, enc) || !bytes.Equal(subs[0].Ct, ct) || subs[0].Received.IsZero() {
		t.Fatalf("inbox: %v %+v", err, subs)
	}
	_, _, err = w.st.RequestInbox(w.ctx, bob.full, one.ID)
	is(t, "bob's inbox of alice's request", err, store.ErrNotFound)
	_, _, err = w.st.RequestInbox(w.ctx, alice.with(store.AccountWrite), one.ID)
	is(t, "inbox without account.read", err, store.ErrForbidden)
	is(t, "bob deletes", w.st.DeleteRequestSubmission(w.ctx, bob.full, one.ID, 1), store.ErrNotFound)
	is(t, "delete without account.write", w.st.DeleteRequestSubmission(w.ctx, alice.with(store.AccountRead), one.ID, 1), store.ErrForbidden)
	is(t, "delete an unknown seq", w.st.DeleteRequestSubmission(w.ctx, alice.full, one.ID, 2), store.ErrNotFound)
	is(t, "delete", w.st.DeleteRequestSubmission(w.ctx, alice.full, one.ID, 1), nil)
	is(t, "delete again", w.st.DeleteRequestSubmission(w.ctx, alice.full, one.ID, 1), store.ErrNotFound)
	if _, subs, err := w.st.RequestInbox(w.ctx, alice.full, one.ID); err != nil || len(subs) != 0 {
		t.Errorf("inbox after delete: %+v %v", subs, err)
	}
	if l := w.requestState(alice, one.ID); l.Submissions != 1 || l.Pending != 0 {
		t.Errorf("counts after delete: %+v", l)
	}

	// Three submissions, then used; seq counts up.
	three := newRequest(3, access)
	is(t, "create three", w.st.CreateRequestLink(w.ctx, alice.full, three), nil)
	for i := range 3 {
		is(t, "submission", w.st.SubmitRequestLink(w.ctx, three.ID, access, nil, rnd(32), rnd(300)), nil)
		if i == 1 {
			if l := w.requestState(alice, three.ID); l.State != store.RequestActive || l.Submissions != 2 {
				t.Errorf("after two: %+v", l)
			}
		}
	}
	is(t, "fourth submission", w.st.SubmitRequestLink(w.ctx, three.ID, access, nil, rnd(32), rnd(300)), store.ErrNotFound)
	if _, subs, _ := w.st.RequestInbox(w.ctx, alice.full, three.ID); len(subs) != 3 || subs[2].Seq != 3 {
		t.Errorf("three submissions: %+v", subs)
	}

	// Ten wrong access secrets lock the request; pending submissions stay.
	locked := newRequest(5, access)
	is(t, "create locked", w.st.CreateRequestLink(w.ctx, alice.full, locked), nil)
	is(t, "one submission", w.st.SubmitRequestLink(w.ctx, locked.ID, access, nil, rnd(32), rnd(300)), nil)
	for i := range 10 {
		is(t, "wrong access", w.st.SubmitRequestLink(w.ctx, locked.ID, rnd(32), nil, rnd(32), rnd(300)), store.ErrForbidden)
		if i == 8 {
			if l := w.requestState(alice, locked.ID); l.State != store.RequestActive || l.Failed != 9 {
				t.Errorf("after 9 failures: %+v", l)
			}
		}
	}
	is(t, "submit to a locked request", w.st.SubmitRequestLink(w.ctx, locked.ID, access, nil, rnd(32), rnd(300)), store.ErrNotFound)
	if l := w.requestState(alice, locked.ID); l.State != store.RequestLocked || l.Failed != 10 || l.Pending != 1 {
		t.Errorf("locked request: %+v", l)
	}

	// Revocation: only the owner, idempotent; pending submissions stay.
	rev := newRequest(2, access)
	is(t, "create rev", w.st.CreateRequestLink(w.ctx, alice.full, rev), nil)
	is(t, "submission before revocation", w.st.SubmitRequestLink(w.ctx, rev.ID, access, nil, rnd(32), rnd(300)), nil)
	is(t, "bob revokes", w.st.RevokeRequestLink(w.ctx, bob.full, rev.ID), store.ErrNotFound)
	is(t, "revoke without account.write", w.st.RevokeRequestLink(w.ctx, alice.with(store.AccountRead), rev.ID), store.ErrForbidden)
	is(t, "revoke", w.st.RevokeRequestLink(w.ctx, alice.full, rev.ID), nil)
	is(t, "revoke again", w.st.RevokeRequestLink(w.ctx, alice.full, rev.ID), nil)
	is(t, "submit to a revoked request", w.st.SubmitRequestLink(w.ctx, rev.ID, access, nil, rnd(32), rnd(300)), store.ErrNotFound)
	if l := w.requestState(alice, rev.ID); l.State != store.RequestRevoked || l.Pending != 1 {
		t.Errorf("revoked request: %+v", l)
	}

	// Expiry: never served at or after expires_at; the purge deletes the form, later the row and its submissions.
	exp := newRequest(2, access)
	is(t, "create exp", w.st.CreateRequestLink(w.ctx, alice.full, exp), nil)
	is(t, "submission before expiry", w.st.SubmitRequestLink(w.ctx, exp.ID, access, nil, rnd(32), rnd(300)), nil)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.request_links set expires_at = now() - interval '1 second' where id = $1", exp.ID); err != nil {
		t.Fatal(err)
	}
	if l := w.requestState(alice, exp.ID); l.State != store.RequestExpired {
		t.Errorf("expired request: %+v", l)
	}
	if n := w.count("select count(*) from app.request_links where id = $1 and blob is null", exp.ID); n != 1 {
		t.Error("listing did not purge the expired form")
	}
	_, _, err = w.st.OpenRequestLink(w.ctx, exp.ID, access, nil)
	is(t, "open an expired request", err, store.ErrNotFound)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.request_links set ended_at = now() - interval '31 days' where id = $1", exp.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := w.st.PurgeRequestLinks(w.ctx); err != nil || n != 1 {
		t.Errorf("purge: %d %v", n, err)
	}
	if n := w.count("select count(*) from app.request_submissions where request_id = $1", exp.ID); n != 0 {
		t.Error("submissions kept 30 days after the end")
	}

	// The audit trail names the owner and a 32-bit prefix, never the full id.
	if n := w.count("select count(*) from app.audit_log where table_name = 'request_links' and op in ('OPEN', 'DENIED', 'SUBMIT') and row_key ? 'log_ref'"); n < 10 {
		t.Errorf("audit rows: %d", n)
	}
	if n := w.count("select count(*) from app.audit_log where row_key::text like '%' || $1 || '%'", uuidString(one.ID)); n != 0 {
		t.Error("audit trail contains a full request id")
	}

	// Account deletion takes the requests and their submissions.
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set deleted_at = now() where id = $1", alice.id); err != nil {
		t.Fatal(err)
	}
	if n := w.count("select count(*) from app.request_links where owner_account = $1", alice.id); n != 0 {
		t.Error("requests kept after account deletion")
	}
}

// TestRequestLinkLimits pages through the owner's list and enforces 32 open and 128 stored requests.
func TestRequestLinkLimits(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	for i := range 32 {
		if err := w.st.CreateRequestLink(w.ctx, alice.full, newRequest(1, rnd(32))); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	is(t, "33rd open request", w.st.CreateRequestLink(w.ctx, alice.full, newRequest(1, rnd(32))), store.ErrRateLimited)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.request_links set revoked_at = now(), blob = null, verifier = null, ended_at = now()"); err != nil {
		t.Fatal(err)
	}
	for i := range 96 {
		if err := w.st.CreateRequestLink(w.ctx, alice.full, newRequest(1, rnd(32))); err != nil {
			t.Fatalf("request %d: %v", 32+i, err)
		}
		if i%30 == 29 {
			if _, err := w.db.Admin.Exec(w.ctx, "update app.request_links set revoked_at = now(), blob = null, verifier = null, ended_at = now() where blob is not null"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.request_links set revoked_at = now(), blob = null, verifier = null, ended_at = now() where blob is not null"); err != nil {
		t.Fatal(err)
	}
	is(t, "129th stored request", w.st.CreateRequestLink(w.ctx, alice.full, newRequest(1, rnd(32))), store.ErrRateLimited)
	page, more, err := w.st.ListRequestLinks(w.ctx, alice.full, store.ID{}, 100)
	if err != nil || len(page) != 100 || !more {
		t.Fatalf("first page: %d %v %v", len(page), more, err)
	}
	rest, more, err := w.st.ListRequestLinks(w.ctx, alice.full, page[99].ID, 100)
	if err != nil || len(rest) != 28 || more {
		t.Fatalf("second page: %d %v %v", len(rest), more, err)
	}
	_, _, err = w.st.ListRequestLinks(w.ctx, alice.full, store.ID{}, -2)
	fails(t, "negative limit", err)
}

// TestRequestLinkConcurrentSubmit: four submitters send to a one-shot request at the same time; exactly one is
// stored (RL-12).
func TestRequestLinkConcurrentSubmit(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access := rnd(32)
	for round := range 5 {
		l := newRequest(1, access)
		if err := w.st.CreateRequestLink(w.ctx, alice.full, l); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		results := make([]error, 4)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i] = w.st.SubmitRequestLink(context.Background(), l.ID, access, nil, rnd(32), rnd(300))
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range results {
			if err == nil {
				ok++
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d stored submissions to a one-shot request: %v", round, ok, results)
		}
		if n := w.count("select count(*) from app.request_submissions where request_id = $1", l.ID); n != 1 {
			t.Fatalf("round %d: %d rows", round, n)
		}
	}
}

func TestRequestLinkStoreFailures(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(w.ctx)
	cancel()
	_, _, err := w.st.OpenRequestLink(ctx, rid(), rnd(32), nil)
	fails(t, "open with a cancelled context", err)
	fails(t, "submit with a cancelled context", w.st.SubmitRequestLink(ctx, rid(), rnd(32), nil, rnd(32), rnd(300)))
	_, err = w.st.PurgeRequestLinks(ctx)
	fails(t, "purge with a cancelled context", err)
	alice := w.signUp("alice")
	_, _, err = w.st.ListRequestLinks(ctx, alice.full, store.ID{}, 1)
	fails(t, "list with a cancelled context", err)
	_, _, err = w.st.RequestInbox(ctx, alice.full, rid())
	fails(t, "inbox with a cancelled context", err)
}

// TestRequestLinkPurgeFailure: a failing purge fails the owner's list (the definer function runs as app_owner).
func TestRequestLinkPurgeFailure(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, newRequest(1, rnd(32))), nil)
	for _, sql := range []string{
		"update app.request_links set expires_at = now() - interval '1 second'",
		`create function app.sabotaged() returns boolean language plpgsql set search_path = app, pg_temp
		 as $$ begin raise exception 'sabotaged by the test'; end $$`,
		"grant execute on function app.sabotaged() to app_owner",
		"create policy sabotage on app.request_links as restrictive for all to app_owner using (app.sabotaged())",
	} {
		if _, err := w.db.Admin.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := w.st.ListRequestLinks(w.ctx, alice.full, store.ID{}, 1)
	fails(t, "list with a failing purge", err)
}

// TestRequestInboxSubmissionsFailure: a failing read of the submissions fails the inbox.
func TestRequestInboxSubmissionsFailure(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access := rnd(32)
	l := newRequest(2, access)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, l), nil)
	is(t, "submit", w.st.SubmitRequestLink(w.ctx, l.ID, access, nil, rnd(32), rnd(300)), nil)
	for _, sql := range []string{
		`create function app.sabotaged() returns boolean language plpgsql set search_path = app, pg_temp
		 as $$ begin raise exception 'sabotaged by the test'; end $$`,
		"grant execute on function app.sabotaged() to app_owner",
		"create policy sabotage on app.request_submissions as restrictive for select to app_owner using (app.sabotaged())",
	} {
		if _, err := w.db.Admin.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := w.st.RequestInbox(w.ctx, alice.full, l.ID)
	fails(t, "inbox with a failing submission read", err)
}
