package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// The links of a disabled account (spec/08 SL-20, spec/18 RL-21, OI-307, migration 00034): every public call answers
// as for an unknown link and counts nothing, waiting code mails are not claimed, enabling brings the links back for
// the rest of their lifetime, and a call cannot slip past a disable that has returned.

// operator connects as symbolon-admin does.
func (w *world) operator() *store.Admin {
	w.t.Helper()
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

func (w *world) disable(a *store.Admin, m *member, disabled bool) {
	w.t.Helper()
	if s, err := a.SetAccountDisabled(w.ctx, m.id, disabled); err != nil || !s.Changed {
		w.t.Fatalf("disabled = %v: %+v %v", disabled, s, err)
	}
}

// linkRows returns every column of all links, submissions and code mails, and the number of audit rows.
func (w *world) linkRows() string {
	w.t.Helper()
	var s string
	if err := w.db.Admin.QueryRow(w.ctx, `select jsonb_build_object(
	      'shares',      (select jsonb_agg(to_jsonb(l) order by l.id) from app.share_links l),
	      'requests',    (select jsonb_agg(to_jsonb(l) order by l.id) from app.request_links l),
	      'submissions', (select jsonb_agg(to_jsonb(l) order by l.request_id, l.seq) from app.request_submissions l),
	      'mails',       (select jsonb_agg(to_jsonb(l) order by l.id) from app.mail_jobs l),
	      'audit',       (select count(*) from app.audit_log))::text`).Scan(&s); err != nil {
		w.t.Fatal(err)
	}
	return s
}

// linkSet is one link of each kind, without and with email; the ones with email have the current code "123456".
type linkSet struct {
	access                         []byte
	share, mailShare, req, mailReq store.ID
}

func (w *world) linkSet(m *member) linkSet {
	w.t.Helper()
	l := linkSet{access: rnd(32)}
	s, ms := newShare(2, l.access), newShare(2, l.access)
	r, mr := newRequest(2, l.access), newRequest(2, l.access)
	ms.Mail, mr.Mail = rnd(317), rnd(317)
	l.share, l.mailShare, l.req, l.mailReq = s.ID, ms.ID, r.ID, mr.ID
	is(w.t, "create share", w.st.CreateShareLink(w.ctx, m.full, s), nil)
	is(w.t, "create share with email", w.st.CreateShareLink(w.ctx, m.full, ms), nil)
	is(w.t, "create request", w.st.CreateRequestLink(w.ctx, m.full, r), nil)
	is(w.t, "create request with email", w.st.CreateRequestLink(w.ctx, m.full, mr), nil)
	is(w.t, "share code", w.sendShare(ms.ID, l.access), nil)
	is(w.t, "request code", w.sendRequest(mr.ID, l.access), nil)
	return l
}

func (w *world) sendShare(id store.ID, access []byte) error {
	return w.st.SendShareLinkCode(w.ctx, id, access, rnd(32), "123456", code("123456"))
}

func (w *world) sendRequest(id store.ID, access []byte) error {
	return w.st.SendRequestLinkCode(w.ctx, id, access, rnd(32), "123456", code("123456"))
}

func (w *world) submit(id store.ID, access, codeHash []byte) error {
	return w.st.SubmitRequestLink(w.ctx, id, access, codeHash, rnd(32), rnd(272))
}

// expectGone runs every public call on the links, with the right, a wrong and a missing secret or code: each is
// ErrNotFound, as for an unknown id, and changes no row.
func (w *world) expectGone(what string, l linkSet) {
	w.t.Helper()
	before := w.linkRows()
	for _, id := range []store.ID{l.share, l.mailShare, l.req, l.mailReq, rid()} {
		for _, access := range [][]byte{l.access, rnd(32)} {
			for _, c := range [][]byte{nil, code("123456"), code("000000")} {
				is(w.t, what+": open share", openShare(w, id, access, c), store.ErrNotFound)
				is(w.t, what+": open request", openRequest(w, id, access, c), store.ErrNotFound)
				is(w.t, what+": submit", w.submit(id, access, c), store.ErrNotFound)
			}
			is(w.t, what+": share code", w.sendShare(id, access), store.ErrNotFound)
			is(w.t, what+": request code", w.sendRequest(id, access), store.ErrNotFound)
		}
	}
	if after := w.linkRows(); after != before {
		w.t.Errorf("%s: the refused calls left traces\nbefore %s\nafter  %s", what, before, after)
	}
}

// expectWorking uses every link once.
func (w *world) expectWorking(what string, l linkSet) {
	w.t.Helper()
	is(w.t, what+": open share", openShare(w, l.share, l.access, nil), nil)
	is(w.t, what+": open share with code", openShare(w, l.mailShare, l.access, code("123456")), nil)
	is(w.t, what+": open request", openRequest(w, l.req, l.access, nil), nil)
	is(w.t, what+": submit", w.submit(l.req, l.access, nil), nil)
	is(w.t, what+": open request with code", openRequest(w, l.mailReq, l.access, code("123456")), nil)
	is(w.t, what+": submit with code", w.submit(l.mailReq, l.access, code("123456")), nil)
	w.allowNextCode("share_links", l.mailShare)
	w.allowNextCode("request_links", l.mailReq)
	is(w.t, what+": next share code", w.sendShare(l.mailShare, l.access), nil)
	is(w.t, what+": next request code", w.sendRequest(l.mailReq, l.access), nil)
}

func TestDisabledAccountLinks(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	op := w.operator()
	a, b := w.linkSet(alice), w.linkSet(bob)
	expired, revoked := newShare(1, a.access), newRequest(1, a.access)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, expired), nil)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, revoked), nil)
	is(t, "revoke", w.st.RevokeRequestLink(w.ctx, alice.full, revoked.ID), nil)

	w.disable(op, alice, true)
	w.expectGone("disabled", a)
	w.expectWorking("another account", b)
	// The lifetime keeps running: one share expires while the account is disabled.
	w.exec("update app.share_links set expires_at = now() - interval '1 second' where id = $1", uidOf(expired.ID))
	is(t, "expired while disabled", openShare(w, expired.ID, a.access, nil), store.ErrNotFound)

	w.disable(op, alice, false)
	w.expectWorking("enabled again", a)
	is(t, "expired link after the enable", openShare(w, expired.ID, a.access, nil), store.ErrNotFound)
	is(t, "revoked link after the enable", openRequest(w, revoked.ID, a.access, nil), store.ErrNotFound)
	if l := w.shareState(alice, a.share); len(l.Views) != 1 || l.Failed != 0 || l.State != store.ShareActive {
		t.Errorf("share after the enable: %+v", l)
	}
	if l := w.requestState(alice, a.mailReq); l.Submissions != 1 || l.Failed != 0 || l.CodeFailures != 0 || l.CodesSent != 2 {
		t.Errorf("request after the enable: %+v", l)
	}

	// The erasure of a disabled account is unchanged: its links go, everyone else's stay.
	w.disable(op, alice, true)
	is(t, "erase", op.DeleteAccount(w.ctx, "alice"), nil)
	if n := w.count(`select (select count(*) from app.share_links where owner_account = $1)
	    + (select count(*) from app.request_links where owner_account = $1)
	    + (select count(*) from app.mail_jobs where owner_account = $1)`, uidOf(alice.id)); n != 0 {
		t.Errorf("%d link rows of an erased account", n)
	}
	w.expectGone("erased", a)
	is(t, "another account after the erasure", openShare(w, b.share, b.access, nil), nil)
}

// TestDisabledAccountMail: code mails that wait when the account is disabled are not handed to the mailer; after the
// enable they are, unless their 10 minutes have passed.
func TestDisabledAccountMail(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	op, m := w.operator(), w.mailer()
	a := w.linkSet(alice)
	w.disable(op, alice, true)
	b := w.linkSet(bob)
	claim := func(what string, want ...store.ID) {
		t.Helper()
		jobs, err := m.ClaimMail(w.ctx, 32)
		if err != nil || len(jobs) != len(want) {
			t.Fatalf("%s: %d jobs, want %d (%v)", what, len(jobs), len(want), err)
		}
		got := map[store.ID]bool{}
		for _, j := range jobs {
			got[j.Link] = true
		}
		for _, id := range want {
			if !got[id] {
				t.Errorf("%s: no job for link %x", what, id)
			}
		}
	}
	claim("while alice is disabled", b.mailShare, b.mailReq)
	claim("again")
	w.exec("update app.mail_jobs set expires_at = now() - interval '1 second' where link_id = $1", uidOf(a.mailShare))
	w.disable(op, alice, false)
	claim("after the enable", a.mailReq)
	if n := w.count("select count(*) from app.mail_jobs where link_id = $1 and outcome = 'expired' and code is null",
		uidOf(a.mailShare)); n != 1 {
		t.Error("the expired mail was not wiped")
	}
}

// waitBlocked returns once a statement of the test database waits for a row lock.
func (w *world) waitBlocked() {
	w.t.Helper()
	for range 500 {
		if w.count(`select count(*) from pg_stat_activity
		             where datname = current_database() and wait_event_type = 'Lock'`) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.t.Fatal("nothing waits for a lock")
}

func (w *world) begin(url string) pgx.Tx {
	w.t.Helper()
	c, err := pgx.Connect(w.ctx, url)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close(context.Background()) })
	tx, err := c.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return tx
}

// TestDisabledAccountRace: a call in progress ends before the disable commits, and a call that waits for a disable
// in progress sees it.
func TestDisabledAccountRace(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	op := w.operator()
	l := w.linkSet(alice)
	calls := map[string]struct {
		sql  string
		args []any
		call func() error
	}{
		"open share": {"select result from app.open_share_link($1, $2, null)", []any{uidOf(l.share), l.access},
			func() error { return openShare(w, l.share, l.access, nil) }},
		"submit": {"select app.submit_request_link($1, $2, null, $3, $4)", []any{uidOf(l.req), l.access, rnd(32), rnd(272)},
			func() error { return w.submit(l.req, l.access, nil) }},
	}
	for name, c := range calls {
		t.Run(name, func(t *testing.T) {
			// The call holds its link; the disable waits for it.
			tx := w.begin(w.db.AppURL)
			var result string
			if err := tx.QueryRow(w.ctx, c.sql, c.args...).Scan(&result); err != nil || result != "ok" {
				t.Fatalf("%q %v", result, err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := op.SetAccountDisabled(w.ctx, alice.id, true)
				done <- err
			}()
			w.waitBlocked()
			select {
			case err := <-done:
				t.Fatalf("the disable returned before the call ended: %v", err)
			default:
			}
			is(t, "commit the call", tx.Commit(w.ctx), nil)
			is(t, "disable", <-done, nil)
			is(t, "after the disable", c.call(), store.ErrNotFound)
			w.disable(op, alice, false)

			// The disable is in progress; the call waits and sees it.
			tx = w.begin(w.db.OwnerURL)
			if _, err := tx.Exec(w.ctx, "select app.operator_set_account_disabled($1, true)", uidOf(alice.id)); err != nil {
				t.Fatal(err)
			}
			go func() { done <- c.call() }()
			w.waitBlocked()
			is(t, "commit the disable", tx.Commit(w.ctx), nil)
			is(t, "call that waited for the disable", <-done, store.ErrNotFound)
			w.disable(op, alice, false)
			// Every link of the set allows two uses: the refused calls counted nothing.
			is(t, "after the enable", c.call(), nil)
		})
	}
}
