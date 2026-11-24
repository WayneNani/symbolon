package store_test

import (
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// The email confirmation of share and request links in the database (spec/18 §10, migration 00020): the sealed
// address with the link, code requests with their limits (MC-5, MC-8, MC-12), the code check of open and submit
// (MC-6, MC-7), the queue as the mailer's role sees it (MC-10) and the wiping of secrets (MC-9).

func code(c string) []byte {
	h := rnd(0)
	h = append(h, []byte(c)...)
	for len(h) < 32 {
		h = append(h, '#')
	}
	return h // the store compares hashes byte for byte; any 32-byte value stands for H(LABEL("mail-code") ‖ id ‖ c)
}

func (w *world) mailer() *store.Store {
	w.t.Helper()
	st, err := store.Open(w.ctx, w.db.MailerURL, false)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(st.Close)
	return st
}

// allowNextCode moves the last code request of a link back by a minute (MC-8 spacing) without waiting.
func (w *world) allowNextCode(table string, id store.ID) {
	w.exec("update app."+table+" set code_issued = code_issued - interval '61 seconds' where id = $1", uidOf(id))
}

func uidOf(id store.ID) any { return id[:] }

func TestShareLinkMail(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access, mailKey := rnd(32), rnd(32)
	s := newShare(3, access)
	s.Mail = rnd(316)
	is(t, "create with mail", w.st.CreateShareLink(w.ctx, alice.full, s), nil)
	plain := newShare(1, access)
	is(t, "create without mail", w.st.CreateShareLink(w.ctx, alice.full, plain), nil)
	short := newShare(1, access)
	short.Mail = rnd(315)
	is(t, "sealed address of the wrong size", w.st.CreateShareLink(w.ctx, alice.full, short), store.ErrInvalid)
	if l := w.shareState(alice, s.ID); !l.Email || l.CodesSent != 0 || l.CodeFailures != 0 {
		t.Fatalf("listed %+v", l)
	}
	if l := w.shareState(alice, plain.ID); l.Email {
		t.Fatalf("listed %+v", l)
	}

	// MC-5: access check first, then the email check and the limits.
	is(t, "code for an unknown link", w.st.SendShareLinkCode(w.ctx, rid(), access, mailKey, "123456", code("123456")), store.ErrNotFound)
	is(t, "code with a wrong access secret", w.st.SendShareLinkCode(w.ctx, s.ID, rnd(32), mailKey, "123456", code("123456")), store.ErrForbidden)
	is(t, "code for a link without email", w.st.SendShareLinkCode(w.ctx, plain.ID, access, mailKey, "123456", code("123456")), store.ErrNoMail)
	is(t, "open before any code", openShare(w, s.ID, access, nil), store.ErrCode)
	is(t, "first code", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "123456", code("123456")), nil)
	is(t, "second code within 60 s", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "654321", code("654321")), store.ErrRateLimited)

	// MC-6, MC-7: a wrong code is counted, the right one opens once and is used.
	is(t, "wrong code", openShare(w, s.ID, access, code("000000")), store.ErrCode)
	is(t, "right code", openShare(w, s.ID, access, code("123456")), nil)
	is(t, "used code", openShare(w, s.ID, access, code("123456")), store.ErrCode)
	is(t, "code for a link without email", openShare(w, plain.ID, access, code("123456")), store.ErrInvalid)
	is(t, "link without email opens without code", openShare(w, plain.ID, access, nil), nil)
	if l := w.shareState(alice, s.ID); l.CodesSent != 1 || l.CodeFailures != 1 || len(l.Views) != 1 || l.Failed != 1 {
		t.Fatalf("after one view %+v", l)
	}

	// An expired code is refused and not counted.
	w.allowNextCode("share_links", s.ID)
	is(t, "second code", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "222222", code("222222")), nil)
	w.exec("update app.share_links set code_until = now() - interval '1 second' where id = $1", uidOf(s.ID))
	is(t, "expired code", openShare(w, s.ID, access, code("222222")), store.ErrCode)

	// MC-8: the fifth wrong code locks the share; its ciphertext, verifier, sealed address and code go.
	w.allowNextCode("share_links", s.ID)
	is(t, "third code", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "333333", code("333333")), nil)
	for i := range 3 {
		is(t, "wrong code", openShare(w, s.ID, access, code("99999"+string(rune('0'+i)))), store.ErrCode)
	}
	is(t, "fifth wrong code", openShare(w, s.ID, access, code("999990")), store.ErrCode)
	is(t, "locked", openShare(w, s.ID, access, code("333333")), store.ErrNotFound)
	if l := w.shareState(alice, s.ID); l.State != store.ShareLocked || l.CodeFailures != 5 {
		t.Fatalf("locked %+v", l)
	}
	var cleared bool
	if err := w.db.Admin.QueryRow(w.ctx, "select blob is null and mail is null and code_hash is null from app.share_links where id = $1",
		uidOf(s.ID)).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("lock left secrets: %v", err)
	}

	// MC-8: at most 10 codes per link.
	many := newShare(1, access)
	many.Mail = rnd(316)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, many), nil)
	w.exec("update app.share_links set codes_sent = 10 where id = $1", uidOf(many.ID))
	is(t, "eleventh code", w.st.SendShareLinkCode(w.ctx, many.ID, access, mailKey, "123456", code("123456")), store.ErrRateLimited)

	// Revocation drops the sealed address and the code.
	rev := newShare(1, access)
	rev.Mail = rnd(316)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, rev), nil)
	is(t, "code", w.st.SendShareLinkCode(w.ctx, rev.ID, access, mailKey, "123456", code("123456")), nil)
	is(t, "revoke", w.st.RevokeShareLink(w.ctx, alice.full, rev.ID), nil)
	if err := w.db.Admin.QueryRow(w.ctx, "select mail is null and code_hash is null from app.share_links where id = $1",
		uidOf(rev.ID)).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("revocation left secrets: %v", err)
	}
}

func openShare(w *world, id store.ID, access, codeHash []byte) error {
	_, _, err := w.st.OpenShareLink(w.ctx, id, access, codeHash)
	return err
}

func TestShareLinkMailLastViewAndAccessLock(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access, mailKey := rnd(32), rnd(32)
	s := newShare(1, access)
	s.Mail = rnd(316)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, s), nil)
	is(t, "code", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "123456", code("123456")), nil)
	is(t, "last view", openShare(w, s.ID, access, code("123456")), nil)
	var cleared bool
	if err := w.db.Admin.QueryRow(w.ctx, "select mail is null from app.share_links where id = $1", uidOf(s.ID)).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("last view left the sealed address: %v", err)
	}
	// ten wrong access secrets lock and clear as well
	l := newShare(1, access)
	l.Mail = rnd(316)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, l), nil)
	for range 10 {
		is(t, "wrong access", w.st.SendShareLinkCode(w.ctx, l.ID, rnd(32), mailKey, "123456", code("123456")), store.ErrForbidden)
	}
	if err := w.db.Admin.QueryRow(w.ctx, "select mail is null and blob is null from app.share_links where id = $1", uidOf(l.ID)).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("access lock left secrets: %v", err)
	}
	// expiry clears as well (purge)
	e := newShare(1, access)
	e.Mail = rnd(316)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, e), nil)
	w.exec("update app.share_links set expires_at = now() - interval '1 second' where id = $1", uidOf(e.ID))
	if _, err := w.st.PurgeShareLinks(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.db.Admin.QueryRow(w.ctx, "select mail is null from app.share_links where id = $1", uidOf(e.ID)).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("expiry left the sealed address: %v", err)
	}
}

func TestRequestLinkMail(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access, mailKey := rnd(32), rnd(32)
	r := newRequest(2, access)
	r.Mail = rnd(316)
	is(t, "create with mail", w.st.CreateRequestLink(w.ctx, alice.full, r), nil)
	plain := newRequest(1, access)
	is(t, "create without mail", w.st.CreateRequestLink(w.ctx, alice.full, plain), nil)
	if l := w.requestState(alice, r.ID); !l.Email {
		t.Fatalf("listed %+v", l)
	}
	is(t, "code for a request without email", w.st.SendRequestLinkCode(w.ctx, plain.ID, access, mailKey, "123456", code("123456")), store.ErrNoMail)
	is(t, "code with a wrong access secret", w.st.SendRequestLinkCode(w.ctx, r.ID, rnd(32), mailKey, "123456", code("123456")), store.ErrForbidden)
	is(t, "open before any code", openRequest(w, r.ID, access, nil), store.ErrCode)
	is(t, "code", w.st.SendRequestLinkCode(w.ctx, r.ID, access, mailKey, "123456", code("123456")), nil)
	is(t, "code again within 60 s", w.st.SendRequestLinkCode(w.ctx, r.ID, access, mailKey, "123456", code("123456")), store.ErrRateLimited)
	is(t, "submit without code", w.st.SubmitRequestLink(w.ctx, r.ID, access, nil, rnd(32), rnd(272)), store.ErrCode)
	is(t, "open with the code", openRequest(w, r.ID, access, code("123456")), nil)
	var minutes float64
	if err := w.db.Admin.QueryRow(w.ctx, "select extract(epoch from code_until - code_issued) / 60 from app.request_links where id = $1",
		uidOf(r.ID)).Scan(&minutes); err != nil || minutes != 60 {
		t.Fatalf("the open did not extend the code to 60 minutes: %v %v", minutes, err)
	}
	is(t, "open again with the code", openRequest(w, r.ID, access, code("123456")), nil)
	is(t, "submit with a wrong code", w.st.SubmitRequestLink(w.ctx, r.ID, access, code("000000"), rnd(32), rnd(272)), store.ErrCode)
	is(t, "submit with the code", w.st.SubmitRequestLink(w.ctx, r.ID, access, code("123456"), rnd(32), rnd(272)), nil)
	is(t, "the code is used", w.st.SubmitRequestLink(w.ctx, r.ID, access, code("123456"), rnd(32), rnd(272)), store.ErrCode)
	is(t, "code for a request without email", openRequest(w, plain.ID, access, code("123456")), store.ErrInvalid)
	if l := w.requestState(alice, r.ID); l.Submissions != 1 || l.CodeFailures != 1 || l.CodesSent != 1 {
		t.Fatalf("listed %+v", l)
	}
	// five wrong codes lock the request
	w.allowNextCode("request_links", r.ID)
	is(t, "code", w.st.SendRequestLinkCode(w.ctx, r.ID, access, mailKey, "222222", code("222222")), nil)
	for range 4 {
		is(t, "wrong code", openRequest(w, r.ID, access, code("111111")), store.ErrCode)
	}
	is(t, "locked", openRequest(w, r.ID, access, code("222222")), store.ErrNotFound)
	if l := w.requestState(alice, r.ID); l.State != store.RequestLocked {
		t.Fatalf("listed %+v", l)
	}
	// MC-8 per link, revocation and the last submission clear
	many := newRequest(1, access)
	many.Mail = rnd(316)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, many), nil)
	w.exec("update app.request_links set codes_sent = 10 where id = $1", uidOf(many.ID))
	is(t, "eleventh code", w.st.SendRequestLinkCode(w.ctx, many.ID, access, mailKey, "123456", code("123456")), store.ErrRateLimited)
	is(t, "revoke", w.st.RevokeRequestLink(w.ctx, alice.full, many.ID), nil)
	last := newRequest(1, access)
	last.Mail = rnd(316)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, last), nil)
	is(t, "code", w.st.SendRequestLinkCode(w.ctx, last.ID, access, mailKey, "123456", code("123456")), nil)
	is(t, "last submission", w.st.SubmitRequestLink(w.ctx, last.ID, access, code("123456"), rnd(32), rnd(272)), nil)
	var cleared bool
	if err := w.db.Admin.QueryRow(w.ctx, `select bool_and(mail is null and code_hash is null) from app.request_links
	                                      where id = any($1)`, [][]byte{uidOf(many.ID).([]byte), uidOf(last.ID).([]byte)}).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("secrets left: %v", err)
	}
	exp := newRequest(1, access)
	exp.Mail = rnd(316)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, exp), nil)
	w.exec("update app.request_links set expires_at = now() - interval '1 second' where id = $1", uidOf(exp.ID))
	if _, err := w.st.PurgeRequestLinks(w.ctx); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		_, _, _ = w.st.OpenRequestLink(w.ctx, plain.ID, rnd(32), nil) // ten wrong access secrets lock
	}
	if err := w.db.Admin.QueryRow(w.ctx, `select bool_and(mail is null) from app.request_links where id = $1`,
		uidOf(exp.ID)).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("expiry left the sealed address: %v", err)
	}
}

func openRequest(w *world, id store.ID, access, codeHash []byte) error {
	_, _, err := w.st.OpenRequestLink(w.ctx, id, access, codeHash)
	return err
}

// TestMailQueue: the mailer's role claims each job once with its secrets and reports it; the report wipes the
// secrets; the runtime role cannot claim; expired jobs are wiped and old rows deleted (MC-9, MC-10).
func TestMailQueue(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access, mailKey := rnd(32), rnd(32)
	s := newShare(5, access)
	s.Mail = rnd(316)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, s), nil)
	r := newRequest(1, access)
	r.Mail = rnd(316)
	is(t, "create", w.st.CreateRequestLink(w.ctx, alice.full, r), nil)
	is(t, "share code", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "123456", code("123456")), nil)
	is(t, "request code", w.st.SendRequestLinkCode(w.ctx, r.ID, access, mailKey, "654321", code("654321")), nil)

	_, err := w.st.ClaimMail(w.ctx, 10)
	is(t, "the runtime role claims", err, store.ErrForbidden)
	is(t, "the runtime role reports", w.st.MailResult(w.ctx, 1, store.MailSent), store.ErrForbidden)

	m := w.mailer()
	jobs, err := m.ClaimMail(w.ctx, 1)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim one: %v %v", jobs, err)
	}
	more, err := m.ClaimMail(w.ctx, 100)
	if err != nil || len(more) != 1 {
		t.Fatalf("claim the rest: %v %v", more, err)
	}
	jobs = append(jobs, more...)
	if again, err := m.ClaimMail(w.ctx, 10); err != nil || len(again) != 0 {
		t.Fatalf("claimed twice: %v %v", again, err)
	}
	if jobs[0].Kind != store.MailKindShare || jobs[0].Link != s.ID || jobs[0].Code != "123456" ||
		string(jobs[0].MailKey) != string(mailKey) || string(jobs[0].Sealed) != string(s.Mail) {
		t.Fatalf("share job %+v", jobs[0])
	}
	if jobs[1].Kind != store.MailKindRequest || jobs[1].Link != r.ID || jobs[1].Code != "654321" {
		t.Fatalf("request job %+v", jobs[1])
	}
	is(t, "unknown outcome", m.MailResult(w.ctx, jobs[0].ID, "delivered"), store.ErrInvalid)
	is(t, "sent", m.MailResult(w.ctx, jobs[0].ID, store.MailSent), nil)
	is(t, "invalid", m.MailResult(w.ctx, jobs[1].ID, store.MailInvalid), nil)
	is(t, "reported twice", m.MailResult(w.ctx, jobs[1].ID, store.MailSent), nil) // no effect
	var wiped bool
	if err := w.db.Admin.QueryRow(w.ctx, `select bool_and(sealed is null and mail_key is null and code is null
	                                        and outcome is not null) from app.mail_jobs`).Scan(&wiped); err != nil || !wiped {
		t.Fatalf("report left secrets: %v", err)
	}
	var outcome string
	if err := w.db.Admin.QueryRow(w.ctx, "select outcome from app.mail_jobs where id = $1", jobs[1].ID).Scan(&outcome); err != nil || outcome != store.MailInvalid {
		t.Fatalf("outcome %q %v", outcome, err)
	}
	if _, err := m.ClaimMail(w.ctx, -5); err != nil {
		t.Fatalf("negative limit: %v", err)
	}

	// the owner's export lists the code mails and the counters, nothing secret (EX-1)
	doc := w.export(alice)
	codes := rows(t, doc, "mail_codes", "kind", "log_ref", "created_at", "outcome")
	if len(codes) != 2 || codes[0]["kind"] != "share" || codes[0]["outcome"] != store.MailSent ||
		codes[1]["kind"] != "request" || codes[1]["outcome"] != store.MailInvalid {
		t.Fatalf("mail codes %v", codes)
	}
	shares := rows(t, doc, "share_links", "log_ref", "created_at", "expires_at", "max_views", "views", "failed_attempts",
		"revoked_at", "ended_at", "email", "codes_sent", "code_failures")
	if len(shares) != 1 || shares[0]["email"] != true || shares[0]["codes_sent"] != float64(1) {
		t.Fatalf("share links %v", shares)
	}

	// an unclaimed job expires: the purge wipes it, a day later deletes it
	w.allowNextCode("share_links", s.ID)
	is(t, "code", w.st.SendShareLinkCode(w.ctx, s.ID, access, mailKey, "777777", code("777777")), nil)
	w.exec("update app.mail_jobs set expires_at = now() - interval '1 second' where sealed is not null")
	if n, err := w.st.PurgeMailJobs(w.ctx); err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if jobs, err := m.ClaimMail(w.ctx, 10); err != nil || len(jobs) != 0 {
		t.Fatalf("claimed an expired job: %v %v", jobs, err)
	}
	w.exec("update app.mail_jobs set created_at = now() - interval '25 hours'")
	if n, err := w.st.PurgeMailJobs(w.ctx); err != nil || n != 3 {
		t.Fatalf("purge old rows: %d %v", n, err)
	}
}

// TestMailQueueLimits: 20 codes per owner and 24 hours, 200 queued jobs in total (MC-12); a deleted account's jobs go.
func TestMailQueueLimits(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	access, mailKey := rnd(32), rnd(32)
	newMailShare := func(m *member) store.ID {
		s := newShare(1, access)
		s.Mail = rnd(316)
		is(t, "create", w.st.CreateShareLink(w.ctx, m.full, s), nil)
		return s.ID
	}
	w.exec(`insert into app.mail_jobs (owner_account, kind, link_id, outcome, done_at, expires_at)
	        select $1, 1, gen_random_uuid(), 'sent', now(), now() + interval '10 minutes' from generate_series(1, 20)`,
		uidOf(alice.id))
	is(t, "21st code of an owner", w.st.SendShareLinkCode(w.ctx, newMailShare(alice), access, mailKey, "123456", code("123456")), store.ErrRateLimited)
	is(t, "another owner", w.st.SendShareLinkCode(w.ctx, newMailShare(bob), access, mailKey, "123456", code("123456")), nil)
	w.exec(`insert into app.mail_jobs (owner_account, kind, link_id, sealed, mail_key, code, expires_at)
	        select gen_random_uuid(), 1, gen_random_uuid(), $1, $2, '000000', now() + interval '10 minutes'
	          from generate_series(1, 199)`, rnd(316), rnd(32))
	is(t, "201st queued job", w.st.SendShareLinkCode(w.ctx, newMailShare(bob), access, mailKey, "123456", code("123456")), store.ErrRateLimited)

	// account deletion takes the account's queue rows with it
	w.exec("update app.accounts set deleted_at = now() where id = $1", uidOf(alice.id))
	var n int
	if err := w.db.Admin.QueryRow(w.ctx, "select count(*) from app.mail_jobs where owner_account = $1", uidOf(alice.id)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d jobs of a deleted account: %v", n, err)
	}
}
