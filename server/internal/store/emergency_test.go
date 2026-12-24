package store_test

import (
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

const week = 7 * 24 * 3600

// emergencyAuthority registers an emergency authority of m and returns its id and kid.
func (w *world) emergencyAuthority(m *member) (store.ID, []byte) {
	w.t.Helper()
	id, kid := rid(), rnd(32)
	if err := w.st.RegisterAuthority(w.ctx, m.full, id, "emergency", kid, rnd(64)); err != nil {
		w.t.Fatal(err)
	}
	return id, kid
}

// knows lets m read the present logs of the others as a former co-member (05 SH-2a), without any live membership: a
// connection that lets it name them as trustees (EA-33).
func (w *world) knows(m *member, others ...*member) {
	w.t.Helper()
	for _, o := range others {
		w.exec("insert into app.former_peers (reader_account, account_id, upto) values ($1, $2, 1000)", m.id, o.id)
	}
}

func setup(auth store.ID, trustees ...*member) store.NewEmergencySetup {
	n := store.NewEmergencySetup{Authority: auth, Threshold: 2, Wait: week}
	for i, t := range trustees {
		n.Shares = append(n.Shares, store.EmergencyShareUpload{Trustee: t.id, Index: i + 1, Envelope: []byte{byte(i + 1)}})
	}
	return n
}

// TestEmergency covers 12 §8 (EA-27, EA-28) at the store level: setups, shares, requests with the server-side
// waiting period and veto, releases, the emergency sign-in and recovery-envelope gate, links for log reads and the
// cleanup when a trustee's or the owner's account is deleted.
func TestEmergency(t *testing.T) {
	w := newWorld(t)
	owner, a, b, c := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("trustee-b"), w.signUp("trustee-c")
	org := w.org(owner, map[*member]string{a: "member", b: "member", c: "member"}) // connected accounts (EA-33)
	auth, kid := w.emergencyAuthority(owner)

	is(t, "setup without account.write", w.st.CreateEmergencySetup(w.ctx, owner.with(store.AccountRead), setup(auth, a, b)), store.ErrForbidden)
	is(t, "setup of a device authority", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(owner.authority, a, b)), store.ErrInvalid)
	is(t, "setup with the owner as trustee", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, owner, a)), store.ErrInvalid)
	few := setup(auth, a, b)
	few.Threshold = 3
	is(t, "k > n", w.st.CreateEmergencySetup(w.ctx, owner.full, few), store.ErrInvalid)
	dup := setup(auth, a, b)
	dup.Shares[1].Index = 1
	is(t, "duplicate index", w.st.CreateEmergencySetup(w.ctx, owner.full, dup), store.ErrConflict)
	is(t, "setup", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, a, b, c)), nil)
	w.exec("delete from app.org_members where org_id = $1", org) // from here on only the setup links them
	is(t, "setup again", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, a, b)), store.ErrConflict)

	sh, _, err := w.st.ListEmergencyShares(w.ctx, b.full, store.EmergencySharesPage{Limit: 256})
	is(t, "shares", err, nil)
	if len(sh) != 1 || sh[0].Owner != owner.id || sh[0].Authority != auth || sh[0].Index != 2 || sh[0].Wait != week ||
		sh[0].Threshold != 2 || string(sh[0].Envelope) != "\x02" {
		t.Fatalf("shares of b: %+v", sh)
	}
	sh, _, _ = w.st.ListEmergencyShares(w.ctx, b.with(store.VaultRead), store.EmergencySharesPage{Limit: 256})
	if len(sh) != 0 {
		t.Fatal("shares without account.read")
	}

	stranger := w.signUp("stranger")
	_, err = w.st.CreateEmergencyRequest(w.ctx, stranger.full, rid(), owner.id, auth, []byte("q"))
	is(t, "request by a stranger", err, store.ErrNotFound)
	_, err = w.st.CreateEmergencyRequest(w.ctx, a.with(store.AccountRead), rid(), owner.id, auth, []byte("q"))
	is(t, "request without account.write", err, store.ErrForbidden)
	q := rid()
	at, err := w.st.CreateEmergencyRequest(w.ctx, a.full, q, owner.id, auth, []byte("q"))
	is(t, "request", err, nil)
	if at.IsZero() {
		t.Fatal("no server time")
	}
	for _, m := range []*member{owner, a, b, c} {
		rs, _, err := w.st.ListEmergencyRequests(w.ctx, m.full, store.EmergencyAll, store.ID{}, 256)
		is(t, "requests", err, nil)
		if len(rs) != 1 || rs[0].ID != q || rs[0].Requester != a.id || rs[0].Owner != owner.id || rs[0].Vetoed || rs[0].Wait != week {
			t.Fatalf("requests of %s: %+v", m.handle, rs)
		}
	}
	if rs, _, _ := w.st.ListEmergencyRequests(w.ctx, stranger.full, store.EmergencyAll, store.ID{}, 256); len(rs) != 0 {
		t.Fatal("a stranger sees requests")
	}

	// waiting period (server clock), requester, second release
	is(t, "early release", w.st.PutEmergencyRelease(w.ctx, b.full, q, []byte("r")), store.ErrInvalid)
	is(t, "unknown request", w.st.PutEmergencyRelease(w.ctx, b.full, rid(), []byte("r")), store.ErrNotFound)
	is(t, "release without account.write", w.st.PutEmergencyRelease(w.ctx, b.with(store.AccountRead), q, []byte("r")), store.ErrForbidden)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.emergency_requests set created_at = created_at - interval '8 days' where id = $1", q); err != nil {
		t.Fatal(err)
	}
	is(t, "release by the requester", w.st.PutEmergencyRelease(w.ctx, a.full, q, []byte("r")), store.ErrNotFound)
	is(t, "release by a stranger", w.st.PutEmergencyRelease(w.ctx, stranger.full, q, []byte("r")), store.ErrNotFound)
	is(t, "release", w.st.PutEmergencyRelease(w.ctx, b.full, q, []byte("rb")), nil)
	is(t, "release again", w.st.PutEmergencyRelease(w.ctx, b.full, q, []byte("rb")), store.ErrConflict)
	rel, err := w.st.ListEmergencyReleases(w.ctx, a.full, q)
	is(t, "releases", err, nil)
	if len(rel) != 1 || rel[0].Trustee != b.id || rel[0].Index != 2 || string(rel[0].Envelope) != "rb" {
		t.Fatalf("releases: %+v", rel)
	}
	_, err = w.st.ListEmergencyReleases(w.ctx, b.full, q)
	is(t, "releases of another's request", err, store.ErrNotFound)
	_, err = w.st.ListEmergencyReleases(w.ctx, a.with(store.VaultRead), q)
	is(t, "releases without account.read", err, store.ErrNotFound)

	// gate: the emergency authority signs in and its envelope is fetched only while the request is open
	if _, err := w.st.PutEnvelope(w.ctx, owner.full, store.Envelope{ID: rid(), Recipient: kid, Payload: []byte("ak")}); err != nil {
		t.Fatal(err)
	}
	kind, _, err := w.st.SigninAuthority(w.ctx, owner.id, auth)
	is(t, "emergency sign-in", err, nil)
	if kind != "emergency" {
		t.Fatalf("kind %q", kind)
	}
	m, err := w.st.Recovery(w.ctx, "owner", 0, 16)
	is(t, "recovery material", err, nil)
	if len(m.Envelopes) != 1 {
		t.Fatalf("%d recovery envelopes while open", len(m.Envelopes))
	}

	// log links (EA-28)
	for _, pair := range [][2]*member{{a, owner}, {owner, c}, {b, c}} {
		l, err := w.st.GetPeerLog(w.ctx, pair[0].full, pair[1].id, 0, 16)
		is(t, "linked log", err, nil)
		if len(l.Entries) != 1 || l.Prefix {
			t.Fatalf("linked log of %s for %s: %+v", pair[1].handle, pair[0].handle, l)
		}
	}
	_, err = w.st.GetPeerLog(w.ctx, stranger.full, owner.id, 0, 16)
	is(t, "stranger", err, store.ErrNotFound)

	// veto
	is(t, "veto by a trustee", w.st.VetoEmergencyRequest(w.ctx, b.full, q), store.ErrNotFound)
	is(t, "veto without account.write", w.st.VetoEmergencyRequest(w.ctx, owner.with(store.AccountRead), q), store.ErrForbidden)
	is(t, "veto", w.st.VetoEmergencyRequest(w.ctx, owner.full, q), nil)
	if rel, _ := w.st.ListEmergencyReleases(w.ctx, a.full, q); len(rel) != 0 {
		t.Fatal("releases kept after the veto")
	}
	is(t, "release after the veto", w.st.PutEmergencyRelease(w.ctx, c.full, q, []byte("r")), store.ErrInvalid)
	_, _, err = w.st.SigninAuthority(w.ctx, owner.id, auth)
	is(t, "emergency sign-in after the veto", err, store.ErrNotFound)
	m, _ = w.st.Recovery(w.ctx, "owner", 0, 16)
	if len(m.Envelopes) != 0 {
		t.Fatal("recovery envelope after the veto")
	}

	// at most 2 open requests per requester and setup (EA-31): one trustee cannot lock the others out
	var bq []store.ID
	for i := range 3 {
		id := rid()
		_, err := w.st.CreateEmergencyRequest(w.ctx, b.full, id, owner.id, auth, []byte("q"))
		if i == 2 {
			is(t, "third open request", err, store.ErrRateLimited)
		} else {
			is(t, "open request", err, nil)
			bq = append(bq, id)
		}
	}
	cq := rid()
	_, err = w.st.CreateEmergencyRequest(w.ctx, c.full, cq, owner.id, auth, []byte("q"))
	is(t, "another trustee's request", err, nil)
	// expiry: wait + 30 days after creation a request is not listed, takes no release, opens no gate and no longer
	// counts for the cap
	age := func(id store.ID, d string) {
		t.Helper()
		if _, err := w.db.Admin.Exec(w.ctx, "update app.emergency_requests set created_at = now() - $2::interval where id = $1", id, d); err != nil {
			t.Fatal(err)
		}
	}
	age(cq, "36 days 23 hours")
	is(t, "release just before the expiry", w.st.PutEmergencyRelease(w.ctx, b.full, cq, []byte("r")), nil)
	_, _, err = w.st.SigninAuthority(w.ctx, owner.id, auth)
	is(t, "emergency sign-in before the expiry", err, nil)
	age(cq, "37 days 1 minute")
	is(t, "release after the expiry", w.st.PutEmergencyRelease(w.ctx, a.full, cq, []byte("r")), store.ErrInvalid)
	_, _, err = w.st.SigninAuthority(w.ctx, owner.id, auth)
	is(t, "emergency sign-in after the expiry", err, store.ErrNotFound)
	m, _ = w.st.Recovery(w.ctx, "owner", 0, 16)
	if len(m.Envelopes) != 0 {
		t.Fatal("recovery envelope after the expiry")
	}
	rs, _, err := w.st.ListEmergencyRequests(w.ctx, owner.full, store.EmergencyAll, store.ID{}, 256)
	is(t, "requests", err, nil)
	for _, r := range rs {
		if r.ID == cq {
			t.Fatalf("expired request listed: %+v", r)
		}
	}
	if len(rs) != 3 { // the vetoed q and b's two
		t.Fatalf("%d open requests listed", len(rs))
	}
	age(bq[0], "38 days")
	_, err = w.st.CreateEmergencyRequest(w.ctx, b.full, rid(), owner.id, auth, []byte("q"))
	is(t, "request after one of two expired", err, nil)

	// a deleted trustee leaves no share; deleting the setup removes the rest
	is(t, "delete trustee c", w.st.DeleteAccount(w.ctx, c.full, c.authority), nil)
	if n := w.count("select count(*) from app.emergency_shares where trustee_id = $1", c.id); n != 0 {
		t.Fatalf("%d shares of a deleted trustee", n)
	}
	is(t, "delete setup without account.write", w.st.DeleteEmergencySetup(w.ctx, owner.with(store.AccountRead), auth), store.ErrForbidden)
	is(t, "delete setup", w.st.DeleteEmergencySetup(w.ctx, owner.full, auth), nil)
	is(t, "delete setup again", w.st.DeleteEmergencySetup(w.ctx, owner.full, auth), store.ErrNotFound)
	if n := w.count("select count(*) from app.emergency_requests"); n != 0 {
		t.Fatalf("%d requests after the delete", n)
	}

	// a deleted owner leaves no setup
	w.org(a, map[*member]string{owner: "member", b: "member"})
	auth2, _ := w.emergencyAuthority(owner)
	is(t, "second setup", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth2, a, b)), nil)
	is(t, "setup with a deleted trustee", w.st.CreateEmergencySetup(w.ctx, a.full, setup(rid(), b, c)), store.ErrInvalid)
	is(t, "delete owner", w.st.DeleteAccount(w.ctx, owner.full, owner.authority), nil)
	if n := w.count("select count(*) from app.emergency_setups"); n != 0 {
		t.Fatalf("%d setups after the owner's deletion", n)
	}
}

// rawSetup stores a setup of m for a new emergency authority directly, without the checks of the store (EA-33): any
// trustees, also next to another setup; every trustee gets a share.
func (w *world) rawSetup(m *member, trustees ...*member) store.ID {
	w.t.Helper()
	auth, _ := w.emergencyAuthority(m)
	w.exec("insert into app.emergency_setups (account_id, authority_id, threshold, wait_seconds) values ($1, $2, 2, $3)", m.id, auth, week)
	for i, t := range trustees {
		w.exec("insert into app.emergency_shares (account_id, authority_id, trustee_id, idx, envelope) values ($1, $2, $3, $4, 'share')",
			m.id, auth, t.id, i+1)
	}
	return auth
}

// requests stores n requests of requester against a setup and returns the ids.
func (w *world) requests(owner, requester *member, auth store.ID, n int) []store.ID {
	w.t.Helper()
	var ids []store.ID
	for range n {
		id := rid()
		w.exec("insert into app.emergency_requests (id, account_id, authority_id, requester_id, request) values ($1, $2, $3, $4, 'q')",
			id, owner.id, auth, requester.id)
		ids = append(ids, id)
	}
	return ids
}

// TestRule_EA32_ListingNotCrowdedOut: however many setups and requests of others name an account as a trustee, it sees
// the request against its own account and, page by page, everything else; a client from before gets the own one first.
func TestRule_EA32_ListingNotCrowdedOut(t *testing.T) {
	w := newWorld(t)
	owner, a, noisy := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("noisy")
	own := w.requests(owner, a, w.rawSetup(owner, a, noisy), 1)[0]
	w.exec("update app.emergency_requests set created_at = now() - interval '1 day'") // older than all of the noise
	want := map[store.ID]bool{}
	for range 3 {
		for _, id := range w.requests(noisy, a, w.rawSetup(noisy, a, owner), 100) {
			want[id] = true
		}
	}

	rs, more, err := w.st.ListEmergencyRequests(w.ctx, owner.full, store.EmergencyAll, store.ID{}, 256)
	is(t, "one list", err, nil)
	if len(rs) != 256 || !more || rs[0].ID != own {
		t.Fatalf("one list: %d, more %v, first is the own one: %v", len(rs), more, len(rs) > 0 && rs[0].ID == own)
	}
	rs, more, err = w.st.ListEmergencyRequests(w.ctx, owner.full, store.EmergencyOwn, store.ID{}, 1)
	is(t, "own requests", err, nil)
	if len(rs) != 1 || more || rs[0].ID != own {
		t.Fatalf("own requests: %d, more %v", len(rs), more)
	}
	var after store.ID
	pages := 0
	for more = true; more; pages++ {
		rs, more, err = w.st.ListEmergencyRequests(w.ctx, owner.full, store.EmergencyTrustee, after, 128)
		is(t, "trustee page", err, nil)
		for _, r := range rs {
			if !want[r.ID] {
				t.Fatalf("listed twice, or not a request as a trustee: %+v", r)
			}
			delete(want, r.ID)
		}
		after = rs[len(rs)-1].ID
	}
	if pages != 3 || len(want) != 0 {
		t.Fatalf("%d pages, %d requests missing", pages, len(want))
	}
	if rs, _, _ := w.st.ListEmergencyRequests(w.ctx, owner.with(store.VaultRead), store.EmergencyOwn, store.ID{}, 256); len(rs) != 0 {
		t.Fatal("requests without account.read")
	}

	// Shares: page by page, and one owner's directly.
	var p store.EmergencySharesPage
	seen := 0
	for more = true; more; {
		var sh []store.EmergencyShare
		p.Limit = 2
		sh, more, err = w.st.ListEmergencyShares(w.ctx, a.full, p)
		is(t, "share page", err, nil)
		seen += len(sh)
		p.AfterOwner, p.AfterAuthority = sh[len(sh)-1].Owner, sh[len(sh)-1].Authority
	}
	if seen != 4 {
		t.Fatalf("%d shares over all pages", seen)
	}
	sh, more, err := w.st.ListEmergencyShares(w.ctx, a.full, store.EmergencySharesPage{Owner: owner.id, Limit: 1})
	is(t, "share of one owner", err, nil)
	if len(sh) != 1 || more || sh[0].Owner != owner.id {
		t.Fatalf("share of one owner: %+v, more %v", sh, more)
	}
}

// TestRule_EA33_OneSetup: an account has one setup; one whose authority was revoked makes room (also with a deletion
// that never arrived), one in force does not, also under two devices at once; setups from before stay usable.
func TestRule_EA33_OneSetup(t *testing.T) {
	w := newWorld(t)
	owner, a, b := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("trustee-b")
	w.org(owner, map[*member]string{a: "member", b: "member"})
	first, _ := w.emergencyAuthority(owner)
	second, _ := w.emergencyAuthority(owner)
	is(t, "setup", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(first, a, b)), nil)
	w.requests(owner, a, first, 1)
	is(t, "another authority", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(second, a, b)), store.ErrConflict)
	if n := w.count("select count(*) from app.emergency_requests"); n != 1 {
		t.Fatal("the refused setup removed a request")
	}
	is(t, "revoke", w.st.RevokeAuthority(w.ctx, owner.full, first), nil)
	is(t, "an invalid setup keeps the old one", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(second, owner, a)), store.ErrInvalid)
	if n := w.count("select count(*) from app.emergency_setups where authority_id = $1", first); n != 1 {
		t.Fatal("a refused setup removed the old one")
	}
	is(t, "after the revocation", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(second, a, b)), nil)
	if n := w.count("select count(*) from app.emergency_setups"); n != 1 {
		t.Fatalf("%d setups", n)
	}

	// Two devices at once: one wins.
	x, y := w.signUp("two-devices"), w.signUp("two-setups")
	w.org(x, map[*member]string{a: "member", b: "member"})
	auths := make([]store.ID, 8)
	for i := range auths {
		auths[i], _ = w.emergencyAuthority(x)
	}
	errs := make(chan error)
	for _, id := range auths {
		go func() { errs <- w.st.CreateEmergencySetup(w.ctx, x.full, setup(id, a, b)) }()
	}
	won := 0
	for range auths {
		if err := <-errs; err == nil {
			won++
		} else {
			is(t, "the slower device", err, store.ErrConflict)
		}
	}
	if won != 1 {
		t.Fatalf("%d setups created at once", won)
	}

	// Two setups from before the rule: both listed, vetoed and deleted as before.
	s1, s2 := w.rawSetup(y, a, b), w.rawSetup(y, a, b)
	w.requests(y, a, s1, 1)
	w.requests(y, a, s2, 1)
	rs, _, err := w.st.ListEmergencyRequests(w.ctx, y.full, store.EmergencyOwn, store.ID{}, 256)
	is(t, "requests of both", err, nil)
	if len(rs) != 2 {
		t.Fatalf("%d requests", len(rs))
	}
	is(t, "veto", w.st.VetoEmergencyRequest(w.ctx, y.full, rs[0].ID), nil)
	is(t, "delete one", w.st.DeleteEmergencySetup(w.ctx, y.full, s1), nil)
	is(t, "delete the other", w.st.DeleteEmergencySetup(w.ctx, y.full, s2), nil)
}

// TestRule_EA33_ConnectedTrustees: a setup never opens the log of an account the owner could not read before; the
// refusal is the same for an account that does not exist. A common vault, org or setup is a connection, a former one
// while nothing was added to the log since.
func TestRule_EA33_ConnectedTrustees(t *testing.T) {
	w := newWorld(t)
	owner, a, b := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("trustee-b")
	auth, _ := w.emergencyAuthority(owner)
	o := w.org(owner, map[*member]string{a: "member"})
	try := func(what string, trustee *member, want error) {
		t.Helper()
		is(t, what, w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, a, trustee)), want)
		if want == nil {
			is(t, what+": delete", w.st.DeleteEmergencySetup(w.ctx, owner.full, auth), nil)
			return
		}
		if n := w.count("select count(*) from app.emergency_setups where account_id = $1", owner.id); n != 0 {
			t.Fatalf("%s: a refused setup is stored", what)
		}
	}
	try("a stranger", b, store.ErrInvalid)
	if _, _, err := w.peer(owner, b.id); err == nil {
		t.Fatal("the refused setup opened the stranger's log")
	}
	try("an unknown account", &member{id: rid()}, store.ErrInvalid)
	w.rawSetup(b, owner, a)
	try("a live setup of the other side", b, nil)
	w.exec("delete from app.emergency_setups where account_id = $1", b.id)
	try("the setup ended", b, store.ErrInvalid)
	w.exec("insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')", o, b.id)
	try("a common org", b, nil)
	w.exec("delete from app.org_members where org_id = $1 and account_id = $2", o, b.id)
	w.wantPeer("former member", owner, b.id, 1, true)
	try("a former member, unchanged log", b, nil)
	w.grow(b, 1)
	try("a former member, longer log", b, store.ErrInvalid)
	w.shareVault(owner, b, "read")
	try("a common vault", b, nil)
}

// TestRule_EA27_VetoEndsSessions: a veto ends the sessions the emergency authority opened, unless another request still
// lets it sign in; sessions of the owner's devices stay.
func TestRule_EA27_VetoEndsSessions(t *testing.T) {
	w := newWorld(t)
	owner, a, b := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("trustee-b")
	auth := w.rawSetup(owner, a, b)
	qs := w.requests(owner, a, auth, 2)
	w.exec("update app.emergency_requests set created_at = now() - interval '8 days'")
	open := func(authority store.ID) {
		w.exec("insert into app.sessions (token_hash, account_id, method, authority_id, session_key, privileges, expires_at) "+
			"values ($1, $2, 'authority', $3, $4, '{account.read}', now() + interval '1 hour')", rnd(32), owner.id, authority, rnd(32))
	}
	open(auth)
	open(owner.authority)
	live := func(authority store.ID) int {
		return w.count("select count(*) from app.sessions where authority_id = $1 and revoked_at is null", authority)
	}
	device := live(owner.authority)
	is(t, "first veto", w.st.VetoEmergencyRequest(w.ctx, owner.full, qs[0]), nil)
	if live(auth) != 1 {
		t.Fatal("the session ended while another request is open")
	}
	is(t, "second veto", w.st.VetoEmergencyRequest(w.ctx, owner.full, qs[1]), nil)
	if live(auth) != 0 || live(owner.authority) != device {
		t.Fatalf("after the veto: %d emergency sessions, %d of the device", live(auth), live(owner.authority))
	}
}
