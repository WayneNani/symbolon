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
	is(t, "setup again", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, a, b)), store.ErrConflict)

	sh, err := w.st.ListEmergencyShares(w.ctx, b.full)
	is(t, "shares", err, nil)
	if len(sh) != 1 || sh[0].Owner != owner.id || sh[0].Authority != auth || sh[0].Index != 2 || sh[0].Wait != week ||
		sh[0].Threshold != 2 || string(sh[0].Envelope) != "\x02" {
		t.Fatalf("shares of b: %+v", sh)
	}
	sh, _ = w.st.ListEmergencyShares(w.ctx, b.with(store.VaultRead))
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
		rs, err := w.st.ListEmergencyRequests(w.ctx, m.full)
		is(t, "requests", err, nil)
		if len(rs) != 1 || rs[0].ID != q || rs[0].Requester != a.id || rs[0].Owner != owner.id || rs[0].Vetoed || rs[0].Wait != week {
			t.Fatalf("requests of %s: %+v", m.handle, rs)
		}
	}
	if rs, _ := w.st.ListEmergencyRequests(w.ctx, stranger.full); len(rs) != 0 {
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
	rs, err := w.st.ListEmergencyRequests(w.ctx, owner.full)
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
	auth2, _ := w.emergencyAuthority(owner)
	is(t, "second setup", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth2, a, b)), nil)
	is(t, "setup with a deleted trustee", w.st.CreateEmergencySetup(w.ctx, a.full, setup(rid(), b, c)), store.ErrInvalid)
	is(t, "delete owner", w.st.DeleteAccount(w.ctx, owner.full, owner.authority), nil)
	if n := w.count("select count(*) from app.emergency_setups"); n != 0 {
		t.Fatalf("%d setups after the owner's deletion", n)
	}
}
