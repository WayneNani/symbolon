package store_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// newShare returns a share with a random id, ciphertext and verifier hash (the store does not interpret them).
func newShare(views int, access []byte) store.NewShareLink {
	return store.NewShareLink{ID: rid(), Meta: []byte("meta"), Blob: rnd(60), Verifier: access,
		Expires: time.Now().Add(24 * time.Hour), MaxViews: views}
}

func (w *world) listShares(m *member) []store.ShareLinkInfo {
	w.t.Helper()
	out, _, err := w.st.ListShareLinks(w.ctx, m.full, store.ID{}, 256)
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) shareState(m *member, id store.ID) store.ShareLinkInfo {
	w.t.Helper()
	for _, l := range w.listShares(m) {
		if l.ID == id {
			return l
		}
	}
	w.t.Fatalf("share %x not listed", id)
	return store.ShareLinkInfo{}
}

// TestShareLinks covers spec/08 §5: create (SL-10), list, open with view counting and deletion of the ciphertext
// with the last view (SL-11), failed attempts and the lock (SL-12), expiry and purge (SL-13), revocation (SL-14) and
// the audit trail without ids (SL-16).
func TestShareLinks(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	access := rnd(32)

	one := newShare(1, access)
	is(t, "create without account.write", w.st.CreateShareLink(w.ctx, alice.with(store.AccountRead), one), store.ErrForbidden)
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, one), nil)
	is(t, "same id again", w.st.CreateShareLink(w.ctx, bob.full, one), store.ErrConflict)
	past := newShare(1, access)
	past.Expires = time.Now().Add(-time.Second)
	is(t, "expired on creation", w.st.CreateShareLink(w.ctx, alice.full, past), store.ErrInvalid)
	far := newShare(1, access)
	far.Expires = time.Now().Add(30*24*time.Hour + 2*time.Hour)
	is(t, "beyond 30 days", w.st.CreateShareLink(w.ctx, alice.full, far), store.ErrInvalid)
	edge := newShare(1, access)
	edge.Expires = time.Now().Add(30 * 24 * time.Hour)
	is(t, "30 days", w.st.CreateShareLink(w.ctx, alice.full, edge), nil)
	bad := newShare(0, access)
	is(t, "zero views", w.st.CreateShareLink(w.ctx, alice.full, bad), store.ErrInvalid)

	if l := w.shareState(alice, one.ID); l.State != store.ShareActive || l.MaxViews != 1 || len(l.Views) != 0 {
		t.Errorf("new share: %+v", l)
	}
	if got := w.listShares(bob); len(got) != 0 {
		t.Errorf("bob sees alice's shares: %+v", got)
	}
	if got, _, err := w.st.ListShareLinks(w.ctx, alice.with(store.AccountWrite), store.ID{}, 9); err != nil || len(got) != 0 {
		t.Errorf("list without account.read: %+v %v", got, err)
	}

	// Open: a wrong access secret is counted, the right one returns the share once.
	_, _, err := w.st.OpenShareLink(w.ctx, one.ID, rnd(32), nil)
	is(t, "wrong access", err, store.ErrForbidden)
	meta, blob, err := w.st.OpenShareLink(w.ctx, one.ID, access, nil)
	if err != nil || !bytes.Equal(meta, one.Meta) || !bytes.Equal(blob, one.Blob) {
		t.Fatalf("open: %v", err)
	}
	_, _, err = w.st.OpenShareLink(w.ctx, one.ID, access, nil)
	is(t, "second view of a one-view share", err, store.ErrNotFound)
	if l := w.shareState(alice, one.ID); l.State != store.ShareConsumed || len(l.Views) != 1 || l.Failed != 1 {
		t.Errorf("consumed share: %+v", l)
	}
	if n := w.count("select count(*) from app.share_links where id = $1 and blob is null and verifier is null and ended_at is not null", one.ID); n != 1 {
		t.Error("ciphertext kept after the last view")
	}
	_, _, err = w.st.OpenShareLink(w.ctx, rid(), access, nil)
	is(t, "unknown share", err, store.ErrNotFound)

	// Three views, then gone.
	three := newShare(3, access)
	is(t, "create three", w.st.CreateShareLink(w.ctx, alice.full, three), nil)
	for i := range 3 {
		if _, _, err := w.st.OpenShareLink(w.ctx, three.ID, access, nil); err != nil {
			t.Fatalf("view %d: %v", i, err)
		}
	}
	_, _, err = w.st.OpenShareLink(w.ctx, three.ID, access, nil)
	is(t, "fourth view", err, store.ErrNotFound)

	// Ten wrong access secrets lock the share and delete its ciphertext.
	locked := newShare(5, access)
	is(t, "create locked", w.st.CreateShareLink(w.ctx, alice.full, locked), nil)
	for i := range 10 {
		_, _, err := w.st.OpenShareLink(w.ctx, locked.ID, rnd(32), nil)
		is(t, "wrong access", err, store.ErrForbidden)
		if i == 8 {
			if l := w.shareState(alice, locked.ID); l.State != store.ShareActive || l.Failed != 9 {
				t.Errorf("after 9 failures: %+v", l)
			}
		}
	}
	_, _, err = w.st.OpenShareLink(w.ctx, locked.ID, access, nil)
	is(t, "open a locked share", err, store.ErrNotFound)
	if l := w.shareState(alice, locked.ID); l.State != store.ShareLocked || l.Failed != 10 {
		t.Errorf("locked share: %+v", l)
	}

	// Revocation: only the owner, idempotent.
	rev := newShare(2, access)
	is(t, "create rev", w.st.CreateShareLink(w.ctx, alice.full, rev), nil)
	is(t, "bob revokes", w.st.RevokeShareLink(w.ctx, bob.full, rev.ID), store.ErrNotFound)
	is(t, "revoke without account.write", w.st.RevokeShareLink(w.ctx, alice.with(store.AccountRead), rev.ID), store.ErrForbidden)
	is(t, "revoke", w.st.RevokeShareLink(w.ctx, alice.full, rev.ID), nil)
	is(t, "revoke again", w.st.RevokeShareLink(w.ctx, alice.full, rev.ID), nil)
	_, _, err = w.st.OpenShareLink(w.ctx, rev.ID, access, nil)
	is(t, "open a revoked share", err, store.ErrNotFound)
	if l := w.shareState(alice, rev.ID); l.State != store.ShareRevoked {
		t.Errorf("revoked share: %+v", l)
	}

	// Expiry: never served at or after expires_at; the purge deletes the ciphertext, later the row.
	exp := newShare(2, access)
	is(t, "create exp", w.st.CreateShareLink(w.ctx, alice.full, exp), nil)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.share_links set expires_at = now() - interval '1 second' where id = $1", exp.ID); err != nil {
		t.Fatal(err)
	}
	if l := w.shareState(alice, exp.ID); l.State != store.ShareExpired {
		t.Errorf("expired share: %+v", l)
	}
	if n := w.count("select count(*) from app.share_links where id = $1 and blob is null", exp.ID); n != 1 {
		t.Error("listing did not purge the expired ciphertext")
	}
	_, _, err = w.st.OpenShareLink(w.ctx, exp.ID, access, nil)
	is(t, "open an expired share", err, store.ErrNotFound)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.share_links set ended_at = now() - interval '31 days' where id = $1", exp.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := w.st.PurgeShareLinks(w.ctx); err != nil || n != 1 {
		t.Errorf("purge: %d %v", n, err)
	}
	if n := w.count("select count(*) from app.share_links where id = $1", exp.ID); n != 0 {
		t.Error("row kept 30 days after its end")
	}

	// The audit trail names the owner and a 32-bit prefix, never the full id.
	if n := w.count("select count(*) from app.audit_log where table_name = 'share_links' and op in ('OPEN', 'DENIED') and row_key ? 'log_ref'"); n < 5 {
		t.Errorf("audit rows: %d", n)
	}
	if n := w.count("select count(*) from app.audit_log where row_key::text like '%' || $1 || '%'", uuidString(one.ID)); n != 0 {
		t.Error("audit trail contains a full share id")
	}
}

func uuidString(id store.ID) string {
	const hex = "0123456789abcdef"
	var b []byte
	for i, c := range id {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			b = append(b, '-')
		}
		b = append(b, hex[c>>4], hex[c&15])
	}
	return string(b)
}

// TestShareLinkPaging pages through the owner's list and enforces the limit of 256 open shares.
func TestShareLinkPaging(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	for i := range 256 {
		if err := w.st.CreateShareLink(w.ctx, alice.full, newShare(1, rnd(32))); err != nil {
			t.Fatalf("share %d: %v", i, err)
		}
	}
	is(t, "257th open share", w.st.CreateShareLink(w.ctx, alice.full, newShare(1, rnd(32))), store.ErrRateLimited)
	page, more, err := w.st.ListShareLinks(w.ctx, alice.full, store.ID{}, 100)
	if err != nil || len(page) != 100 || !more {
		t.Fatalf("first page: %d %v %v", len(page), more, err)
	}
	rest, more, err := w.st.ListShareLinks(w.ctx, alice.full, page[99].ID, 200)
	if err != nil || len(rest) != 156 || more {
		t.Fatalf("second page: %d %v %v", len(rest), more, err)
	}
	_, _, err = w.st.ListShareLinks(w.ctx, alice.full, store.ID{}, -2)
	fails(t, "negative limit", err)
}

// TestShareLinkConcurrentOpen: two recipients open a one-view share at the same time; exactly one gets it (SL-11).
func TestShareLinkConcurrentOpen(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	access := rnd(32)
	for round := range 5 {
		l := newShare(1, access)
		if err := w.st.CreateShareLink(w.ctx, alice.full, l); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		results := make([]error, 4)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, results[i] = w.st.OpenShareLink(context.Background(), l.ID, access, nil)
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
			t.Fatalf("round %d: %d successful opens of a one-view share: %v", round, ok, results)
		}
	}
}

func TestShareLinkStoreFailures(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(w.ctx)
	cancel()
	_, _, err := w.st.OpenShareLink(ctx, rid(), rnd(32), nil)
	fails(t, "open with a cancelled context", err)
	_, err = w.st.PurgeShareLinks(ctx)
	fails(t, "purge with a cancelled context", err)
	alice := w.signUp("alice")
	_, _, err = w.st.ListShareLinks(ctx, alice.full, store.ID{}, 1)
	fails(t, "list with a cancelled context", err)
}

// TestShareLinkPurgeFailure: a failing purge fails the owner's list (the definer function runs as app_owner).
func TestShareLinkPurgeFailure(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	is(t, "create", w.st.CreateShareLink(w.ctx, alice.full, newShare(1, rnd(32))), nil)
	for _, sql := range []string{
		"update app.share_links set expires_at = now() - interval '1 second'", // a row the purge must touch
		`create function app.sabotaged() returns boolean language plpgsql set search_path = app, pg_temp
		 as $$ begin raise exception 'sabotaged by the test'; end $$`,
		"grant execute on function app.sabotaged() to app_owner",
		"create policy sabotage on app.share_links as restrictive for all to app_owner using (app.sabotaged())",
	} {
		if _, err := w.db.Admin.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := w.st.ListShareLinks(w.ctx, alice.full, store.ID{}, 1)
	fails(t, "list with a failing purge", err)
}
