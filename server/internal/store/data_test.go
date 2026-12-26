package store_test

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// chain appends entries 1..n to alice's account log after the genesis and returns their hashes (index = seq).
func (w *world) chain(m *member, kind string, log store.ID, prev []byte, from, n int64) [][]byte {
	w.t.Helper()
	hashes := [][]byte{prev}
	for seq := from; seq < from+n; seq++ {
		h := rnd(32)
		if err := w.st.AppendLog(w.ctx, m.full, kind, log, store.LogAppend{Seq: seq, PrevHash: prev, EntryHash: h,
			Entry: []byte{byte(seq)}}); err != nil {
			w.t.Fatalf("append %s %d: %v", kind, seq, err)
		}
		hashes, prev = append(hashes, h), h
	}
	return hashes
}

func genesisHash(w *world, m *member) []byte {
	w.t.Helper()
	e, _, err := w.st.GetLog(w.ctx, m.full, store.KindAccount, m.id, 0, 1)
	if err != nil || len(e) != 1 {
		w.t.Fatalf("genesis: %v", err)
	}
	return e[0].EntryHash
}

// TestAccountLog: only the owner with account.write appends, positions are written once and continue the chain,
// only the owner with account.read reads, and pages report whether more follow.
func TestAccountLog(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	g := genesisHash(w, alice)
	hashes := w.chain(alice, store.KindAccount, alice.id, g, 1, 3) // seq 1..3

	for _, tc := range []struct {
		name string
		id   store.Identity
		e    store.LogAppend
		want error
	}{
		{"position taken", alice.full, store.LogAppend{Seq: 3, PrevHash: hashes[2], EntryHash: rnd(32), Entry: []byte("x")}, store.ErrConflict},
		{"gap", alice.full, store.LogAppend{Seq: 5, PrevHash: hashes[3], EntryHash: rnd(32), Entry: []byte("x")}, store.ErrSequence},
		{"wrong predecessor", alice.full, store.LogAppend{Seq: 4, PrevHash: rnd(32), EntryHash: rnd(32), Entry: []byte("x")}, store.ErrSequence},
		{"empty entry", alice.full, store.LogAppend{Seq: 4, PrevHash: hashes[3], EntryHash: rnd(32)}, store.ErrInvalid},
		{"without account.write", alice.with(store.AccountRead), store.LogAppend{Seq: 4, PrevHash: hashes[3], EntryHash: rnd(32), Entry: []byte("x")}, store.ErrForbidden},
		{"bob writes alice's log", bob.full, store.LogAppend{Seq: 4, PrevHash: hashes[3], EntryHash: rnd(32), Entry: []byte("x")}, store.ErrForbidden},
	} {
		is(t, tc.name, w.st.AppendLog(w.ctx, tc.id, store.KindAccount, alice.id, tc.e), tc.want)
	}

	for _, tc := range []struct {
		name       string
		id         store.Identity
		from       int64
		limit      int
		seqs, more int // number of entries, 1 when more follow
	}{
		{"first page", alice.full, 0, 2, 2, 1},
		{"last page", alice.full, 2, 2, 2, 0},
		{"exact page", alice.full, 0, 4, 4, 0},
		{"past the end", alice.full, 9, 2, 0, 0},
		{"read-only session", alice.with(store.AccountRead), 0, 9, 4, 0},
		{"without account.read", alice.with(store.AccountWrite), 0, 9, 0, 0},
		{"bob reads alice's log", bob.full, 0, 9, 0, 0},
	} {
		e, more, err := w.st.GetLog(w.ctx, tc.id, store.KindAccount, alice.id, tc.from, tc.limit)
		if err != nil || len(e) != tc.seqs || more != (tc.more == 1) {
			t.Errorf("%s: %d entries, more %v, %v", tc.name, len(e), more, err)
		}
		if len(e) > 0 && e[0].Seq != tc.from {
			t.Errorf("%s: starts at %d", tc.name, e[0].Seq)
		}
	}
	_, _, err := w.st.GetLog(w.ctx, alice.full, store.KindAccount, alice.id, 0, -2)
	fails(t, "negative limit", err)
}

// TestVaultData: heads and item blobs of a vault are written by its admin with vault.write and read by members
// with vault.read; nobody else sees that the vault exists.
func TestVaultData(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	vault := rid()
	is(t, "create without vault.write", w.st.CreateVault(w.ctx, alice.with(store.VaultRead), vault), store.ErrForbidden)
	is(t, "create", w.st.CreateVault(w.ctx, alice.full, vault), nil)
	is(t, "create again", w.st.CreateVault(w.ctx, bob.full, vault), store.ErrConflict)
	if role, err := w.st.VaultRole(w.ctx, alice.full, vault); err != nil || role != "admin" {
		t.Errorf("VaultRole: %q %v", role, err)
	}
	_, err := w.st.VaultRole(w.ctx, bob.full, vault)
	is(t, "bob's role", err, store.ErrNotFound)

	// Vault log.
	vh := w.chain(alice, store.KindVault, vault, nil, 0, 2)
	is(t, "bob appends to the vault log", w.st.AppendLog(w.ctx, bob.full, store.KindVault, vault,
		store.LogAppend{Seq: 2, PrevHash: vh[2], EntryHash: rnd(32), Entry: []byte("x")}), store.ErrForbidden)

	// Heads.
	heads := [][]byte{nil} // heads[seq] is the predecessor hash of seq
	for seq := range int64(3) {
		h := rnd(32)
		is(t, "put head", w.st.PutHead(w.ctx, alice.full, vault, store.Head{Seq: seq, PrevHash: heads[seq], HeadHash: h, Head: []byte("head")}), nil)
		heads = append(heads, h)
	}
	prev := heads[3]
	is(t, "head position taken", w.st.PutHead(w.ctx, alice.full, vault, store.Head{Seq: 2, PrevHash: heads[2], HeadHash: rnd(32), Head: []byte("h")}), store.ErrConflict)
	is(t, "head gap", w.st.PutHead(w.ctx, alice.full, vault, store.Head{Seq: 4, PrevHash: prev, HeadHash: rnd(32), Head: []byte("h")}), store.ErrSequence)
	is(t, "bob puts a head", w.st.PutHead(w.ctx, bob.full, vault, store.Head{Seq: 3, PrevHash: prev, HeadHash: rnd(32), Head: []byte("h")}), store.ErrForbidden)
	is(t, "head without vault.write", w.st.PutHead(w.ctx, alice.with(store.VaultRead), vault, store.Head{Seq: 3, PrevHash: prev, HeadHash: rnd(32), Head: []byte("h")}), store.ErrForbidden)
	for _, tc := range []struct {
		name        string
		id          store.Identity
		from        int64
		limit, want int
		more        bool
	}{
		{"page", alice.full, 0, 2, 2, true},
		{"rest", alice.full, 2, 2, 1, false},
		{"bob", bob.full, 0, 9, 0, false},
		{"without vault.read", alice.with(store.VaultWrite), 0, 9, 0, false},
	} {
		h, more, err := w.st.GetHeads(w.ctx, tc.id, vault, tc.from, tc.limit)
		if err != nil || len(h) != tc.want || more != tc.more {
			t.Errorf("GetHeads %s: %d, %v, %v", tc.name, len(h), more, err)
		}
	}
	_, _, err = w.st.GetHeads(w.ctx, alice.full, vault, 0, -2)
	fails(t, "heads with a negative limit", err)

	// Item blobs.
	item := rid()
	is(t, "put blob", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: 0}, Blob: []byte("b0")}), nil)
	is(t, "put blob rev 1", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: 1}, Blob: []byte("b1")}), nil)
	// Blobs are stored by content (spec/04 SY-6, OI-77): the same bytes again are a conflict, other bytes at the
	// same revision (a race loser) are stored next to them, a revision needs any blob of its predecessor.
	is(t, "same bytes again", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: 1}, Blob: []byte("b1")}), store.ErrConflict)
	is(t, "race loser", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: 1}, Blob: []byte("x")}), nil)
	is(t, "rev 2 after the loser", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: 2}, Blob: []byte("b2")}), nil)
	is(t, "rev without predecessor", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: 4}, Blob: []byte("b4")}), store.ErrSequence)
	is(t, "bob puts a blob", w.st.PutItemBlobs(w.ctx, bob.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: rid(), Rev: 0}, Blob: []byte("x")}), store.ErrForbidden)
	is(t, "empty blob", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: rid(), Rev: 0}}), store.ErrInvalid)
	h := sha256Of
	refs := []store.ItemRef{{Item: item, Rev: 1, Hash: h("b1")}, {Item: item, Rev: 7, Hash: h("b1")},
		{Item: rid(), Rev: 0, Hash: h("b0")}, {Item: item, Rev: 2, Hash: h("b1")}, {Item: item, Rev: 1, Hash: nil}}
	blobs, err := w.st.GetItemBlobs(w.ctx, alice.full, vault, refs)
	if err != nil || len(blobs) != 1 || blobs[0].Item != item || blobs[0].Rev != 1 || string(blobs[0].Blob) != "b1" {
		t.Errorf("GetItemBlobs: %+v %v", blobs, err)
	}
	blobs, err = w.st.GetItemBlobs(w.ctx, alice.full, vault, []store.ItemRef{{Item: item, Rev: 1, Hash: h("x")}})
	if err != nil || len(blobs) != 1 || string(blobs[0].Blob) != "x" {
		t.Errorf("GetItemBlobs of the loser: %+v %v", blobs, err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.item_blobs set blob_hash = $1 where item_id = $2", h("y"), item); err == nil {
		t.Error("the blob hash is writable")
	}
	for name, id := range map[string]store.Identity{"bob": bob.full, "without vault.read": alice.with(store.VaultWrite)} {
		if blobs, err := w.st.GetItemBlobs(w.ctx, id, vault, refs); err != nil || len(blobs) != 0 {
			t.Errorf("GetItemBlobs %s: %d blobs, %v", name, len(blobs), err)
		}
	}
	// Several revisions in one call: all or none, a revision may follow one earlier in the call.
	next := func(rev int64, b string) store.ItemBlob {
		return store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: rev, Hash: h(b)}, Blob: []byte(b)}
	}
	is(t, "one of three fails", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, next(3, "b3"), next(4, "b4"), next(6, "b6")), store.ErrSequence)
	is(t, "all three", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, next(3, "b3"), next(4, "b4"), next(5, "b5")), nil)
	// A response ends at 512 KiB, but it brings at least one revision; only what it brings is audited.
	large := rid()
	refs = nil
	for rev := range int64(5) {
		b := bytes.Repeat([]byte{byte(rev)}, 200<<10)
		is(t, "large blob", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: large, Rev: rev}, Blob: b}), nil)
		refs = append(refs, store.ItemRef{Item: large, Rev: rev, Hash: h(string(b))})
	}
	before := w.count("select count(*) from app.access_log where kind = 'item'")
	blobs, err = w.st.GetItemBlobs(w.ctx, alice.full, vault, refs)
	if err != nil || len(blobs) != 2 || blobs[1].Rev != 1 {
		t.Errorf("GetItemBlobs over 512 KiB: %d blobs, %v", len(blobs), err)
	}
	if after := w.count("select count(*) from app.access_log where kind = 'item'"); after != before+2 {
		t.Errorf("audited %d of 2 blobs", after-before)
	}
	before += 2
	alone := bytes.Repeat([]byte{9}, 600<<10)
	is(t, "over the limit alone", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: large, Rev: 5}, Blob: alone}), nil)
	one, err := w.st.GetItemBlobs(w.ctx, alice.full, vault, []store.ItemRef{{Item: large, Rev: 5, Hash: h(string(alone))}, refs[4]})
	if err != nil || len(one) != 1 {
		t.Errorf("GetItemBlobs with a large revision: %d blobs, %v", len(one), err)
	}
	before++
	if _, err := w.st.GetItemBlobs(w.ctx, alice.full, vault, refs[:1]); err != nil {
		t.Fatal(err)
	}
	if after := w.count("select count(*) from app.access_log where kind = 'item'"); after != before+1 {
		t.Errorf("blob fetch not audited: %d -> %d", before, after)
	}
}

// TestEnvelopes: envelopes belong to one account; the cursor pages through them per recipient.
func TestEnvelopes(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	recipient := []byte("device-1")
	var last int64
	for i := range 3 {
		seq := int64(i)
		c, err := w.st.PutEnvelope(w.ctx, alice.full, store.Envelope{ID: rid(), Recipient: recipient, LogSeq: &seq, Payload: []byte{byte(i)}})
		if err != nil || c <= last {
			t.Fatalf("PutEnvelope %d: cursor %d, %v", i, c, err)
		}
		last = c
	}
	_, err := w.st.PutEnvelope(w.ctx, alice.with(store.AccountRead), store.Envelope{ID: rid(), Recipient: recipient, Payload: []byte("x")})
	is(t, "without account.write", err, store.ErrForbidden)
	_, err = w.st.PutEnvelope(w.ctx, alice.full, store.Envelope{ID: rid(), Recipient: make([]byte, 65), Payload: []byte("x")})
	is(t, "recipient too long", err, store.ErrInvalid)

	page, more, err := w.st.GetEnvelopes(w.ctx, alice.full, recipient, 0, 2)
	if err != nil || len(page) != 2 || !more || page[0].LogSeq == nil || *page[0].LogSeq != 0 {
		t.Fatalf("first page: %+v %v %v", page, more, err)
	}
	rest, more, err := w.st.GetEnvelopes(w.ctx, alice.full, recipient, page[1].Cursor, 2)
	if err != nil || len(rest) != 1 || more || rest[0].Cursor != last || !bytes.Equal(rest[0].Recipient, recipient) {
		t.Errorf("second page: %+v %v %v", rest, more, err)
	}
	for name, id := range map[string]store.Identity{"bob": bob.full, "without account.read": alice.with(store.AccountWrite)} {
		if e, _, err := w.st.GetEnvelopes(w.ctx, id, recipient, 0, 9); err != nil || len(e) != 0 {
			t.Errorf("%s: %d envelopes, %v", name, len(e), err)
		}
	}
	if e, _, err := w.st.GetEnvelopes(w.ctx, alice.full, []byte("device-2"), 0, 9); err != nil || len(e) != 0 {
		t.Errorf("other recipient: %d envelopes, %v", len(e), err)
	}
	_, _, err = w.st.GetEnvelopes(w.ctx, alice.full, recipient, 0, math.MaxInt32)
	fails(t, "limit beyond the integer range", err)
}

// TestRecovery: an unauthenticated recovery fetch sees the account log and the newest envelope of each recovery
// authority, and is limited to 10 per account and hour.
func TestRecovery(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	kid := rnd(32) // envelopes of a recovery authority are addressed to its kid
	if err := w.st.RegisterAuthority(w.ctx, alice.full, rid(), "recovery", kid, rnd(64)); err != nil {
		t.Fatal(err)
	}
	for i, recipient := range [][]byte{kid, kid, alice.authority[:]} {
		seq := int64(i)
		if _, err := w.st.PutEnvelope(w.ctx, alice.full, store.Envelope{ID: rid(), Recipient: recipient, LogSeq: &seq,
			Payload: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	w.chain(alice, store.KindAccount, alice.id, genesisHash(w, alice), 1, 2)

	m, err := w.st.Recovery(w.ctx, "alice", 0, 2)
	if err != nil || m.Account != alice.id || len(m.Entries) != 2 || !m.More {
		t.Fatalf("Recovery: %+v %v", m, err)
	}
	if len(m.Envelopes) != 1 || !bytes.Equal(m.Envelopes[0].Payload, []byte{1}) {
		t.Errorf("recovery envelopes: want only the newest of the recovery authority, got %+v", m.Envelopes)
	}
	_, err = w.st.Recovery(w.ctx, "nobody", 0, 2)
	is(t, "unknown handle", err, store.ErrNotFound)
	_, err = w.st.Recovery(w.ctx, "alice", 0, -2)
	fails(t, "negative limit", err)
	for i := 2; i <= 10; i++ { // the failed fetch above was rolled back and did not count
		if _, err := w.st.Recovery(w.ctx, "alice", 0, 2); err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
	}
	_, err = w.st.Recovery(w.ctx, "alice", 0, 2)
	is(t, "11th fetch in an hour", err, store.ErrRateLimited)
}

// TestRendezvous: pairings are created without a session while the account's pairing window is open (05 PR-11),
// answered once by the account and taken once with the poll token; confirmations are visible to their account only.
func TestRendezvous(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	openWindow := func(id store.Identity) error {
		_, err := w.st.OpenPairingWindow(w.ctx, id)
		return err
	}
	pairing, poll := rid(), rnd(32)
	_, err := w.st.CreatePairing(w.ctx, pairing, alice.id, []byte("request"), poll)
	is(t, "pairing without a window", err, store.ErrForbidden)
	_, err = w.st.OpenPairingWindow(w.ctx, alice.with(store.AccountRead))
	is(t, "window without account.write", err, store.ErrForbidden)
	_, err = w.st.OpenPairingWindow(w.ctx, store.Identity{})
	is(t, "window without a session", err, store.ErrForbidden)
	is(t, "bob's window", openWindow(bob.full), nil)
	_, err = w.st.CreatePairing(w.ctx, pairing, alice.id, []byte("request"), poll)
	is(t, "pairing with another account's window", err, store.ErrForbidden)
	if until, err := w.st.OpenPairingWindow(w.ctx, alice.full); err != nil || time.Until(until) > 10*time.Minute+time.Second ||
		time.Until(until) < 9*time.Minute {
		t.Fatalf("OpenPairingWindow: %v %v", until, err)
	}
	expires, err := w.st.CreatePairing(w.ctx, pairing, alice.id, []byte("request"), poll)
	if err != nil || time.Until(expires) > 10*time.Minute+time.Second {
		t.Fatalf("CreatePairing: %v %v", expires, err)
	}
	_, err = w.st.CreatePairing(w.ctx, rid(), rid(), []byte("request"), rnd(32))
	is(t, "pairing for an unknown account", err, store.ErrNotFound)

	if req, err := w.st.RendezvousRequest(w.ctx, alice.full, store.Pairing, pairing); err != nil || string(req) != "request" {
		t.Errorf("RendezvousRequest: %q %v", req, err)
	}
	_, err = w.st.RendezvousRequest(w.ctx, bob.full, store.Pairing, pairing)
	is(t, "bob reads alice's pairing", err, store.ErrNotFound)
	_, err = w.st.RendezvousRequest(w.ctx, alice.full, store.Confirmation, pairing)
	is(t, "other kind", err, store.ErrNotFound)

	ready, _, err := w.st.TakeRendezvousResponse(w.ctx, nil, store.Pairing, pairing, poll)
	if err != nil || ready {
		t.Errorf("unanswered pairing: ready %v, %v", ready, err)
	}
	is(t, "bob answers", w.st.CompleteRendezvous(w.ctx, bob.full, store.Pairing, pairing, []byte("r")), store.ErrNotFound)
	is(t, "oversized response", w.st.CompleteRendezvous(w.ctx, alice.full, store.Pairing, pairing, make([]byte, 393217)), store.ErrInvalid)
	fails(t, "NUL in kind", w.st.CompleteRendezvous(w.ctx, alice.full, "pair\x00ing", pairing, []byte("r")))
	is(t, "answer", w.st.CompleteRendezvous(w.ctx, alice.full, store.Pairing, pairing, []byte("response")), nil)
	is(t, "answer twice", w.st.CompleteRendezvous(w.ctx, alice.full, store.Pairing, pairing, []byte("again")), store.ErrNotFound)
	_, _, err = w.st.TakeRendezvousResponse(w.ctx, nil, store.Pairing, pairing, rnd(32))
	is(t, "wrong poll token", err, store.ErrNotFound)
	ready, resp, err := w.st.TakeRendezvousResponse(w.ctx, nil, store.Pairing, pairing, poll)
	if err != nil || !ready || string(resp) != "response" {
		t.Errorf("take: %v %q %v", ready, resp, err)
	}
	_, _, err = w.st.TakeRendezvousResponse(w.ctx, nil, store.Pairing, pairing, poll)
	is(t, "take twice", err, store.ErrNotFound)
	_, err = w.st.CreatePairing(w.ctx, rid(), alice.id, []byte("r"), rnd(32))
	is(t, "a completed pairing closes the window", err, store.ErrForbidden)

	for i := range 8 {
		if _, err := w.st.CreatePairing(w.ctx, rid(), bob.id, []byte("r"), rnd(32)); err != nil {
			t.Fatalf("pairing %d: %v", i, err)
		}
	}
	_, err = w.st.CreatePairing(w.ctx, rid(), bob.id, []byte("r"), rnd(32))
	is(t, "9th pairing of the window", err, store.ErrRateLimited)
	// A new window: the 8 requests of the last one (still open) no longer count.
	is(t, "bob's window renewed", openWindow(bob.full), nil)
	_, err = w.st.CreatePairing(w.ctx, rid(), bob.id, []byte("r"), rnd(32))
	is(t, "pairing in the renewed window", err, nil)
	// The window ends with its time, and with the account (disabled or deleted).
	if _, err := w.db.Admin.Exec(w.ctx, "update app.pairing_windows set expires_at = now() - interval '1 second' where account_id = $1",
		bob.id); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.CreatePairing(w.ctx, rid(), bob.id, []byte("r"), rnd(32))
	is(t, "pairing after the window expired", err, store.ErrForbidden)
	is(t, "bob's window again", openWindow(bob.full), nil)
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set disabled_at = now() where id = $1", bob.id); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := w.db.Admin.QueryRow(w.ctx, "select count(*) from app.pairing_windows where account_id = $1", bob.id).Scan(&left); err != nil || left != 0 {
		t.Fatalf("window of a disabled account: %d %v", left, err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set disabled_at = null where id = $1", bob.id); err != nil {
		t.Fatal(err)
	}

	confirm, cpoll := rid(), rnd(32)
	_, err = w.st.CreateConfirmation(w.ctx, alice.with(store.AccountRead), confirm, []byte("c"), cpoll)
	is(t, "confirmation without account.write", err, store.ErrForbidden)
	if _, err := w.st.CreateConfirmation(w.ctx, alice.full, confirm, []byte("c"), cpoll); err != nil {
		t.Fatal(err)
	}
	is(t, "answer confirmation", w.st.CompleteRendezvous(w.ctx, alice.full, store.Confirmation, confirm, []byte("ok")), nil)
	_, _, err = w.st.TakeRendezvousResponse(w.ctx, &bob.full, store.Confirmation, confirm, cpoll)
	is(t, "bob takes alice's confirmation", err, store.ErrNotFound)
	_, _, err = w.st.TakeRendezvousResponse(w.ctx, nil, store.Confirmation, confirm, cpoll)
	is(t, "anonymous take of a confirmation", err, store.ErrNotFound)
	if ready, resp, err := w.st.TakeRendezvousResponse(w.ctx, &alice.full, store.Confirmation, confirm, cpoll); err != nil || !ready || string(resp) != "ok" {
		t.Errorf("take confirmation: %v %q %v", ready, resp, err)
	}
}

// TestGossip: one record per registered authority of the caller, replaced on update, paged by authority id.
func TestGossip(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	second := rid()
	if err := w.st.RegisterAuthority(w.ctx, alice.full, second, "passkey", rnd(32), rnd(64)); err != nil {
		t.Fatal(err)
	}
	is(t, "put", w.st.PutGossip(w.ctx, alice.full, store.Gossip{Authority: alice.authority, Record: []byte("r1")}), nil)
	is(t, "replace", w.st.PutGossip(w.ctx, alice.full, store.Gossip{Authority: alice.authority, Record: []byte("r2")}), nil)
	is(t, "second authority", w.st.PutGossip(w.ctx, alice.full, store.Gossip{Authority: second, Record: []byte("s")}), nil)
	is(t, "unregistered authority", w.st.PutGossip(w.ctx, alice.full, store.Gossip{Authority: rid(), Record: []byte("x")}), store.ErrInvalid)
	is(t, "bob's authority", w.st.PutGossip(w.ctx, alice.full, store.Gossip{Authority: bob.authority, Record: []byte("x")}), store.ErrInvalid)
	is(t, "without account.write", w.st.PutGossip(w.ctx, alice.with(store.AccountRead), store.Gossip{Authority: second, Record: []byte("x")}), store.ErrForbidden)

	first, more, err := w.st.GetGossip(w.ctx, alice.full, store.ID{}, 1)
	if err != nil || len(first) != 1 || !more {
		t.Fatalf("first page: %+v %v %v", first, more, err)
	}
	rest, more, err := w.st.GetGossip(w.ctx, alice.full, first[0].Authority, 1)
	if err != nil || len(rest) != 1 || more || rest[0].Authority == first[0].Authority {
		t.Errorf("second page: %+v %v %v", rest, more, err)
	}
	all, _, _ := w.st.GetGossip(w.ctx, alice.full, store.ID{}, 9)
	for _, g := range all {
		if g.Authority == alice.authority && string(g.Record) != "r2" {
			t.Errorf("record not replaced: %q", g.Record)
		}
	}
	if theirs, _, err := w.st.GetGossip(w.ctx, bob.full, store.ID{}, 9); err != nil || len(theirs) != 0 {
		t.Errorf("bob sees alice's gossip: %d %v", len(theirs), err)
	}
	_, _, err = w.st.GetGossip(w.ctx, alice.full, store.ID{}, -2)
	fails(t, "negative limit", err)
}
