package push

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func rnd(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func rid() store.ID {
	var id store.ID
	_, _ = rand.Read(id[:])
	return id
}

// TestEndToEnd: a write by one device reaches the account's other subscribed device as one constant ping, not the
// writer (NT-3); a burst of writes is one ping (NT-15); within the interval nothing is sent although a write is
// pending; nothing else of the write leaves the server.
func TestEndToEnd(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	inv := rnd(32)
	if _, err := db.Admin.Exec(ctx, "insert into app.invites (token_hash, expires_at) values ($1, now() + interval '1 hour')", inv); err != nil {
		t.Fatal(err)
	}
	acct, phone, laptop := rid(), rid(), rid()
	genesis := rnd(32)
	if _, err := st.CreateAccount(ctx, store.NewAccount{InviteHash: inv, Account: acct, Handle: "alice", AuthorityID: phone,
		Kid: rnd(32), Bundle: rnd(64), Genesis: store.LogAppend{Seq: 0, EntryHash: genesis, Entry: []byte("g")},
		Session: store.NewSession{TokenHash: rnd(32), Method: "authority", AuthorityID: phone, SessionKey: rnd(32),
			Privileges: store.AllPrivileges, TTL: time.Hour}}); err != nil {
		t.Fatal(err)
	}
	dev := func(a store.ID) store.Identity {
		return store.Identity{Account: acct, Authority: a, Privileges: store.AllPrivileges}
	}
	if err := st.RegisterAuthority(ctx, dev(phone), laptop, "device", rnd(32), rnd(64)); err != nil {
		t.Fatal(err)
	}
	p := newPushServer(t)
	sp, sl := newSub(t), newSub(t)
	for a, s := range map[store.ID]sub{phone: sp, laptop: sl} {
		if err := st.RegisterPush(ctx, dev(a), p.URL+"/ok", s.pub, s.auth); err != nil {
			t.Fatal(err)
		}
	}
	prev, seqs := genesis, int64(0)
	write := func() {
		t.Helper()
		h := rnd(32)
		if err := st.AppendLog(ctx, dev(phone), store.KindAccount, acct, store.LogAppend{Seq: seqs + 1,
			PrevHash: prev, EntryHash: h, Entry: []byte("secret entry")}); err != nil {
			t.Fatal(err)
		}
		prev, seqs = h, seqs+1
	}
	n := New(Config{Store: st, Client: p.client(), Origins: []string{p.URL}, Delay: time.Nanosecond, Interval: time.Nanosecond})
	write()
	write()
	write()
	if sent, err := n.Round(ctx); sent != 1 || err != nil {
		t.Fatalf("round: %d %v", sent, err)
	}
	pt, err := crypto.WebPushOpen(sl.priv, sl.auth, p.bodies["/ok"])
	if err != nil || string(pt) != string(ping(nil)) {
		t.Fatalf("laptop got %q %v", pt, err)
	}
	if _, err := crypto.WebPushOpen(sp.priv, sp.auth, p.bodies["/ok"]); err == nil {
		t.Fatal("the writing phone's keys open the ping: it was sent to the writer")
	}
	if sent, _ := n.Round(ctx); sent != 0 {
		t.Fatal("ping sent twice")
	}
	slow := New(Config{Store: st, Client: p.client(), Origins: []string{p.URL}, Delay: time.Nanosecond, Interval: time.Hour})
	write()
	if sent, _ := slow.Round(ctx); sent != 0 {
		t.Fatal("ping within the interval")
	}
}
