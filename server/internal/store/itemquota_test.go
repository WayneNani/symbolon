package store_test

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/migrations"
)

// charge is what a blob of n bytes counts (spec/04 IQ-1).
func charge(n int) int64 { return int64(n) + 1024 }

func (w *world) putBlob(m *member, vault, item store.ID, rev int64, n int, q store.Quota) error {
	w.t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return w.st.PutItemBlob(w.ctx, m.full, vault, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: rev}, Blob: b}, q)
}

// emptyShared creates a vault of owner in which member writes, without the item of the fixture.
func (w *world) emptyShared(owner, member *member) store.ID {
	w.t.Helper()
	v := w.shareVault(owner, member, "write")
	w.exec("delete from app.item_blobs where vault_id = $1", v)
	return v
}

// wantUsage compares the counters of a vault and an account with the wanted sums and with the stored blobs.
func (w *world) wantUsage(what string, vault store.ID, m *member, inVault, ofAccount int64) {
	w.t.Helper()
	for _, c := range []struct {
		name, counter, sum string
		id                 store.ID
		want               int64
	}{
		{"vault", "select coalesce(sum(bytes), 0) from app.item_usage_vaults where vault_id = $1",
			"select coalesce(sum(octet_length(blob) + 1024), 0) from app.item_blobs where vault_id = $1", vault, inVault},
		{"account", "select coalesce(sum(bytes), 0) from app.item_usage_accounts where account_id = $1",
			"select coalesce(sum(octet_length(blob) + 1024), 0) from app.item_blobs where author_account = $1", m.id, ofAccount},
	} {
		if got, stored := int64(w.count(c.counter, c.id)), int64(w.count(c.sum, c.id)); got != c.want || stored != c.want {
			w.t.Errorf("%s: %s counts %d, stored %d, want %d", what, c.name, got, stored, c.want)
		}
	}
}

// TestRule_IQ1_Quota: every revision counts against its vault and its author; one beyond either limit is refused with
// its own error and stores nothing; a repeated upload stays a conflict and is not counted.
func TestRule_IQ1_Quota(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	shared := w.emptyShared(alice, bob)
	own, item := rid(), rid()
	is(t, "vault", w.st.CreateVault(w.ctx, bob.full, own), nil)
	const n = 4096
	two := store.Quota{Vault: 2 * charge(n), Account: 1 << 30}

	is(t, "first", w.putBlob(alice, shared, item, 0, n, two), nil)
	is(t, "exactly full", w.putBlob(bob, shared, item, 1, n, two), nil)
	is(t, "vault full", w.putBlob(bob, shared, item, 2, n, two), store.ErrVaultFull)
	is(t, "vault full for everyone", w.putBlob(alice, shared, rid(), 0, n, two), store.ErrVaultFull)
	w.wantUsage("shared", shared, alice, 2*charge(n), charge(n))
	is(t, "another vault", w.putBlob(bob, own, item, 0, n, two), nil)
	w.wantUsage("own", own, bob, charge(n), 2*charge(n))

	account := store.Quota{Vault: 1 << 30, Account: 2 * charge(n)}
	is(t, "account full", w.putBlob(bob, own, item, 1, n, account), store.ErrAccountFull)
	is(t, "another account", w.putBlob(alice, shared, item, 2, n, account), nil)

	blob := store.ItemBlob{ItemRef: store.ItemRef{Item: rid()}, Blob: rnd(n)}
	big := store.Quota{Vault: 1 << 30, Account: 1 << 30}
	is(t, "stored", w.st.PutItemBlob(w.ctx, alice.full, shared, blob, big), nil)
	is(t, "same bytes", w.st.PutItemBlob(w.ctx, alice.full, shared, blob, big), store.ErrConflict)
	is(t, "same bytes, full", w.st.PutItemBlob(w.ctx, alice.full, shared, blob, store.Quota{}), store.ErrConflict)
	is(t, "gap", w.putBlob(alice, shared, item, 9, n, big), store.ErrSequence)
	w.wantUsage("after refusals", shared, alice, 4*charge(n), 3*charge(n))

	carol := w.signUp("carol")
	is(t, "stranger", w.putBlob(carol, shared, item, 3, n, big), store.ErrForbidden)
	is(t, "stranger, stored bytes", w.st.PutItemBlob(w.ctx, carol.full, shared, blob, big), store.ErrForbidden)
	is(t, "no vault.write", w.st.PutItemBlob(w.ctx, alice.with(store.VaultRead), shared, blob, big), store.ErrForbidden)
	if w.count("select has_any_column_privilege('app_rw', 'app.item_blobs', 'insert')::int") != 0 {
		t.Error("the runtime role can store a revision past the quota function")
	}
}

// TestRule_IQ2_FullVaultStaysCleanable: blobs of at most 1 KiB may use a reserve above the limits, so that an item of a
// full vault can still be deleted; the purge and an erasure give the bytes back, to each author what they stored.
func TestRule_IQ2_FullVaultStaysCleanable(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	vault := w.emptyShared(alice, bob)
	item := rid()
	const n = 64 << 10
	q := store.Quota{Vault: 2 * charge(n), Account: 2 * charge(n)}
	is(t, "rev 0", w.putBlob(alice, vault, item, 0, n, q), nil)
	is(t, "rev 1", w.putBlob(bob, vault, item, 1, n, q), nil)
	is(t, "full", w.putBlob(alice, vault, item, 2, 1025, q), store.ErrVaultFull)
	is(t, "tombstone", w.putBlob(alice, vault, item, 2, 1024, q), nil)
	reserve, used := q.Vault/16, charge(1024)
	for used+charge(1024) <= reserve {
		is(t, "within the reserve", w.putBlob(alice, vault, rid(), 0, 1024, q), nil)
		used += charge(1024)
	}
	is(t, "reserve used up", w.putBlob(alice, vault, rid(), 0, 1024, q), store.ErrVaultFull)
	is(t, "purge", w.st.PurgeItem(w.ctx, alice.full, vault, item, 2), nil)
	w.wantUsage("alice after the purge", vault, alice, used, used)
	w.wantUsage("bob after the purge", vault, bob, used, 0)
	is(t, "room again", w.putBlob(bob, vault, rid(), 0, n, q), nil)

	// Erasure: the blobs of the account's own vaults go, with their counters; those in shared vaults stay counted.
	own := rid()
	is(t, "own vault", w.st.CreateVault(w.ctx, bob.full, own), nil)
	is(t, "own item", w.putBlob(bob, own, rid(), 0, n, itemQuota), nil)
	w.wantUsage("bob before", own, bob, charge(n), 2*charge(n))
	is(t, "delete", w.st.DeleteAccount(w.ctx, bob.full, bob.authority), nil)
	w.wantUsage("bob erased", own, bob, 0, charge(n))
	is(t, "erased account", w.putBlob(bob, vault, rid(), 0, 1, itemQuota), store.ErrForbidden)
}

// TestRule_IQ1_Concurrent: writers of one vault and of one account never store more than the limit, and writes, purges
// and an erasure at the same time do not deadlock and leave exact counters.
func TestRule_IQ1_Concurrent(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	a, b := w.emptyShared(alice, bob), w.emptyShared(bob, alice)
	const n, fit = 2048, 5
	q := store.Quota{Vault: fit * charge(n), Account: 1 << 30}
	run := func(jobs []func() error) (ok int, full int) {
		errs := make([]error, len(jobs))
		var wg sync.WaitGroup
		for i, job := range jobs {
			wg.Go(func() { errs[i] = job() })
		}
		wg.Wait()
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, store.ErrVaultFull), errors.Is(err, store.ErrAccountFull):
				full++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}
		return ok, full
	}
	var jobs []func() error
	for i := range 16 {
		m := []*member{alice, bob}[i%2]
		jobs = append(jobs, func() error { return w.putBlob(m, a, rid(), 0, n, q) })
	}
	if ok, full := run(jobs); ok != fit || full != 16-fit {
		t.Fatalf("vault limit: %d stored, %d refused", ok, full)
	}
	jobs = nil
	limit := store.Quota{Vault: 1 << 30, Account: int64(w.count("select bytes from app.item_usage_accounts where account_id = $1",
		alice.id)) + fit*charge(n)}
	for i := range 16 {
		v := []store.ID{a, b}[i%2]
		jobs = append(jobs, func() error { return w.putBlob(alice, v, rid(), 0, n, limit) })
	}
	if ok, full := run(jobs); ok != fit || full != 16-fit {
		t.Fatalf("account limit: %d stored, %d refused", ok, full)
	}

	jobs = nil
	for i := range 6 {
		v, item := []store.ID{a, b}[i%2], rid()
		is(t, "rev 0", w.putBlob(alice, v, item, 0, n, itemQuota), nil)
		is(t, "rev 1", w.putBlob(bob, v, item, 1, n, itemQuota), nil)
		jobs = append(jobs, func() error { return w.st.PurgeItem(w.ctx, alice.full, v, item, 1) },
			func() error { return w.putBlob(alice, v, rid(), 0, n, itemQuota) },
			func() error { return w.putBlob(bob, v, rid(), 0, n, itemQuota) })
	}
	carol := w.signUp("carol")
	own := rid()
	is(t, "vault", w.st.CreateVault(w.ctx, carol.full, own), nil)
	is(t, "item", w.putBlob(carol, own, rid(), 0, n, itemQuota), nil)
	jobs = append(jobs, func() error { return w.st.DeleteAccount(w.ctx, carol.full, carol.authority) })
	run(jobs)
	for _, v := range []store.ID{a, b} {
		for _, m := range []*member{alice, bob} {
			w.wantUsage("after the race", v, m, w.stored("vault_id", v), w.stored("author_account", m.id))
		}
	}
}

func (w *world) stored(column string, id store.ID) int64 {
	w.t.Helper()
	return int64(w.count("select coalesce(sum(octet_length(blob) + 1024), 0) from app.item_blobs where "+column+" = $1", id))
}

// TestRule_IQ1_Backfill: migration 00039 counts the revisions stored before it, also when they exceed every limit.
func TestRule_IQ1_Backfill(t *testing.T) {
	ownerURL := testdb.Empty(t, true)
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 38); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	accounts, vaults := []store.ID{rid(), rid()}, []store.ID{rid(), rid()}
	for i, a := range accounts {
		exec("insert into app.accounts (id, handle) values ($1, $2)", a, "user-"+string(rune('a'+i)))
	}
	for _, v := range vaults {
		exec("insert into app.vaults (id, owner_account) values ($1, $2)", v, accounts[0])
	}
	want := map[store.ID]int64{}
	for i, n := range []int{1, 1000, 70000} {
		v, a := vaults[i%2], accounts[i/2]
		exec("insert into app.item_blobs (vault_id, item_id, rev, blob, author_account) values ($1, $2, 0, $3, $4)", v, rid(), rnd(n), a)
		want[v] += charge(n)
		want[a] += charge(n)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for id, n := range want {
		var got int64
		if err := conn.QueryRow(ctx, `select coalesce((select bytes from app.item_usage_vaults where vault_id = $1),
		                                              (select bytes from app.item_usage_accounts where account_id = $1), 0)`,
			id).Scan(&got); err != nil || got != n {
			t.Errorf("counted %d, want %d (%v)", got, n, err)
		}
	}
}
