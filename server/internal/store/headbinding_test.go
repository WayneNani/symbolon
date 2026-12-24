package store_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/migrations"
)

// chains is a vault whose log and head chain a test extends; hashes are derived from kind and position, so that a test
// can name an object before it is stored.
type chains struct {
	w     *world
	vault store.ID
}

func hashAt(kind string, seq int64) []byte { return sha256Of(kind + string(rune('0'+seq))) }

func prevAt(kind string, seq int64) []byte {
	if seq == 0 {
		return nil
	}
	return hashAt(kind, seq-1)
}

// entryAt is the entry at seq; bound: the head it names (-1: the empty chain, nil: none).
func entryAt(seq int64, bound *int64) store.LogAppend {
	e := store.LogAppend{Seq: seq, PrevHash: prevAt("entry", seq), EntryHash: hashAt("entry", seq), Entry: []byte("e")}
	if bound != nil {
		e.Bound = &store.HeadBound{Seq: *bound}
		if *bound >= 0 {
			e.Bound.Hash = hashAt("head", *bound)
		}
	}
	return e
}

func headAt(seq int64, logSeq *int64) store.Head {
	return store.Head{Seq: seq, PrevHash: prevAt("head", seq), HeadHash: hashAt("head", seq), Head: []byte("h"), LogSeq: logSeq}
}

// newChains creates a vault of m with the entries 0 to entries-1 and the heads 0 to heads-1, all heads at position 0.
func (w *world) newChains(m *member, entries, heads int64) chains {
	w.t.Helper()
	c := chains{w: w, vault: rid()}
	is(w.t, "vault", w.st.CreateVault(w.ctx, m.full, c.vault), nil)
	for i := range entries {
		is(w.t, "entry", c.entry(m, i, nil), nil)
	}
	for i := range heads {
		is(w.t, "head", c.head(m, i, new(int64(0))), nil)
	}
	return c
}

func (c chains) entry(m *member, seq int64, bound *int64) error {
	return c.w.st.AppendLog(c.w.ctx, m.full, "vault", c.vault, entryAt(seq, bound))
}

func (c chains) head(m *member, seq int64, logSeq *int64) error {
	return c.w.st.PutHead(c.w.ctx, m.full, c.vault, headAt(seq, logSeq))
}

// open begins a transaction of the runtime role with the identity of m, as the store does.
func (w *world) open(m *member) pgx.Tx {
	w.t.Helper()
	tx := w.begin(w.db.AppURL)
	if _, err := tx.Exec(w.ctx, "select set_config('app.account_id', $1, true), set_config('app.privileges', $2, true)",
		uuidText(m.id), strings.Join(m.full.Privileges, ",")); err != nil {
		w.t.Fatal(err)
	}
	return tx
}

// Statements of the store, for a transaction that a test keeps open.
func (c chains) entryIn(tx pgx.Tx, seq int64, bound *int64) {
	c.w.t.Helper()
	e := entryAt(seq, bound)
	var hash []byte
	if e.Bound != nil {
		hash = e.Bound.Hash
	}
	c.in(tx, `insert into app.log_entries (log_kind, log_id, seq, prev_hash, entry_hash, entry, author_account, bound_seq, bound_hash)
	          values ('vault', $1, $2, $3, $4, $5, app.current_account_id(), $6, $7)`, c.vault, seq, e.PrevHash, e.EntryHash, e.Entry, bound, hash)
}

func (c chains) headIn(tx pgx.Tx, seq int64, logSeq *int64) {
	c.w.t.Helper()
	h := headAt(seq, logSeq)
	c.in(tx, `insert into app.vault_heads (vault_id, seq, prev_hash, head_hash, head, author_account, log_seq)
	          values ($1, $2, $3, $4, $5, app.current_account_id(), $6)`, c.vault, seq, h.PrevHash, h.HeadHash, h.Head, logSeq)
}

func (c chains) roleIn(tx pgx.Tx, account store.ID, role string, logSeq *int64) {
	c.w.t.Helper()
	c.in(tx, "select app.set_vault_member($1, $2, $3, $4)", c.vault, account, role, logSeq)
}

func (c chains) in(tx pgx.Tx, sql string, args ...any) {
	c.w.t.Helper()
	if _, err := tx.Exec(c.w.ctx, sql, args...); err != nil {
		c.w.t.Fatal(err)
	}
}

// second runs f while first holds its locks, requires that f waits, commits first and returns the outcome of f.
func (w *world) second(first pgx.Tx, f func() error) error {
	w.t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	w.waitBlocked()
	if err := first.Commit(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	return <-done
}

// TestRule_SY10_Entry: an entry that names a head is stored only while the chain ends exactly there; a refusal stores
// nothing, and an entry that names none is stored as before.
func TestRule_SY10_Entry(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	for _, tc := range []struct {
		name  string
		heads int64
		bound *store.HeadBound
		want  error
	}{
		{"none, no heads", 0, nil, nil},
		{"none, heads", 2, nil, nil},
		{"the empty chain", 0, &store.HeadBound{Seq: -1}, nil},
		{"the empty chain, heads", 1, &store.HeadBound{Seq: -1}, store.ErrConflict},
		{"the end", 2, &store.HeadBound{Seq: 1, Hash: hashAt("head", 1)}, nil},
		{"the end, another hash", 2, &store.HeadBound{Seq: 1, Hash: rnd(32)}, store.ErrConflict},
		{"an older head", 2, &store.HeadBound{Seq: 0, Hash: hashAt("head", 0)}, store.ErrConflict},
		{"a head to come", 2, &store.HeadBound{Seq: 2, Hash: hashAt("head", 2)}, store.ErrConflict},
		{"a head without heads", 0, &store.HeadBound{Seq: 0, Hash: hashAt("head", 0)}, store.ErrConflict},
		{"a seq without a hash", 1, &store.HeadBound{Seq: 0}, store.ErrConflict},
		{"a short hash", 0, &store.HeadBound{Seq: -1, Hash: []byte{1}}, store.ErrConflict},
	} {
		c := w.newChains(alice, 1, tc.heads)
		e := entryAt(1, nil)
		e.Bound = tc.bound
		is(t, tc.name, w.st.AppendLog(w.ctx, alice.full, "vault", c.vault, e), tc.want)
		n := 1
		if tc.want == nil {
			n = 2
		}
		if got := w.count("select count(*) from app.log_entries where log_id = $1", c.vault); got != n {
			t.Errorf("%s: %d entries, want %d", tc.name, got, n)
		}
	}
	// Continuity first: a gap and a wrong predecessor are ErrSequence whatever the entry names, a taken position is a
	// conflict, and only a vault log names heads.
	c := w.newChains(alice, 1, 1)
	is(t, "gap", c.entry(alice, 2, new(int64(-1))), store.ErrSequence)
	is(t, "taken", c.entry(alice, 0, new(int64(0))), store.ErrConflict)
	e := store.LogAppend{Seq: 1, PrevHash: genesisHash(w, alice), EntryHash: rnd(32), Entry: []byte("x"), Bound: &store.HeadBound{Seq: -1}}
	is(t, "an account log names no head", w.st.AppendLog(w.ctx, alice.full, store.KindAccount, alice.id, e), store.ErrInvalid)
	bob := w.signUp("bob")
	is(t, "a stranger learns nothing", c.entry(bob, 1, new(int64(-1))), store.ErrForbidden)
	is(t, "a stranger, gap", c.entry(bob, 2, nil), store.ErrForbidden)
}

// TestRule_SY10_Head: a head agrees with every stored entry that names one: numbered above the head named up to its
// position, and at most like the one named after it. The cases with a later entry need a chain that is shorter than the
// entry says: a server that lost heads (a restored backup).
func TestRule_SY10_Head(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	at := func(n int64) *int64 { return &n }
	// Entry 2 names head 0 and entry 4 names head 2; then the server loses the heads from keep on.
	build := func(keep int64) chains {
		c := w.newChains(alice, 2, 1)
		is(t, "entry 2", c.entry(alice, 2, at(0)), nil)
		is(t, "head 1", c.head(alice, 1, at(2)), nil)
		is(t, "entry 3", c.entry(alice, 3, nil), nil)
		is(t, "head 2", c.head(alice, 2, at(3)), nil)
		is(t, "entry 4", c.entry(alice, 4, at(2)), nil)
		w.exec("delete from app.vault_heads where vault_id = $1 and seq >= $2", c.vault, keep)
		return c
	}
	for _, tc := range []struct {
		name   string
		keep   int64 // heads left in the chain, the number of the next one
		logSeq *int64
		want   error
	}{
		{"after the last entry", 3, at(4), nil},
		{"far after it", 3, at(99), nil},
		{"above the head of a later entry", 3, at(3), store.ErrConflict},
		{"above the head of every later entry", 3, at(0), store.ErrConflict},
		{"no position", 3, nil, store.ErrConflict},
		{"the head that the later entry names", 2, at(3), nil},
		{"the same between the entries", 2, at(2), nil},
		{"before both entries", 2, at(1), store.ErrConflict},
		{"at the entry that names it", 2, at(4), store.ErrConflict},
		{"after the entry that names it", 2, at(5), store.ErrConflict},
		{"below the head of the later entry", 1, at(2), nil},
		{"below it, but after the last entry", 1, at(4), store.ErrConflict},
		{"the first, before the entry that names it", 0, at(1), nil},
		{"the first, at the entry that names it", 0, at(2), store.ErrConflict},
	} {
		c := build(tc.keep)
		is(t, tc.name, c.head(alice, tc.keep, tc.logSeq), tc.want)
	}
	c := build(2)
	other := headAt(2, at(3))
	other.HeadHash = rnd(32)
	is(t, "another head with the number the entry names", w.st.PutHead(w.ctx, alice.full, c.vault, other), store.ErrConflict)

	// The empty chain: every head comes after the entry.
	c = w.newChains(alice, 1, 0)
	is(t, "entry 1 names the empty chain", c.entry(alice, 1, at(-1)), nil)
	is(t, "head 0 before it", c.head(alice, 0, at(0)), store.ErrConflict)
	is(t, "head 0 without a position", c.head(alice, 0, nil), store.ErrConflict)
	is(t, "gap", c.head(alice, 1, at(0)), store.ErrSequence)
	is(t, "head 0 at it", c.head(alice, 0, at(1)), nil)
	is(t, "taken", c.head(alice, 0, at(1)), store.ErrConflict)
	bob := w.signUp("bob")
	is(t, "a stranger learns nothing", c.head(bob, 1, at(0)), store.ErrForbidden)
	is(t, "a stranger, gap", c.head(bob, 2, at(0)), store.ErrForbidden)

	// Without an entry that names a head everything is as before (a client of before states no position).
	c = w.newChains(alice, 3, 0)
	for i, p := range []*int64{at(2), at(0), nil, at(1), nil} {
		is(t, "no entry names a head", c.head(alice, int64(i), p), nil)
	}
}

// TestRule_SY10_Concurrent: the second of two writers of a vault waits for the first and decides on what it stored.
func TestRule_SY10_Concurrent(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	at := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		name   string
		first  func(chains, pgx.Tx)
		second func(chains) error
		want   error
	}{
		{"a head after the entry that ends the chain before it",
			func(c chains, tx pgx.Tx) { c.entryIn(tx, 2, at(0)) },
			func(c chains) error { return c.head(bob, 1, at(1)) }, store.ErrConflict},
		{"a head for the entry in flight",
			func(c chains, tx pgx.Tx) { c.entryIn(tx, 2, at(0)) },
			func(c chains) error { return c.head(bob, 1, at(2)) }, nil},
		{"a head of an older client",
			func(c chains, tx pgx.Tx) { c.entryIn(tx, 2, at(0)) },
			func(c chains) error { return c.head(bob, 1, nil) }, store.ErrConflict},
		{"an entry that names the head before the one in flight",
			func(c chains, tx pgx.Tx) { c.headIn(tx, 1, at(1)) },
			func(c chains) error { return c.entry(bob, 2, at(0)) }, store.ErrConflict},
		{"an entry that names the head in flight",
			func(c chains, tx pgx.Tx) { c.headIn(tx, 1, at(1)) },
			func(c chains) error { return c.entry(bob, 2, at(1)) }, nil},
		{"the same head position",
			func(c chains, tx pgx.Tx) { c.headIn(tx, 1, at(1)) },
			func(c chains) error { return c.head(bob, 1, at(1)) }, store.ErrConflict},
		{"the next head",
			func(c chains, tx pgx.Tx) { c.headIn(tx, 1, at(1)) },
			func(c chains) error { return c.head(bob, 2, at(1)) }, nil},
		{"the same log position",
			func(c chains, tx pgx.Tx) { c.entryIn(tx, 2, at(0)) },
			func(c chains) error { return c.entry(bob, 2, at(0)) }, store.ErrConflict},
		{"the next entry",
			func(c chains, tx pgx.Tx) { c.entryIn(tx, 2, at(0)) },
			func(c chains) error { return c.entry(bob, 3, at(0)) }, nil},
	} {
		c := w.newChains(alice, 2, 1)
		w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'admin')", c.vault, bob.id)
		tx := w.open(alice)
		tc.first(c, tx)
		is(t, tc.name, w.second(tx, func() error { return tc.second(c) }), tc.want)
	}

	// A first writer that rolls back leaves nothing to decide on.
	c := w.newChains(alice, 2, 1)
	w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'admin')", c.vault, bob.id)
	tx := w.open(alice)
	c.entryIn(tx, 2, at(0))
	done := make(chan error, 1)
	go func() { done <- c.head(bob, 1, at(1)) }()
	w.waitBlocked()
	if err := tx.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
	is(t, "after a rollback", <-done, nil)

	// Another vault does not wait.
	tx = w.open(alice)
	c.headIn(tx, 2, at(1))
	is(t, "another vault", w.newChains(alice, 2, 1).entry(alice, 2, at(0)), nil)
	if err := tx.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
}

// crossed counts the pairs of a stored head and a stored entry of a vault that contradict each other (SY-10).
const crossed = `select count(*) from app.vault_heads h join app.log_entries e on e.log_kind = 'vault' and e.log_id = h.vault_id
	where h.vault_id = $1 and e.bound_seq is not null
	  and (h.log_seq is null
	    or e.seq > h.log_seq and (h.seq > e.bound_seq or h.seq = e.bound_seq and h.head_hash <> e.bound_hash)
	    or e.seq <= h.log_seq and h.seq <= e.bound_seq)`

// TestRule_SY10_Race: writers of heads, entries, items and roles, a removal and an erasure at the same time: nothing
// deadlocks, every refusal is a lost race, and the stored chains never contradict each other.
func TestRule_SY10_Race(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol, dave := w.signUp("alice"), w.signUp("bob"), w.signUp("carol"), w.signUp("dave")
	w.org(alice, map[*member]string{bob: "member", carol: "member", dave: "member"})
	c := w.newChains(alice, 1, 1)
	for _, m := range []*member{bob, carol} {
		w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'admin')", c.vault, m.id)
	}
	end := func(table, column string) int64 {
		return int64(w.count("select max(seq) from app."+table+" where "+column+" = $1", c.vault))
	}
	const rounds = 25
	var wg sync.WaitGroup
	var mu sync.Mutex
	stored := map[string]int{}
	run := func(what string, f func(i int64) error) {
		wg.Go(func() {
			for i := range int64(rounds) {
				switch err := f(i); {
				case err == nil:
					mu.Lock()
					stored[what]++
					mu.Unlock()
				case !errors.Is(err, store.ErrConflict) && !errors.Is(err, store.ErrSequence):
					t.Errorf("%s: %v", what, err)
				}
			}
		})
	}
	for _, m := range []*member{alice, bob} {
		run("entry", func(i int64) error {
			seq := end("log_entries", "log_id") + 1
			if i%3 == 0 {
				return c.entry(m, seq, nil)
			}
			bound := end("vault_heads", "vault_id")
			return c.entry(m, seq, &bound)
		})
		run("head", func(int64) error {
			at := end("log_entries", "log_id")
			return c.head(m, end("vault_heads", "vault_id")+1, &at)
		})
		run("item", func(int64) error { return w.putBlob(m, c.vault, rid(), 0, 64, itemQuota) })
		run("role", func(i int64) error {
			at := end("log_entries", "log_id")
			return w.st.SetVaultMember(w.ctx, m.full, c.vault, dave.id, []string{"read", ""}[i%2], &at)
		})
	}
	wg.Go(func() { is(t, "erase carol", w.st.DeleteAccount(w.ctx, carol.full, carol.authority), nil) })
	wg.Wait()
	if n := w.count(crossed, c.vault); n != 0 {
		t.Errorf("%d contradictions between heads and entries", n)
	}
	for _, what := range []string{"entry", "head", "item", "role"} {
		if stored[what] == 0 {
			t.Errorf("no %s was stored", what)
		}
	}
}

// TestRule_SY10_Erasure: a writer of a vault and the erasure of its account take their locks in the same order: the
// second waits for the first and nothing deadlocks.
func TestRule_SY10_Erasure(t *testing.T) {
	w := newWorld(t)
	for name, write := range map[string]func(chains, *member) error{
		"head":  func(c chains, m *member) error { return c.head(m, 1, new(int64(0))) },
		"entry": func(c chains, m *member) error { return c.entry(m, 1, new(int64(0))) },
	} {
		alice := w.signUp("alice-" + name)
		c := w.newChains(alice, 1, 1)
		tx := w.begin(w.db.OwnerURL)
		c.in(tx, "select 1 from app.accounts where id = $1 for update", alice.id) // what the erasure takes first
		done := make(chan error, 1)
		go func() { done <- write(c, alice) }()
		w.waitBlocked()
		c.in(tx, "select app.erase_account($1)", alice.id) // must not wait for the writer
		if err := tx.Commit(w.ctx); err != nil {
			t.Fatal(err)
		}
		is(t, name+" of an erased account", <-done, store.ErrForbidden)

		bob := w.signUp("bob-" + name)
		c = w.newChains(bob, 1, 1)
		tx = w.open(bob)
		c.headIn(tx, 1, new(int64(0)))
		is(t, "erasure after a "+name, w.second(tx, func() error { return w.st.DeleteAccount(w.ctx, bob.full, bob.authority) }), nil)
	}
}

func (c chains) role(of store.ID) string {
	c.w.t.Helper()
	var role string
	if err := c.w.db.Admin.QueryRow(c.w.ctx, `select coalesce((select role from app.vault_members
		where vault_id = $1 and account_id = $2), '')`, c.vault, of).Scan(&role); err != nil {
		c.w.t.Fatal(err)
	}
	return role
}

func (c chains) position(of store.ID) int {
	c.w.t.Helper()
	return c.w.count(`select coalesce((select log_seq from app.vault_role_positions where vault_id = $1 and account_id = $2), -1)`,
		c.vault, of)
}

// TestRule_RV9_Position: a role comes from a position in the stored log that is not before the one of the account's last
// accepted change, also after the account was removed; a refusal changes neither the role nor the position.
func TestRule_RV9_Position(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	w.org(alice, map[*member]string{bob: "member", carol: "member"})
	c := w.newChains(alice, 5, 0)
	at := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		name     string
		by       *member
		of       store.ID
		role     string
		logSeq   *int64
		want     error
		is       string
		position int
	}{
		{"beyond the log", alice, bob.id, "read", at(5), store.ErrConflict, "", -1},
		{"grant", alice, bob.id, "read", at(1), nil, "read", 1},
		{"the same again", alice, bob.id, "read", at(1), nil, "read", 1},
		{"another role from the same position", alice, bob.id, "write", at(1), nil, "write", 1},
		{"an unknown role", alice, bob.id, "root", at(3), store.ErrInvalid, "write", 1},
		{"removal", alice, bob.id, "", at(3), nil, "", 3},
		{"a late grant", alice, bob.id, "read", at(2), store.ErrConflict, "", 3},
		{"a late removal", alice, bob.id, "", at(0), store.ErrConflict, "", 3},
		{"a new grant at the end", alice, bob.id, "admin", at(4), nil, "admin", 4},
		{"another account has its own position", alice, carol.id, "read", at(0), nil, "read", 0},
		{"no admin", carol, bob.id, "", at(4), store.ErrForbidden, "admin", 4},
		{"no admin learns nothing about the log", carol, bob.id, "", at(9), store.ErrForbidden, "admin", 4},
		{"without a position", alice, carol.id, "write", nil, nil, "write", 4},
		{"it counts as the end of the log", alice, carol.id, "read", at(3), store.ErrConflict, "write", 4},
		{"an account that does not exist", alice, rid(), "read", at(4), store.ErrForbidden, "", -1},
		{"removal of one that does not exist", alice, rid(), "", at(4), nil, "", -1},
	} {
		is(t, tc.name, w.st.SetVaultMember(w.ctx, tc.by.full, c.vault, tc.of, tc.role, tc.logSeq), tc.want)
		if r, p := c.role(tc.of), c.position(tc.of); r != tc.is || p != tc.position {
			t.Errorf("%s: role %q from %d, want %q from %d", tc.name, r, p, tc.is, tc.position)
		}
	}

	// Once an entry names a head, a client of before cannot read the log, and a call without a position is refused.
	is(t, "entry 5", c.entry(alice, 5, at(-1)), nil)
	is(t, "without a position", w.st.SetVaultMember(w.ctx, alice.full, c.vault, carol.id, "", nil), store.ErrConflict)
	is(t, "with one", w.st.SetVaultMember(w.ctx, alice.full, c.vault, carol.id, "", at(5)), nil)

	// A vault without a log: nothing to come from; a client of before counts as position 0.
	empty := w.newChains(alice, 0, 0)
	is(t, "no log", w.st.SetVaultMember(w.ctx, alice.full, empty.vault, bob.id, "read", at(0)), store.ErrConflict)
	is(t, "no log, no position", w.st.SetVaultMember(w.ctx, alice.full, empty.vault, bob.id, "read", nil), nil)
	if p := empty.position(bob.id); p != 0 {
		t.Errorf("position %d without a log", p)
	}
}

// TestRule_RV9_Concurrent: of two changes of one account the later log position wins, whichever call comes first.
func TestRule_RV9_Concurrent(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	w.org(alice, map[*member]string{bob: "member", carol: "member"})
	at := func(n int64) *int64 { return &n }
	set := func(c chains, by *member, of store.ID, role string, logSeq *int64) func() error {
		return func() error { return w.st.SetVaultMember(w.ctx, by.full, c.vault, of, role, logSeq) }
	}
	c := w.newChains(alice, 4, 0)
	w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'admin')", c.vault, carol.id)
	is(t, "bob", set(c, alice, bob.id, "write", at(1))(), nil)

	tx := w.open(alice)
	c.roleIn(tx, bob.id, "", at(3))
	is(t, "an older role during the removal", w.second(tx, set(c, carol, bob.id, "read", at(2))), store.ErrConflict)
	if r := c.role(bob.id); r != "" {
		t.Errorf("the removed account is %q again", r)
	}
	is(t, "entry 4", c.entry(alice, 4, nil), nil)
	tx = w.open(alice)
	c.roleIn(tx, bob.id, "read", at(3))
	is(t, "the removal during an older role", w.second(tx, set(c, carol, bob.id, "", at(4))), nil)
	if r := c.role(bob.id); r != "" {
		t.Errorf("bob is %q", r)
	}

	// An admin whose own removal commits while the call waits is no admin any more.
	tx = w.open(alice)
	c.roleIn(tx, carol.id, "", at(4))
	is(t, "a removed admin", w.second(tx, set(c, carol, bob.id, "read", at(4))), store.ErrForbidden)

	// An erasure of the target and a change of its role take the target's row first.
	is(t, "bob again", set(c, alice, bob.id, "read", at(4))(), nil)
	tx = w.begin(w.db.OwnerURL)
	c.in(tx, "select 1 from app.accounts where id = $1 for update", bob.id)
	done := make(chan error, 1)
	go func() { done <- set(c, alice, bob.id, "", at(4))() }()
	w.waitBlocked()
	c.in(tx, "select app.erase_account($1)", bob.id)
	if err := tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	is(t, "removal of an erased account", <-done, nil)
	if p := c.position(bob.id); p != -1 {
		t.Errorf("the erased account has position %d", p)
	}
}

// TestRule_AD3_RolePositions: the positions go with the account and with the vault.
func TestRule_AD3_RolePositions(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	w.org(alice, map[*member]string{bob: "member", carol: "member"})
	shared, gone := w.newChains(alice, 1, 0), w.newChains(bob, 1, 0)
	for _, m := range []*member{bob, carol} {
		is(t, "member", w.st.SetVaultMember(w.ctx, alice.full, shared.vault, m.id, "read", new(int64(0))), nil)
	}
	is(t, "removed", w.st.SetVaultMember(w.ctx, alice.full, shared.vault, bob.id, "", new(int64(0))), nil)
	is(t, "carol in bob's vault", w.st.SetVaultMember(w.ctx, bob.full, gone.vault, carol.id, "read", new(int64(0))), nil)
	is(t, "and out", w.st.SetVaultMember(w.ctx, bob.full, gone.vault, carol.id, "", new(int64(0))), nil)
	if s, g := shared.position(bob.id), gone.position(carol.id); s != 0 || g != 0 {
		t.Fatalf("positions %d, %d", s, g)
	}
	is(t, "delete bob", w.st.DeleteAccount(w.ctx, bob.full, bob.authority), nil)
	if n := w.count("select count(*) from app.vault_role_positions where account_id = $1 or vault_id = $2", bob.id, gone.vault); n != 0 {
		t.Errorf("%d positions of the deleted account or its vault are left", n)
	}
	if p := shared.position(carol.id); p != 0 {
		t.Errorf("carol's position: %d", p)
	}
	is(t, "removal of the deleted account", w.st.SetVaultMember(w.ctx, alice.full, shared.vault, bob.id, "", new(int64(0))), nil)
	if p := shared.position(bob.id); p != -1 {
		t.Errorf("a position of the deleted account came back: %d", p)
	}
}

// TestHeadBindingOldData: migration 00041 on a vault from before: its heads have no position and its entries name
// nothing; the chain goes on, first as before and then with entries that name heads.
func TestHeadBindingOldData(t *testing.T) {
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
	if _, err := p.UpTo(ctx, 40); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	exec := func(sql string, args ...any) error {
		_, err := conn.Exec(ctx, sql, args...)
		return err
	}
	account, member, vault := rid(), rid(), rid()
	is(t, "identity", exec("select set_config('app.account_id', $1, false), set_config('app.privileges', $2, false)",
		uuidText(account), strings.Join(store.AllPrivileges, ",")), nil)
	is(t, "accounts", exec("insert into app.accounts (id, handle) values ($1, 'alice'), ($2, 'bob')", account, member), nil)
	is(t, "vault", exec("insert into app.vaults (id, owner_account) values ($1, $2)", vault, account), nil)
	is(t, "members", exec(`insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'admin'), ($1, $3, 'read')
		on conflict do nothing`, vault, account, member), nil)
	for i := range int64(2) {
		is(t, "old entry", exec(`insert into app.log_entries (log_kind, log_id, seq, prev_hash, entry_hash, entry, author_account)
			values ('vault', $1, $2, $3, $4, 'e', $5)`, vault, i, prevAt("entry", i), hashAt("entry", i), account), nil)
		is(t, "old head", exec(`insert into app.vault_heads (vault_id, seq, prev_hash, head_hash, head, author_account)
			values ($1, $2, $3, $4, 'h', $5)`, vault, i, prevAt("head", i), hashAt("head", i), account), nil)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	var positions, bound int
	if err := conn.QueryRow(ctx, `select (select count(log_seq) from app.vault_heads), (select count(bound_seq) from app.log_entries)`).
		Scan(&positions, &bound); err != nil || positions != 0 || bound != 0 {
		t.Fatalf("%d positions, %d bound entries after the migration (%v)", positions, bound, err)
	}
	head := func(seq int64, logSeq *int64) error {
		return exec(`insert into app.vault_heads (vault_id, seq, prev_hash, head_hash, head, author_account, log_seq)
			values ($1, $2, $3, $4, 'h', $5, $6)`, vault, seq, prevAt("head", seq), hashAt("head", seq), account, logSeq)
	}
	entry := func(seq, named int64) error {
		return exec(`insert into app.log_entries (log_kind, log_id, seq, prev_hash, entry_hash, entry, author_account, bound_seq, bound_hash)
			values ('vault', $1, $2, $3, $4, 'e', $5, $6, $7)`, vault, seq, prevAt("entry", seq), hashAt("entry", seq), account,
			named, hashAt("head", named))
	}
	is(t, "a client of before", head(2, nil), nil)
	is(t, "a client of now", head(3, new(int64(1))), nil)
	fails(t, "an entry that names an old head", entry(2, 1))
	is(t, "an entry that names the last one", entry(2, 3), nil)
	fails(t, "a client of before after it", head(4, nil))
	is(t, "a client of now after it", head(4, new(int64(2))), nil)
	is(t, "the role of an old member", exec("select app.set_vault_member($1, $2, '', 2)", vault, member), nil)
	fails(t, "a late call", exec("select app.set_vault_member($1, $2, 'read', 1)", vault, member))
	var old int
	if err := conn.QueryRow(ctx, `select count(*) from pg_proc where proname = 'set_vault_member' and pronamespace = 'app'::regnamespace`).
		Scan(&old); err != nil || old != 1 {
		t.Errorf("%d functions set_vault_member (%v): the old one is a way around the position", old, err)
	}
}
