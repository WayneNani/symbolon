package store_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// world is a store on a fresh database. The store package is tested here on its own (coverage is measured per
// package); the API tests exercise it again through the handlers.
type world struct {
	t   *testing.T
	ctx context.Context
	db  testdb.DB
	st  *store.Store
}

func newWorld(t *testing.T) *world {
	t.Helper()
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return &world{t: t, ctx: context.Background(), db: db, st: st}
}

func rnd(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// sha256Of is the blob hash of a blob (spec/04 SY-6).
func sha256Of(blob string) []byte {
	h := sha256.Sum256([]byte(blob))
	return h[:]
}

func rid() store.ID {
	var id store.ID
	_, _ = rand.Read(id[:])
	return id
}

// invite stores a fresh account invite and returns its hash.
func (w *world) invite() []byte {
	w.t.Helper()
	h := rnd(32)
	if _, err := w.db.Admin.Exec(w.ctx, "insert into app.invites (token_hash, expires_at) values ($1, now() + interval '1 hour')", h); err != nil {
		w.t.Fatal(err)
	}
	return h
}

// member is an account with its first device authority and a full session.
type member struct {
	id        store.ID
	handle    string
	authority store.ID
	token     []byte // session token hash
	key       []byte // session public key
	full      store.Identity
}

// with returns the member's identity restricted to privs.
func (m *member) with(privs ...string) store.Identity {
	return store.Identity{Account: m.id, Privileges: privs}
}

func (w *world) newAccount(handle string) store.NewAccount {
	id, authority := rid(), rid()
	return store.NewAccount{InviteHash: w.invite(), Account: id, Handle: handle, AuthorityID: authority,
		Kid: rnd(32), Bundle: rnd(64),
		Genesis: store.LogAppend{Seq: 0, EntryHash: rnd(32), Entry: []byte("genesis of " + handle)},
		Session: store.NewSession{TokenHash: rnd(32), Method: "authority", AuthorityID: authority, SessionKey: rnd(32),
			Privileges: store.AllPrivileges, TTL: time.Hour}}
}

func (w *world) signUp(handle string) *member {
	w.t.Helper()
	a := w.newAccount(handle)
	if _, err := w.st.CreateAccount(w.ctx, a); err != nil {
		w.t.Fatalf("CreateAccount %s: %v", handle, err)
	}
	return &member{id: a.Account, handle: handle, authority: a.AuthorityID, token: a.Session.TokenHash,
		key: a.Session.SessionKey, full: store.Identity{Account: a.Account, Privileges: store.AllPrivileges}}
}

func is(t *testing.T, what string, err, want error) {
	t.Helper()
	if want == nil && err != nil || !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

func fails(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: succeeded", what)
	}
}

// wantVault checks whether the caller has a role in the vault.
func (w *world) wantVault(what string, id store.Identity, vault store.ID, want bool) {
	w.t.Helper()
	if a, err := w.st.Access(w.ctx, id, store.ID{}, vault); err != nil || a != (store.Access{Vault: want}) {
		w.t.Errorf("%s: %+v %v, want a role: %v", what, a, err, want)
	}
}

func (w *world) count(sql string, args ...any) int {
	w.t.Helper()
	var n int
	if err := w.db.Admin.QueryRow(w.ctx, sql, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}
