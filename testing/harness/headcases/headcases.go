// Package headcases is the table of decisions about the two chains of a vault (spec/04 SY-10) and about the log position
// of a role in the access mirror (spec/05 RV-9). It runs against memserver and against the real server
// (server/internal/e2e, through core/client), so that the server the engine tests use cannot decide differently.
package headcases

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Server is a server under test.
type Server struct {
	Admin    sync.Transport // creates the vaults
	Stranger sync.Transport // an account without a role in them
	Peer     logs.ID        // an account that shares an org with Admin
	// LoseHeads drops the heads of a vault from number keep on, as a restored backup does.
	LoseHeads func(vault logs.ID, keep uint64)
}

// Run runs the table and a long random run on fresh vaults of the server.
func Run(t *testing.T, s Server) {
	t.Helper()
	for _, c := range table {
		t.Run(c.name, func(t *testing.T) {
			v := newVault(t, s)
			for i, st := range c.steps {
				if err := st.do(v); !matches(err, st.want) {
					t.Fatalf("step %d (%s): %v, want %v", i, st.what, err, st.want)
				}
			}
		})
	}
	t.Run("random", func(t *testing.T) { random(t, newVault(t, s)) })
	t.Run("binds", func(t *testing.T) {
		v := newVault(t, s)
		for range 2 { // without and with a head
			if p, err := s.Admin.GetHeads(v.ctx, v.id, 0); err != nil || !p.Binds {
				t.Fatalf("the server does not state SY-10: %+v %v", p, err)
			}
			if err := v.head(s.Admin, 0, 0); err != nil && !errors.Is(err, sync.ErrConflict) {
				t.Fatal(err)
			}
		}
	})
}

func matches(err, want error) bool {
	return err == nil && want == nil || want != nil && errors.Is(err, want)
}

type vault struct {
	s   Server
	ctx context.Context
	id  logs.ID
}

func newVault(t *testing.T, s Server) *vault {
	t.Helper()
	v := &vault{s: s, ctx: context.Background(), id: logs.NewID()}
	if err := s.Admin.CreateVault(v.ctx, v.id); err != nil {
		t.Fatal(err)
	}
	return v
}

// hashOf is the hash of the object at a position; variant tells two objects at one position apart.
func hashOf(kind string, seq uint64, variant byte) logs.Hash {
	return logs.Hash(crypto.Hash(append(binary.BigEndian.AppendUint64([]byte(kind), seq), variant)))
}

func prevOf(kind string, seq uint64) *logs.Hash {
	if seq == 0 {
		return nil
	}
	h := hashOf(kind, seq-1, 0)
	return &h
}

// entry appends the entry at seq that names head.
func (v *vault) entry(tr sync.Transport, seq uint64, head logs.HeadBinding) error {
	unique := logs.NewID() // the client takes the same bytes at the same position for a repeated upload
	return tr.AppendLog(v.ctx, logs.LogID{Kind: logs.KindVault, ID: v.id}, sync.Append{Seq: seq, Prev: prevOf("entry", seq),
		Hash: hashOf("entry", seq, 0), Bytes: unique[:], Head: head})
}

// head stores the head with number seq for a log position.
func (v *vault) head(tr sync.Transport, seq, logSeq uint64) error {
	return v.headVariant(tr, seq, logSeq, 0)
}

func (v *vault) headVariant(tr sync.Transport, seq, logSeq uint64, variant byte) error {
	return tr.PutHead(v.ctx, v.id, sync.HeadAppend{Seq: seq, LogSeq: logSeq, Prev: prevOf("head", seq),
		Hash: hashOf("head", seq, variant), Record: []byte("head")})
}

// named is the binding to the head with number seq.
func named(seq uint64) logs.HeadBinding {
	return logs.BindHead(logs.HeadRef{Seq: seq, Hash: hashOf("head", seq, 0)})
}

type step struct {
	what string
	do   func(*vault) error
	want error
}

func entry(seq uint64, head logs.HeadBinding, want error) step {
	return step{"entry", func(v *vault) error { return v.entry(v.s.Admin, seq, head) }, want}
}

func head(seq, logSeq uint64, want error) step {
	return step{"head", func(v *vault) error { return v.head(v.s.Admin, seq, logSeq) }, want}
}

func role(role string, logSeq uint64, want error) step {
	return step{"role", func(v *vault) error { return v.s.Admin.SetVaultMember(v.ctx, v.id, v.s.Peer, role, logSeq) }, want}
}

// members fails unless tr is shown exactly one admin and the given members of the vault.
func members(v *vault, tr sync.Transport, others ...sync.Membership) error {
	list, err := tr.ListVaultMembers(v.ctx, v.id)
	if err != nil {
		return err
	}
	rest := slices.DeleteFunc(list, func(m sync.Membership) bool { return m.Role == "admin" })
	if len(list) != len(rest)+1 || !slices.Equal(rest, others) {
		return fmt.Errorf("members %+v", list)
	}
	return nil
}

func lose(keep uint64) step {
	return step{"lose heads", func(v *vault) error { v.s.LoseHeads(v.id, keep); return nil }, nil}
}

func with(steps []step, more ...step) []step { return slices.Concat(steps, more) }

var (
	none = logs.HeadBinding{}

	// two entries and two heads, nothing names a head
	plain = []step{entry(0, none, nil), entry(1, none, nil), head(0, 0, nil), head(1, 1, nil)}
	// entry 2 names head 1, entry 4 head 3
	closed = with(plain, entry(2, named(1), nil), head(2, 2, nil), head(3, 2, nil), entry(3, none, nil), entry(4, named(3), nil))
)

var table = []struct {
	name  string
	steps []step
}{
	{"an entry names the end", with(plain, entry(2, named(1), nil))},
	{"an entry names an older head", with(plain, entry(2, named(0), sync.ErrConflict))},
	{"an entry names a head to come", with(plain, entry(2, named(2), sync.ErrConflict))},
	{"an entry names another hash", with(plain,
		entry(2, logs.BindHead(logs.HeadRef{Seq: 1, Hash: hashOf("head", 1, 1)}), sync.ErrConflict))},
	{"an entry names the empty chain although there are heads", with(plain, entry(2, logs.NoHead(), sync.ErrConflict))},
	{"an entry names a head although there is none", []step{entry(0, none, nil), entry(1, named(0), sync.ErrConflict)}},
	{"a refused entry can be sent again with the new end", with(plain, entry(2, named(0), sync.ErrConflict),
		entry(2, named(1), nil))},
	{"an entry that names none is free", with(plain, entry(2, none, nil), head(2, 0, nil))},
	{"the first entry names the empty chain", []step{entry(0, logs.NoHead(), nil), head(0, 0, nil), head(1, 0, nil)}},
	{"the empty chain", []step{entry(0, none, nil), entry(1, logs.NoHead(), nil), head(0, 0, sync.ErrConflict),
		head(0, 1, nil)}},
	{"entries that name the same head", with(plain, entry(2, named(1), nil), entry(3, named(1), nil),
		head(2, 2, sync.ErrConflict), head(2, 3, nil))},
	{"a head for a position before the entry", with(closed, head(4, 3, sync.ErrConflict), head(4, 0, sync.ErrConflict))},
	{"a head for the position of the entry", with(closed, head(4, 4, nil))},
	{"a head for a later position", with(closed, head(4, 9, nil))},
	{"continuity comes first", with(closed, head(5, 0, sync.ErrSequence), entry(6, named(0), sync.ErrSequence))},
	{"a taken head position", with(closed, head(3, 3, sync.ErrConflict))},
	{"a taken log position", with(closed, entry(4, named(3), sync.ErrConflict))},
	{"heads come back after a loss", with(closed, lose(2), head(2, 2, nil), head(3, 2, nil), head(4, 4, nil))},
	{"after a loss an entry cannot name the lost head", with(closed, lose(2), entry(5, named(3), sync.ErrConflict),
		entry(5, named(1), nil))},
	{"the named head comes back only as itself", with(closed, lose(3),
		step{"another head 3", func(v *vault) error { return v.headVariant(v.s.Admin, 3, 2, 1) }, sync.ErrConflict},
		head(3, 2, nil))},
	{"the named head comes back only before its entry", with(closed, lose(3), head(3, 4, sync.ErrConflict),
		head(3, 1, sync.ErrConflict), head(3, 3, nil))},
	{"a new head cannot take a lost number", with(closed, lose(2), head(2, 4, sync.ErrConflict), head(2, 2, nil))},
	// No honest client signs entry 5: its head is lower than the one entry 4 names (03 VL-11). The server compares every
	// entry, not only the nearest ones.
	{"every entry counts, also when their heads fall", with(closed, lose(2), entry(5, named(1), nil),
		head(2, 2, sync.ErrConflict), head(2, 4, sync.ErrConflict), head(2, 5, sync.ErrConflict))},
	{"a stranger", with(plain,
		step{"entry", func(v *vault) error { return v.entry(v.s.Stranger, 2, named(0)) }, sync.ErrForbidden},
		step{"head", func(v *vault) error { return v.head(v.s.Stranger, 9, 0) }, sync.ErrForbidden},
		step{"role", func(v *vault) error { return v.s.Stranger.SetVaultMember(v.ctx, v.id, v.s.Peer, "", 9) }, sync.ErrForbidden},
		step{"members", func(v *vault) error { return members(v, v.s.Stranger) }, sync.ErrForbidden})},
	{"the roles of a vault", with(plain, role("read", 0, nil),
		step{"members", func(v *vault) error { return members(v, v.s.Admin, sync.Membership{ID: v.s.Peer, Role: "read"}) }, nil},
		role("", 1, nil), step{"members", func(v *vault) error { return members(v, v.s.Admin) }, nil})},

	{"a role from the stored log", with(plain, role("read", 2, sync.ErrConflict), role("read", 0, nil), role("write", 0, nil),
		role("read", 1, nil), role("write", 0, sync.ErrConflict))},
	{"a role without a log", []step{role("read", 0, sync.ErrConflict)}},
	{"a removal outlives the member", with(plain, role("read", 0, nil), role("", 1, nil), role("read", 0, sync.ErrConflict),
		role("", 0, sync.ErrConflict), role("read", 1, nil))},
	{"a refused change leaves the position", with(plain, role("read", 5, sync.ErrConflict), role("read", 0, nil))},
	{"the last admin stays, and so does the position", with(plain,
		step{"the peer becomes admin", func(v *vault) error {
			return v.s.Admin.SetVaultMember(v.ctx, v.id, v.s.Peer, "admin", 0)
		}, nil},
		role("", 1, nil), role("admin", 1, nil))},
	{"roles do not depend on heads", with(closed, role("read", 3, nil), role("", 4, nil), role("read", 3, sync.ErrConflict))},
}

// dice is a fixed sequence of numbers, the same in every run.
type dice uint64

// roll returns a number from 0 to n-1.
func (d *dice) roll(n uint64) uint64 {
	*d++
	h := crypto.Hash(binary.BigEndian.AppendUint64(nil, uint64(*d)))
	return binary.BigEndian.Uint64(h[:]) % n
}

// random compares the server with the wording of SY-10 and RV-9 over a long run of valid and refused writes.
func random(t *testing.T, v *vault) {
	r := dice(0)
	type closing struct {
		at   uint64
		none bool
		head uint64
	}
	var closings []closing
	var entries, heads, position uint64
	stored := map[string]int{}
	expect := func(what string, err error, fine bool) bool {
		want := error(sync.ErrConflict)
		if fine {
			want = nil
		}
		if !matches(err, want) {
			t.Fatalf("%s with %d entries, %d heads, %+v: %v, want %v", what, entries, heads, closings, err, want)
		}
		stored[what]++
		if !fine {
			stored[what+" refused"]++
		}
		return fine
	}
	for range 400 {
		switch op := r.roll(20); {
		case op < 8: // an entry; half of them name a head around the end of the chain
			b, c := none, closing{at: entries, none: true}
			fine := true
			if r.roll(2) == 0 {
				b, fine = logs.NoHead(), heads == 0
				if n := heads + r.roll(3); n > 0 {
					n--
					c.none, c.head, b, fine = false, n, named(n), n+1 == heads
				}
			}
			if expect("entry", v.entry(v.s.Admin, entries, b), fine) {
				entries++
				if !b.IsZero() {
					closings = append(closings, c)
				}
			}
		case op < 16: // the next head, for a position around the end of the log
			at := entries + 1 - min(entries+1, r.roll(5))
			fine := true
			for _, c := range closings {
				if c.at > at {
					fine = fine && !c.none && heads <= c.head
				} else {
					fine = fine && (c.none || heads > c.head)
				}
			}
			if expect("head", v.head(v.s.Admin, heads, at), fine) {
				heads++
			}
		case op < 19:
			at := entries + 1 - min(entries+1, r.roll(5))
			fine := at < entries && at >= position
			if expect("role", v.s.Admin.SetVaultMember(v.ctx, v.id, v.s.Peer, []string{"", "read", "write"}[r.roll(3)], at), fine) {
				position = at
			}
		default:
			heads -= min(heads, r.roll(4))
			v.s.LoseHeads(v.id, heads)
		}
	}
	for _, what := range []string{"entry", "head", "role"} {
		if stored[what] == stored[what+" refused"] || stored[what+" refused"] == 0 {
			t.Errorf("%s: %d calls, %d refused: the run decides nothing", what, stored[what], stored[what+" refused"])
		}
	}
	page, err := v.s.Admin.GetHeads(v.ctx, v.id, 0)
	if err != nil || uint64(len(page.Records)) != heads || !bytes.Equal(slices.Concat(page.Records...), bytes.Repeat([]byte("head"), len(page.Records))) {
		t.Errorf("%d heads stored, want %d (%v)", len(page.Records), heads, err)
	}
}
