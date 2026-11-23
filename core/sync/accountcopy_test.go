package sync_test

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/sync"
)

// TestAccountCopy (07 CS-13, OI-40): the state carries the acknowledged account-log entries together with the
// high-water mark; AccountCopy replays them and survives a restart; a state without a copy (written before it
// existed) has none.
func TestAccountCopy(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	st := x.e.State()
	l, err := st.AccountCopy()
	ok(t, err)
	if l == nil || l.Len() != st.Logs.Account.Seq+1 || len(st.AccountLog) != int(l.Len()) {
		t.Fatalf("copy: %v entries, mark %+v", len(st.AccountLog), st.Logs.Account)
	}
	head, _ := l.Entry(l.Len() - 1)
	if head.Ref() != st.Logs.Account || head.Hash() != x.d.Log().Entries()[l.Len()-1].Hash() {
		t.Fatal("copy does not end at the mark")
	}
	_, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	x.reopen()
	st = x.e.State()
	l, err = st.AccountCopy()
	ok(t, err)
	if l.Len() != x.d.Log().Len() || st.Logs.Account != x.d.Log().Head() {
		t.Fatalf("copy after a restart: %d entries, log %d", l.Len(), x.d.Log().Len())
	}

	// A state written before the copy existed.
	old := *st
	old.AccountLog = nil
	if l, err := old.AccountCopy(); l != nil || err != nil {
		t.Fatalf("state without a copy: %v %v", l, err)
	}
}

// TestAccountCopyRejects: a copy that does not decode, does not replay for the state's account or does not end at
// the high-water mark is ErrState.
func TestAccountCopyRejects(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	_, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	good := x.e.State()
	other := w.create("other").e.State()
	cases := map[string]func(s *sync.ClientState){
		"garbage":        func(s *sync.ClientState) { s.AccountLog = [][]byte{{0xff}} },
		"no-genesis":     func(s *sync.ClientState) { s.AccountLog = s.AccountLog[1:] },
		"other":          func(s *sync.ClientState) { s.AccountLog = other.AccountLog },
		"short":          func(s *sync.ClientState) { s.AccountLog = s.AccountLog[:len(s.AccountLog)-1] },
		"mark-elsewhere": func(s *sync.ClientState) { s.Logs.Account.Hash[0] ^= 1 },
		"mark-beyond":    func(s *sync.ClientState) { s.Logs.Account.Seq++ },
	}
	for name, change := range cases {
		s := *good
		change(&s)
		if l, err := s.AccountCopy(); !errors.Is(err, sync.ErrState) || l != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := good.AccountCopy(); err != nil {
		t.Fatal(err)
	}
}

// TestAccountCopySwitch: after the user accepted a resolution the copy is the accepted branch (FR-5).
func TestAccountCopySwitch(t *testing.T) {
	w, x, y, offline, codes := forkedPair(t)
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	before, err := y.e.State().AccountCopy()
	ok(t, err)
	if _, found := before.Find(offline.Account[0].Hash()); !found {
		t.Fatal("the copy before the switch lacks the own entry")
	}
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	l, err := y.e.State().AccountCopy()
	ok(t, err)
	if _, found := l.Find(offline.Account[0].Hash()); found {
		t.Fatal("the copy still holds the abandoned entry")
	}
	if l.Head() != x.d.Log().Head() {
		t.Fatal("the copy is not the accepted branch")
	}
}
