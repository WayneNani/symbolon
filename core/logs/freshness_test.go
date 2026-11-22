package logs

import (
	"testing"
)

// fork builds two branches of one account that share the first n entries.
func forkedAccount(t *testing.T, base int) (a, b *acct) {
	t.Helper()
	a = newAcct(t, base)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	a.addAuthority("d1", AuthorityDevice, "d0")
	b = a.clone(20)
	a.addAuthority("da", AuthorityDevice, "d1") // branch A at seq 3 (signed by d1, the "removed" device)
	b.addAuthority("db", AuthorityDevice, "d0") // branch B at seq 3
	return a, b
}

func TestRule_FR_AccountFork(t *testing.T) {
	a, b := forkedAccount(t, 80)
	la := a.replay()
	// FR-2: same seq, different hash → fork, and the copy is unchanged.
	_, err := la.Sync(b.entries)
	wantRule(t, err, ErrFork, "FR-4")
	if la.Len() != 4 {
		t.Fatal("copy changed")
	}
	// A resolve-fork not signed by a recovery authority is rejected; the branch stays a fork.
	b2 := b.clone(0)
	b2.push(b2.next(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}).Sign(b.keys["d0"]))
	_, err = la.Sync(b2.entries)
	wantRule(t, err, ErrFork, "FR-4")
	// A resolve-fork that abandons something else does not switch.
	b3 := b.clone(0)
	b3.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 3, Hash: Hash{4}}}, "r1")
	_, err = la.Sync(b3.entries)
	wantRule(t, err, ErrFork, "FR-4")
	// A resolve-fork that abandons an entry before the fork point does not switch either.
	b4 := b.clone(5)
	b4.add(TypeAddAuthority, AddAuthorityBody{Authority: b4.newAuthority("d9", AuthorityDevice)}, "d0")
	b4.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 2, Hash: Hash{4}}}, "r1")
	_, err = la.Sync(b4.entries)
	wantRule(t, err, ErrFork, "FR-4")
	// FR-5: a valid resolve-fork abandoning A's entry switches.
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
	b.remove("d1", "d0")
	b.rotate("d0")
	switched, err := la.Sync(b.entries)
	ok0(t, err)
	if !switched {
		t.Fatal("not switched")
	}
	if la.Head() != b.head() {
		t.Fatal("head after switch")
	}
	// B's client is not affected by A's entries: A is shorter-or-equal and conflicts → fork.
	lb := b.replay()
	_, err = lb.Sync(a.entries)
	wantRule(t, err, ErrFork, "FR-4")
}

func TestFreshnessCompare(t *testing.T) {
	a := newAcct(t, 90)
	a.addAuthority("d1", AuthorityDevice, "d0")
	a.addAuthority("d2", AuthorityDevice, "d0")
	l := a.replay()
	// Empty served log with a non-empty copy: rollback.
	_, err := l.Sync(nil)
	wantRule(t, err, ErrRollback, "FR-2")
	// Served log ending below the HWM: rollback.
	_, err = l.Sync(a.entries[:2])
	wantRule(t, err, ErrRollback, "FR-2")
	// Gap: served starts beyond the copy.
	a.addAuthority("d3", AuthorityDevice, "d0")
	a.addAuthority("d4", AuthorityDevice, "d0")
	_, err = l.Sync(a.entries[4:])
	wantRule(t, err, ErrChain, "LV-2")
	// Non-consecutive served entries.
	_, err = l.Sync([]*Entry{a.entries[1], a.entries[3]})
	wantRule(t, err, ErrChain, "LV-2")
	// Overlapping and extending: accepted from any start ≤ copy length.
	_, err = l.Sync(a.entries[2:])
	ok0(t, err)
	if l.Len() != 5 {
		t.Fatal("not extended")
	}
	// Same log again: nothing new.
	_, err = l.Sync(a.entries)
	ok0(t, err)
	// Empty copy, empty served: nothing.
	e := NewAccountLog(a.id)
	_, err = e.Sync(nil)
	ok0(t, err)
	// Fresh client: replay from genesis, invalid entry stops.
	bad := append(a.entries[:3:3], a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}))
	_, err = e.Sync(bad)
	wantRule(t, err, ErrChain, "LV-2")
	if e.Len() != 3 {
		t.Fatal("valid prefix not kept")
	}
	// A fork whose served branch is invalid stays a fork.
	b := a.entries[:2:2]
	other := a.draft(2, hashp(a.entries[1].Hash()), TypeSetMinVersion, SetMinVersionBody{MinVersion: 1}).Sign(a.keys["d0"])
	_, err = l.Sync(append(b, other))
	wantRule(t, err, ErrFork, "FR-4")
}

func TestReplayAccountError(t *testing.T) {
	a := newAcct(t, 95)
	l, err := ReplayAccount(ID{1}, a.entries)
	wantRule(t, err, ErrMalformed, "LV-1")
	if l.Len() != 0 {
		t.Fatal("len")
	}
}
