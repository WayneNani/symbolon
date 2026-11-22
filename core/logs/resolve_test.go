package logs

import "testing"

// Regression tests for the fork-resolution hole found by the phase-1 security review: a removed authority (a stolen
// device or a used recovery code) and the server could make an up-to-date client switch silently to a forged
// branch that re-activates the removed authority, removes the owner's device and installs an attacker identity.
// Sync never switches now (FR-4); Resolve, called only on the user's explicit decision, checks the candidate against
// the own branch (FR-5).

// TestResolveForkUndoesRemoval: the owner removed recovery code r1 and rotated; r1 and the server fork before the
// removal, add an attacker device, resolve the fork with r1 and remove the owner's device.
func TestResolveForkUndoesRemoval(t *testing.T) {
	a := newAcct(t, 900)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	fork := a.clone(20)
	a.remove("r1", "d0")
	a.rotate("d0")
	own := a.replay()
	fork.addAuthority("m", AuthorityDevice, "r1")
	fork.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[2].Ref()}, "r1")
	fork.remove("d0", "m")
	fork.rotate("m")
	wantRule(t, own.Sync(fork.entries), ErrFork, "FR-4")
	_, err := own.Resolve(fork.entries)
	wantRule(t, err, ErrFork, "FR-5")
	if _, ok := own.ActiveByKid(a.keys["r1"].Kid()); ok {
		t.Fatal("removed recovery authority re-activated")
	}
	if own.Head() != a.head() {
		t.Fatal("copy changed")
	}
}

// TestResolveForkRemovedDevice: the owner removed the stolen device d2 and rotated; d2 and the server fork before
// the removal, d2 adds a recovery authority of its own, which resolves the fork; d2 removes the owner's device.
func TestResolveForkRemovedDevice(t *testing.T) {
	a := newAcct(t, 920)
	a.addAuthority("d2", AuthorityDevice, "d0")
	fork := a.clone(20)
	a.remove("d2", "d0")
	a.rotate("d0")
	own := a.replay()
	fork.addAuthority("rk", AuthorityRecovery, "d2")
	fork.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}, "rk")
	fork.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[2].Ref()}, "rk")
	fork.remove("d0", "d2")
	fork.rotate("d2")
	wantRule(t, own.Sync(fork.entries), ErrFork, "FR-4")
	_, err := own.Resolve(fork.entries)
	wantRule(t, err, ErrFork, "FR-5")
	if _, ok := own.ActiveByKid(a.keys["d2"].Kid()); ok {
		t.Fatal("removed device re-activated")
	}
}

// TestResolveConditions: every condition of Resolve on its own (with the F3 cases of spec/formal/README.md: an honest
// resolution by an active recovery authority on a branch that keeps an authority removed in the own branch, and a
// tail after the resolve-fork signed by such an authority), and the honest resolution.
func TestResolveConditions(t *testing.T) {
	base := func(n int) (*acct, *acct) {
		a := newAcct(t, n)
		a.addAuthority("r1", AuthorityRecovery, "d0")
		a.addAuthority("d1", AuthorityDevice, "d0")
		b := a.clone(20)
		a.addAuthority("da", AuthorityDevice, "d1") // own branch at seq 3
		b.addAuthority("db", AuthorityDevice, "d0") // candidate at seq 3
		return a, b
	}
	for name, tc := range map[string]func() (*AccountLog, []*Entry){
		"no fork": func() (*AccountLog, []*Entry) {
			a, _ := base(940)
			l := a.replay()
			a.addAuthority("dx", AuthorityDevice, "d0")
			return l, a.entries
		},
		"malformed served log": func() (*AccountLog, []*Entry) {
			a, b := base(950)
			return a.replay(), b.entries[2:2]
		},
		"other genesis": func() (*AccountLog, []*Entry) {
			a, _ := base(960)
			return a.replay(), newAcct(t, 961).entries
		},
		"candidate invalid": func() (*AccountLog, []*Entry) {
			a, b := base(970)
			b.push(b.next(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}).Sign(b.keys["d0"]))
			return a.replay(), b.entries
		},
		"no resolution of the own entry": func() (*AccountLog, []*Entry) {
			a, b := base(980)
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 3, Hash: Hash{4}}}, "r1")
			return a.replay(), b.entries
		},
		"resolver re-added after the fork point": func() (*AccountLog, []*Entry) {
			a, b := base(990)
			a.remove("r1", "d0")
			a.rotate("d0")
			again := a.newAuthority("r1b", AuthorityRecovery)
			again.Bundle = KeyOf(a.keys["r1"].Bundle())
			a.add(TypeAddAuthority, AddAuthorityBody{Authority: again}, "d0")
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			return a.replay(), b.entries
		},
		"resolver key re-added as a device after the fork point": func() (*AccountLog, []*Entry) {
			a, b := base(995)
			a.remove("r1", "d0")
			a.rotate("d0")
			again := a.newAuthority("r1d", AuthorityDevice)
			again.Bundle = KeyOf(a.keys["r1"].Bundle())
			a.add(TypeAddAuthority, AddAuthorityBody{Authority: again}, "d0")
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			return a.replay(), b.entries
		},
		"entry by an authority removed in the own branch": func() (*AccountLog, []*Entry) {
			a, b := base(1000)
			a.remove("d1", "d0")
			a.rotate("d0")
			b.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{2}, Name: nameCT}, "d1")
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			return a.replay(), b.entries
		},
		"F3: tail signed by an authority removed in the own branch": func() (*AccountLog, []*Entry) {
			a, b := base(1003)
			a.remove("d1", "d0")
			a.rotate("d0")
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			b.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{3}, Name: nameCT}, "d1")
			return a.replay(), b.entries
		},
		"F3: removal in the own branch not carried over": func() (*AccountLog, []*Entry) {
			a, b := base(1006)
			a.remove("d1", "d0")
			a.rotate("d0")
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			b.remove("db", "r1")
			b.rotate("d0")
			return a.replay(), b.entries
		},
		"F3: removal not carried over, no rotate yet": func() (*AccountLog, []*Entry) {
			a, b := base(1007)
			a.remove("d1", "d0")
			a.rotate("d0")
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			return a.replay(), b.entries
		},
		"removal of an own authority by a newcomer": func() (*AccountLog, []*Entry) {
			a, b := base(1010)
			b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
			b.remove("d0", "db")
			b.rotate("db")
			return a.replay(), b.entries
		},
	} {
		l, served := tc()
		before := l.Head()
		_, err := l.Resolve(served)
		wantRule(t, err, ErrFork, "FR-5")
		if l.Head() != before {
			t.Fatalf("%s: copy changed", name)
		}
	}

	// Honest: the resolver removes the authority that signed the abandoned entry, a removal of a newcomer by a
	// newcomer is allowed, and a removal of an authority the own copy already removed as well.
	a, b := base(1020)
	a.remove("r1", "d0") // removed in the own branch only after the fork point, still active at f − 1 in both
	b.addAuthority("r2", AuthorityRecovery, "d0")
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r2")
	b.remove("d1", "d0")
	b.rotate("d0")
	l := a.replay()
	_, err := l.Resolve(b.entries)
	wantRule(t, err, ErrFork, "FR-5") // r2 is unknown to the own branch
	a, b = base(1030)
	a.remove("d1", "d0") // removed in the own branch after the fork point; the candidate removes it as well
	a.rotate("d0")
	b.addAuthority("dc", AuthorityDevice, "d0")
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
	b.remove("d1", "db")
	b.remove("dc", "db")
	b.rotate("d0")
	l = a.replay()
	res, err := l.Resolve(b.entries)
	ok0(t, err)
	if res.Abandoned != a.entries[3].Ref() || l.Head() != b.head() {
		t.Fatal("not switched")
	}
	if len(a.replay().RemovedKids()) != 1 || len(l.RemovedKids()) != 2 {
		t.Fatal("removed kids")
	}
	if _, ok := l.ForkPoint(b.entries); ok {
		t.Fatal("fork point after the switch")
	}

	// Honest, F3: the own branch's removal is carried over by the second removal after the resolve-fork, before the
	// rotate (the check starts at the first rotate after the resolve-fork, not earlier, not at a rotate of the common
	// prefix and not at a rotate of the candidate before the resolve-fork).
	a = newAcct(t, 1040)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	a.addAuthority("d1", AuthorityDevice, "d0")
	a.rotate("d0") // a rotate in the common prefix
	b = a.clone(20)
	a.addAuthority("da", AuthorityDevice, "d1")
	f := uint64(len(a.entries) - 1)
	a.remove("d1", "d0")
	a.rotate("d0")
	b.addAuthority("db", AuthorityDevice, "d0")
	b.rotate("d0") // a rotate on the candidate before the resolve-fork does not count
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[f].Ref()}, "r1")
	b.remove("db", "r1")
	b.remove("d1", "r1")
	b.rotate("d0")
	l = a.replay()
	_, err = l.Resolve(b.entries)
	ok0(t, err)
	if _, active := l.ActiveByKid(a.keys["d1"].Kid()); active {
		t.Fatal("removed authority active after the switch")
	}
}
