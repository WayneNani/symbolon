package main

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// peerForkWorld: alice (laptop a, phone p) and bob (b) are members of an org; bob pinned alice. The server shows
// the phone and bob a branch A on which the phone removes the recovery authority of codes[1]; then it serves the
// main branch B, on which the laptop removes codes[2] at the same position. Bob's pin of alice stops (03 FR-2).
func peerForkWorld(t *testing.T) (w *world, a, p, b *cli, codes []string, abandoned *logs.Entry, onA []*logs.Entry) {
	t.Helper()
	w = newWorld(t)
	a = w.cli()
	codes = a.initAccount("alice")
	b = w.cli()
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	b.must("", "contact", "add", "alice")
	p = pairWith(w, a, "alice")
	l := ownBranch(t, a)
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	p.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[1]).ID))
	b.must("", "contact", "add", "alice")
	onA = ownBranch(t, p).Entries()
	abandoned = onA[l.Len()]
	w.srv = snap
	a.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[2]).ID))
	return w, a, p, b, codes, abandoned, onA
}

// TestContactFork (03 FR-12, OI-189): bob's pin of alice stops at the fork; 'contact fork' shows it with the
// safety number and refuses to move the pin while the server's branch carries no resolution that holds against
// bob's pin; after alice resolved the fork, the pin moves only on bob's yes and alice validates again.
func TestContactFork(t *testing.T) {
	t.Parallel()
	_, a, _, b, codes, abandoned, onA := peerForkWorld(t)
	b.fail("diverges", "", "contact", "add", "alice")
	out := b.must("", "contact", "fork", "alice")
	for _, want := range []string{"the account log of alice forked at entry " + itoa(abandoned.Seq),
		"this device's pin:   remove-authority", "the server's branch: remove-authority",
		"resolution: none that holds", "safety number: ", "keeps the pin of alice stopped"} {
		if !strings.Contains(out, want) {
			t.Fatalf("contact fork lacks %q:\n%s", want, out)
		}
	}
	b.fail("does not resolve this fork", "y\n", "contact", "fork", "alice", "accept")

	resolveOn(t, a, abandoned.Ref(), codes[3], onA)
	b.fail("diverges", "", "contact", "add", "alice") // the pin never moves on its own
	out = b.must("", "contact", "fork", "alice", "show")
	for _, want := range []string{"resolution: entry", "signed by recovery authority", "Ask alice in person"} {
		if !strings.Contains(out, want) {
			t.Fatalf("contact fork lacks %q:\n%s", want, out)
		}
	}
	b.fail("cancelled", "n\n", "contact", "fork", "alice", "accept")
	out = b.must("y\n", "contact", "fork", "alice", "accept")
	if !strings.Contains(out, "Moved the pin of alice") {
		t.Fatalf("accept: %s", out)
	}
	b.must("", "contact", "add", "alice")
	out = b.must("", "contact", "fork", "alice")
	if !strings.Contains(out, "No fork") || !strings.Contains(out, "Earlier switch: abandoned entry "+itoa(abandoned.Seq)) {
		t.Fatalf("contact fork after the move: %s", out)
	}
	if out := b.must("", "fork"); strings.Contains(out, "Earlier switch") {
		t.Fatalf("the own fork lists the contact's switch: %s", out)
	}
	b.fail("no fork", "y\n", "contact", "fork", "alice", "accept")
	b.fail("invalid usage", "", "contact", "fork")
	b.fail("invalid usage", "", "contact", "fork", "alice", "bogus")
	b.fail("invalid usage", "", "contact", "fork", "alice", "accept", "now")
}

// TestContactForkWithoutCopy: a pin whose copy does not reach the fork cannot be compared; the CLI names the
// explicit re-pin. A changed genesis kid is a key change, explained as by 'contact add'.
func TestContactForkWithoutCopy(t *testing.T) {
	t.Parallel()
	_, _, _, b, _, _, _ := peerForkWorld(t)
	rewriteState(t, b, func(s *sync.ClientState) { s.Copies = nil })
	b.fail("verify --accept-change alice", "", "contact", "fork", "alice")
	b.fail("verify --accept-change alice", "y\n", "contact", "fork", "alice", "accept")
	rewriteState(t, b, func(s *sync.ClientState) {
		for i := range s.Peers {
			s.Peers[i].Account.Genesis[0] ^= 1
		}
	})
	r := b.fail("key", "", "contact", "fork", "alice")
	if !strings.Contains(r.err, "another key for alice") {
		t.Fatalf("key change: %s", r.err)
	}
	b.fail("not found", "", "contact", "fork", "nobody-here")
}
