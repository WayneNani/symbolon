package harness_test

// Combinations of states that other tests cover one at a time: role × vault × device × connection × owner × rotation ×
// operation, with the answer the spec gives for each. The rules below are the whole expectation; they are written from
// the spec and use nothing of the product but its error values. combinations_world_test.go builds the states and runs
// the operations. A run covers what tuples names, every pair of values among it; the nightly run covers every
// combination (SYMBOLON_COMBINATIONS=all, docs/ci.md). Random sequences of operations are not the subject here.

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// combination is one state of an account's device towards a vault, and what it tries.
type combination struct{ op, role, vault, device, link, owner, rotation string }

const (
	opRead    = "read"
	opWrite   = "write"
	opShare   = "share"   // grant another account read
	opRevoke  = "revoke"  // remove a principal
	opSetRole = "role"    // give a reader write
	opRotate  = "rotate"  // rotate the vault without removing anyone
	opExport  = "export"  // every item with its history
	opApprove = "approve" // grant the vault to a machine

	roleAdmin   = "admin"
	roleWrite   = "write"
	roleRead    = "read"
	roleRevoked = "revoked" // removed (it wrote before); its device was last online before that
	roleExpired = "expired" // a temporary grant of write whose until has passed

	vaultPersonal = "personal"
	vaultShared   = "shared"  // owned by another account
	vaultOrg      = "org"     // owned by an org of another account
	vaultMachine  = "machine" // the account's own, read by a machine

	deviceConfirmed   = "confirmed"
	deviceUnconfirmed = "unconfirmed" // joined with a recovery code, not confirmed yet
	deviceBehind      = "behind"      // another device rotated the account; this one learns of it now
	deviceStale       = "stale"       // the same, but the server withholds the new account key
	deviceForked      = "forked"      // the server shows another branch of the account log

	linkOnline  = "online"
	linkOffline = "offline" // the device runs on its validated copy
	linkBroken  = "broken"  // the connection ends in the middle of the operation

	ownerAccepted = "accepted"
	ownerUnknown  = "unknown" // the user did not accept the vault's owner

	rotationDone    = "done"
	rotationPending = "pending" // a removal (personal vault: a rotation of the account) lacks the vault's rotate
)

// factors are the values of each field of combination, in the order of values.
var factors = [][]string{
	{opRead, opWrite, opShare, opRevoke, opSetRole, opRotate, opExport, opApprove},
	{roleAdmin, roleWrite, roleRead, roleRevoked, roleExpired},
	{vaultPersonal, vaultShared, vaultOrg, vaultMachine},
	{deviceConfirmed, deviceUnconfirmed, deviceBehind, deviceStale, deviceForked},
	{linkOnline, linkOffline, linkBroken},
	{ownerAccepted, ownerUnknown},
	{rotationDone, rotationPending},
}

// fullTriples are the factors (indices of factors) whose combinations are covered completely in every run: what an
// account may do on which device, and in which vault.
var fullTriples = [][]int{{0, 1, 3}, {0, 1, 2}}

func (c combination) values() []string {
	return []string{c.op, c.role, c.vault, c.device, c.link, c.owner, c.rotation}
}

func (c combination) String() string { return strings.Join(c.values(), "/") }

// state is the combination without what is tried: the world it is tried in.
func (c combination) state() combination { c.op, c.link = "", ""; return c }

// writes reports whether the device may write at all, to whatever vault.
func (c combination) writes() bool {
	return (c.device == deviceConfirmed || c.device == deviceBehind) && c.link != linkOffline
}

// learnedRotation reports whether the device knew of a rotation of the account before it lost the connection.
func (c combination) learnedRotation() bool {
	return c.link != linkOffline || c.device != deviceBehind && c.device != deviceStale
}

// changes reports whether the operation changes the vault.
func (c combination) changes() bool { return c.op != opRead && c.op != opExport }

// administers reports whether the operation appends to the vault log.
func (c combination) administers() bool { return c.changes() && c.op != opWrite }

// own reports whether the vault belongs to the account itself.
func (c combination) own() bool { return c.vault == vaultPersonal || c.vault == vaultMachine }

// impossible lists the states that no client and no server can bring about, with the reason.
var impossible = []struct {
	why  string
	when func(c combination) bool
}{
	{"03 VL-2: a personal vault has no principal but its owner", func(c combination) bool {
		return c.vault == vaultPersonal && c.role != roleAdmin
	}},
	{"05 MA-6: a vault that a machine reads has no account but its owner, who is admin (03 VL-1, VL-4)",
		func(c combination) bool {
			return c.vault == vaultMachine && c.role != roleAdmin
		}},
	{"05 SH-11: the own account needs no acceptance", func(c combination) bool {
		return c.own() && c.owner == ownerUnknown
	}},
}

func possible(c combination) bool {
	return !slices.ContainsFunc(impossible, func(x struct {
		why  string
		when func(c combination) bool
	}) bool {
		return x.when(c)
	})
}

// errNotGranted is the answer of a client whose validated vault log gives the account no role (05 SH-6, SY-4).
var errNotGranted = errors.New("the vault log grants this account nothing")

// refusals are the reasons of the spec to refuse an operation. An operation is allowed if none applies; otherwise it
// fails with an error of a rule that applies (the spec does not order them).
var refusals = []struct {
	rule string
	when func(c combination) bool
	errs []error
}{
	{"07 UC-2: an unconfirmed device changes nothing",
		func(c combination) bool { return c.device == deviceUnconfirmed && c.changes() }, []error{logs.ErrUnconfirmed}},
	{"03 FR-4: a fork of the account log stops all writes",
		func(c combination) bool { return c.device == deviceForked && c.changes() }, []error{logs.ErrFork}},
	{"05 §6 step 7: a device without the account key of the current epoch refuses writes",
		func(c combination) bool { return c.device == deviceStale && c.changes() }, []error{account.ErrAKOutdated}},
	{"05 §6 step 5: the rotating device gave the vaults it administers a new key, which is sealed to the new identity",
		func(c combination) bool {
			return c.device == deviceStale && c.link != linkOffline && c.role == roleAdmin && c.changes()
		}, []error{sync.ErrNoKey}},
	{"07 CS-19: offline nothing is written",
		func(c combination) bool { return c.link == linkOffline && c.changes() }, []error{devicelayer.ErrOffline}},
	{"03 AN-1, 05 RB-6: after a rotation of the account the personal vault waits for its rotate, which only a " +
		"device that may write appends",
		func(c combination) bool {
			return c.vault == vaultPersonal && c.rotation == rotationPending && !c.writes() && c.learnedRotation()
		}, []error{logs.ErrAnchorPending, sync.ErrRotationPending}},
	{"05 SH-11: a vault is not used before its owner is accepted",
		func(c combination) bool { return c.owner == ownerUnknown }, []error{sync.ErrNotAccepted}},
	{"07 CS-18: the offline copy holds no vault that the device does not use",
		func(c combination) bool { return c.owner == ownerUnknown && c.link == linkOffline },
		[]error{devicelayer.ErrOffline}},
	{"15 TG-5: from until on the grantee's client neither reads nor writes",
		func(c combination) bool { return c.role == roleExpired }, []error{sync.ErrGrantExpired}},
	{"05 RV-1: after a removal the server drops the account's membership and serves it nothing",
		func(c combination) bool {
			return c.role == roleRevoked && c.link != linkOffline && c.rotation == rotationDone
		}, []error{sync.ErrForbidden}},
	{"03 VL-4: a removal counts from its entry on, also while the server still serves the vault",
		func(c combination) bool {
			return c.role == roleRevoked && c.link != linkOffline && c.rotation == rotationPending
		}, []error{errNotGranted}},
	{"03 SR-4: only an admin appends to a vault log",
		func(c combination) bool { return c.role != roleAdmin && c.administers() }, []error{logs.ErrUnauthorised}},
	{"04 HD-3: only write and admin write heads",
		func(c combination) bool { return c.role == roleRead && c.op == opWrite },
		[]error{logs.ErrUnauthorised, sync.ErrForbidden}},
	{"03 VL-2: a personal vault is never granted",
		func(c combination) bool { return c.vault == vaultPersonal && c.administers() && c.op != opRotate },
		[]error{logs.ErrMalformed}},
	{"05 MA-6: a vault that a machine reads is not shared",
		func(c combination) bool { return c.vault == vaultMachine && c.op == opShare }, []error{sync.ErrMachines}},
	{"05 MA-6: a vault with other accounts is not granted to a machine",
		func(c combination) bool { return (c.vault == vaultShared || c.vault == vaultOrg) && c.op == opApprove },
		[]error{machine.ErrShared}},
	{"02 MK-3: a machine only reads",
		func(c combination) bool { return c.vault == vaultMachine && c.op == opSetRole }, []error{logs.ErrMalformed}},
}

// refused returns the rules that refuse the operation and their errors.
func refused(c combination) (rules []string, errs []error) {
	for _, r := range refusals {
		if r.when(c) {
			rules, errs = append(rules, r.rule), append(errs, r.errs...)
		}
	}
	return rules, errs
}

// combinations returns every possible combination, in a fixed order.
func combinations() []combination {
	var out []combination
	var add func(v []string)
	add = func(v []string) {
		if len(v) < len(factors) {
			for _, x := range factors[len(v)] {
				add(append(slices.Clone(v), x))
			}
			return
		}
		if c := (combination{v[0], v[1], v[2], v[3], v[4], v[5], v[6]}); possible(c) {
			out = append(out, c)
		}
	}
	add(nil)
	return out
}

// tuples returns what c contributes to a selection: its pairs of values and its full triples. A refusal can hide what
// else is wrong with a combination, so two more count: the pairs of an operation that is allowed (with the open
// rotation also triples with its role and its connection), and a rule that alone refuses an operation.
func tuples(c combination) []string {
	v := c.values()
	join := func(kind string, at ...int) string {
		for _, i := range at {
			kind += fmt.Sprintf(" %d=%s", i, v[i])
		}
		return kind
	}
	rules, _ := refused(c)
	var out []string
	for i := range v {
		for j := range i {
			out = append(out, join("", j, i))
			if len(rules) == 0 {
				out = append(out, join("allowed", j, i))
			}
		}
	}
	for _, t := range fullTriples {
		out = append(out, join("", t...))
	}
	switch len(rules) {
	case 0:
		out = append(out, join("allowed", 0, 1, 6), join("allowed", 0, 4, 6))
	case 1:
		out = append(out, join(rules[0], 0))
	}
	return out
}

// cover selects combinations until every tuple of all occurs: each time the one that adds most, of
// equals one of a state in use (its world exists already), else the first.
func cover(all []combination) []combination {
	ids := map[string]int{} // the tuples, numbered
	sets := make([][]int, len(all))
	for i, c := range all {
		for _, s := range tuples(c) {
			if _, ok := ids[s]; !ok {
				ids[s] = len(ids)
			}
			sets[i] = append(sets[i], ids[s])
		}
	}
	var out []combination
	covered := make([]bool, len(ids))
	used := map[combination]bool{}
	for left := len(ids); left > 0; {
		best, most := 0, 0
		for i, set := range sets {
			n := 0
			for _, id := range set {
				if !covered[id] {
					n++
				}
			}
			if n > most || n == most && !used[all[best].state()] && used[all[i].state()] {
				best, most = i, n
			}
		}
		out = append(out, all[best])
		used[all[best].state()] = true
		for _, id := range sets[best] {
			covered[id] = true
		}
		left -= most
	}
	return out
}

// TestCombinationsCover checks the selection without using tuples: every pair of values of two factors occurs, unless
// it is one of those that the exclusions rule out, and so does every triple of fullTriples.
func TestCombinationsCover(t *testing.T) {
	has := func(rows []combination, at []int, want []string) bool {
		return slices.ContainsFunc(rows, func(c combination) bool {
			v := c.values()
			for i, f := range at {
				if v[f] != want[i] {
					return false
				}
			}
			return true
		})
	}
	all := combinations()
	rows := cover(all)
	if !slices.Equal(rows, cover(all)) {
		t.Fatal("the selection is not deterministic")
	}
	var missing []string
	for i := range factors {
		for j := range i {
			for _, a := range factors[j] {
				for _, b := range factors[i] {
					if !has(rows, []int{j, i}, []string{a, b}) {
						missing = append(missing, a+"+"+b)
					}
				}
			}
		}
	}
	want := []string{"write+personal", "write+machine", "read+personal", "read+machine", "revoked+personal",
		"revoked+machine", "expired+personal", "expired+machine", // only the owner
		"personal+unknown", "machine+unknown"} // the own account
	slices.Sort(want)
	slices.Sort(missing)
	if !slices.Equal(missing, want) {
		t.Fatalf("pairs that do not occur: %v, want %v", missing, want)
	}
	for _, at := range fullTriples {
		for _, a := range factors[at[0]] {
			for _, b := range factors[at[1]] {
				for _, c := range factors[at[2]] {
					want := []string{a, b, c}
					if !has(rows, at, want) && has(all, at, want) {
						t.Errorf("%v does not occur", want)
					}
				}
			}
		}
	}
	states := map[combination]bool{}
	for _, c := range rows {
		states[c.state()] = true
	}
	t.Logf("%d of %d combinations in %d states", len(rows), len(all), len(states))
}

// TestCombinations runs the selected combinations and compares each with refusals. Those of one state share its world.
func TestCombinations(t *testing.T) {
	rows := combinations()
	if os.Getenv("SYMBOLON_COMBINATIONS") != "all" {
		rows = cover(rows)
	}
	base := newCombBase(t)
	var states []combination
	of := map[combination][]combination{}
	for _, c := range rows {
		s := c.state()
		if of[s] == nil {
			states = append(states, s)
		}
		of[s] = append(of[s], c)
	}
	for _, s := range states {
		t.Run(strings.Trim(s.String(), "/"), func(t *testing.T) {
			t.Parallel()
			w := base.world(t, s)
			for _, c := range of[s] {
				t.Run(c.op+","+c.link, func(t *testing.T) { w.try(t, c) })
			}
		})
	}
}
