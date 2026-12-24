package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestForkShowsHeads (04 HD-11, 03 AN-2; OI-308): before the user chooses the server's branch, the CLI shows the changes
// that become valid again although this device's branch had removed their author.
func TestForkShowsHeads(t *testing.T) {
	t.Parallel()
	_, a, p, _, c, _ := vaultForkWorld(t)
	c.must("", "item", "add", "--vault", "home", "--type", "note", "--title", "late") // carol, removed on alice's branch
	want := []string{"ruled out and that become valid again", "by carol"}
	hasAll(t, "show", a.must("", "vault", "fork", "home"), want...)
	hasAll(t, "resolve", a.fail("cancelled", "n\n", "vault", "fork", "home", "resolve").out, want...)
	a.must("y\n", "vault", "fork", "home", "resolve")
	out := p.must("y\n", "vault", "fork", "home", "accept")
	if !strings.Contains(out, "forked at entry") {
		t.Fatalf("accept: %s", out)
	}
}

// TestForkAsked: the core may ask again within one operation; the second question shows everything and says why. Possible
// forgeries of an own removed device and an incomplete list are named.
func TestForkAsked(t *testing.T) {
	t.Parallel()
	w, a, _, _, _, _ := vaultForkWorld(t)
	x, err := openOwn(t.Context(), a.env("", &bytes.Buffer{}, &bytes.Buffer{})) // as 'vault fork': no sync of the vaults
	noErr(t, err)
	defer x.e.unlock()
	v, err := x.forkLogID(t.Context(), logs.KindVault, "home")
	noErr(t, err)
	f, err := x.eng.LogForkOf(t.Context(), v)
	noErr(t, err)
	out := &bytes.Buffer{}
	x.e = a.env("y\nn\n", out, &bytes.Buffer{})
	ask := x.forkAsked("home", "Sure? ", func(sync.LogFork) {})
	if !ask(f) {
		t.Fatal("yes is no")
	}
	if s := out.String(); strings.Contains(s, "Something was added") || strings.Contains(s, "forged") ||
		strings.Contains(s, "do not pass the check") {
		t.Fatalf("first question: %s", s)
	}
	out.Reset()
	f.Stale = []logs.LogRef{{Seq: 7, Hash: logs.Hash{0xab}}}
	f.StaleHeads = []sync.ForkHead{{Account: w.handles["alice"], Seq: 9, Hash: logs.Hash{0xcd}}}
	f.HeadsErr = items.ErrIntegrity
	if ask(f) {
		t.Fatal("no is yes")
	}
	hasAll(t, "second question", out.String(), "Something was added", "forked at entry", "entry 7 (ab000000)",
		"change 9 (cd000000)", "may have forged them", "Changes may be missing")
}

// TestReleaseAskedAgain (03 AN-4): what is added while the user decides is shown again and needs an answer of its own.
func TestReleaseAskedAgain(t *testing.T) {
	t.Parallel()
	errb := &bytes.Buffer{}
	x := &device{e: &env{stdin: strings.NewReader("y\ny\nn\n"), stderr: errb}}
	n := 0
	err := x.untilShown("team", func(ask func(string) bool) error {
		n++
		if !ask("Sure? ") {
			return sync.ErrDeclined
		}
		return sync.ErrConflict
	})
	if !errors.Is(err, sync.ErrDeclined) || n != 3 || strings.Count(errb.String(), "Nothing was released") != 2 {
		t.Fatalf("%v after %d rounds: %s", err, n, errb)
	}
}

// TestReleaseNotShown: a server that never serves the same state twice keeps the release from its question. The command
// ends by itself; a question in between starts the count again.
func TestReleaseNotShown(t *testing.T) {
	t.Parallel()
	errb := &bytes.Buffer{}
	x := &device{e: &env{stdin: strings.NewReader("y\n"), stderr: errb}}
	n := 0
	err := x.untilShown("team", func(ask func(string) bool) error {
		if n++; n == maxUnasked {
			ask("Sure? ")
		}
		return sync.ErrConflict
	})
	if err == nil || n != 2*maxUnasked || !strings.Contains(describe(err), "Nothing was released: run the command again") {
		t.Fatalf("%v after %d rounds", err, n)
	}
	if strings.Count(errb.String(), "while you decided") != 1 {
		t.Fatalf("notices: %s", errb)
	}
}

// TestRemovalShowsWaiting (05 RV-9): before a removal the CLI shows the changes of the account that wait for its anchor and
// that the removal makes usable. It asks only then.
func TestRemovalShowsWaiting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob")
	a, b := cs[0], cs[1]
	a.must("", "vault", "create", "--shared", "team")
	a.must("", "share", "team", "--with", "bob", "--role", "write")
	id := a.vaultID("team")
	b.must("", "item", "add", "--vault", "team", "--type", "note", "--title", "eigen")
	x := openDeviceForTest(t, b)
	out, err := x.d.Rotate(logs.ReasonScheduled, x.eng.VaultLog(x.personal()))
	noErr(t, err)
	noErr(t, x.publish(t.Context(), out)) // without the re-anchoring
	r := a.fail("cancelled", "n\n", "unshare", id.String()[:12], "--with", "bob")
	hasAll(t, "waiting", r.out, "the removal accepts them", "by bob")
	hasAll(t, "removed", a.must("y\n", "unshare", id.String()[:12], "--with", "bob"), "Removed bob")
}
