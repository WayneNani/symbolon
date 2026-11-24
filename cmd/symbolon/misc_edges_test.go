package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGitSetupUnwritable (09 SA-22): when the public key file cannot be written, git-setup fails before it changes
// the git configuration.
func TestGitSetupUnwritable(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "laptop", "--comment", "alice@example.org")
	home := t.TempDir()
	dir := filepath.Join(home, "symbolon", "ssh")
	noErr(t, os.MkdirAll(dir, 0o700))
	noErr(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe"); err == nil { // a user that ignores modes (root) cannot test this
		_ = f.Close()
		t.Skip("the directory stays writable")
	}
	g := &fakeGit{cfg: map[string]string{"--global user.email": "alice@example.org"}}
	r := runGitSetup(a, g, home, "", "ssh", "git-setup", "laptop")
	if r.code == 0 || !strings.Contains(r.err, "permission denied") {
		t.Fatalf("git-setup into a read-only directory: %+v", r)
	}
	if len(g.cfg) != 1 {
		t.Fatalf("git config changed: %v", g.cfg)
	}
}

// TestShareLinkStdinFails: a text share link whose stdin cannot be read is not created.
func TestShareLinkStdinFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := a.env("", out, errb)
	broken := errors.New("input/output error")
	e.stdin = iotestErr{broken}
	if code := run(context.Background(), []string{"share-link", "create", "--text"}, e); code == 0 ||
		!strings.Contains(errb.String(), "input/output error") || out.Len() != 0 {
		t.Fatalf("share-link create with a failing stdin: %d %q %q", code, out, errb)
	}
	hasAll(t, "no link", a.must("", "share-link", "list"), "No share links.")
}

// TestEmailLinkFaults (spec/18 MC-16): a transport failure of the upload of a link with email is reported as what it
// is, not as a server without email confirmation; no link is created.
func TestEmailLinkFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("s3cret pw\n", "item", "add", "--title", "Router", "--username", "admin", "--password")
	for _, args := range [][]string{
		{"share-link", "create", "Router", "--email", "jo@example.net"},
		{"request-link", "create", "--purpose", "key", "--email", "jo@example.net"},
	} {
		ref := base.fork(t)
		ref.of(a).must("", args...)
		w := base.fork(t)
		w.failAt = ref.calls // the upload is the last call
		r := w.of(a).run("", args...)
		w.failAt = 0
		if r.code == 0 || !strings.Contains(r.err, errInjected.Error()) ||
			strings.Contains(r.err, "does not offer email confirmation") || r.out != "" {
			t.Fatalf("%v with a failing upload: %+v", args, r)
		}
		hasAll(t, "no links", w.of(a).must("", args[0], "list"), "No ")
	}
}

// TestPlural: the counts in messages (dropped entries after a fork switch) use the singular only for one.
func TestPlural(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]string{0: "0 entries", 1: "1 entry", 2: "2 entries"} {
		if got := plural(n, "entry", "entries"); got != want {
			t.Fatalf("plural(%d) = %q, want %q", n, got, want)
		}
	}
}

// TestRecoveryReadFaults (05 §4 step 9, PN-4, OI-83): every failing read of the personal vault while a device that
// joined by recovery pins the orgs of its directory, or syncs them before completing the recovery, ends with a
// message; the device then still completes the recovery and reads the shared vault.
func TestRecoveryReadFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a, r := base.cli(), base.cli()
	codes := a.initAccount("alice")
	a.must("", "org", "create", "team")
	// a shared vault, not one of the org: an interrupted rotation breaks org vaults (TestRotationOrgVaultBug)
	a.must("", "vault", "create", "--shared", "ops")
	a.must("hunter2\n", "item", "add", "--vault", "ops", "--title", "db", "--password")
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	freshSweep(t, faultRead, base, func(w *world) result { return w.of(r).run("", "vault", "list") })
	freshSweep(t, faultRead, base, func(w *world) result {
		res := w.of(r).run("I recognise this history\n", "confirm", "--history")
		if res.code != 0 {
			w.quiet(func() {
				w.of(r).must("I recognise this history\n", "confirm", "--history")
				hasAll(w.t, "after the recovery", w.of(r).must("", "status"), "joined by recovery, confirmed")
				hasAll(w.t, "shared vault", w.of(r).must("", "item", "list", "--vault", "ops"), "db")
			})
		}
		return res
	})
}
