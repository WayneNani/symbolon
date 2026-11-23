package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGit is an in-memory `git config` (scope and key → value); fail names a key whose get or set fails.
type fakeGit struct {
	cfg     map[string]string
	failGet string
	failSet string
	execErr bool
	setErr  bool
	calls   []string
}

func (g *fakeGit) exec(_ context.Context, e *env, name string, args, _ []string) (int, error) {
	g.calls = append(g.calls, name+" "+strings.Join(args, " "))
	if g.execErr {
		return 127, errors.New("exec: \"git\": executable file not found")
	}
	scope := args[1]
	if args[2] == "--get" {
		if args[3] == g.failGet {
			return 128, nil
		}
		v, ok := g.cfg[scope+" "+args[3]]
		if !ok {
			return 1, nil
		}
		fmt.Fprintln(e.stdout, v)
		return 0, nil
	}
	if args[2] == g.failSet {
		return 255, nil
	}
	if g.setErr {
		return 127, errors.New("exec: git vanished")
	}
	g.cfg[scope+" "+args[2]] = args[3]
	return 0, nil
}

// runGitSetup runs a command of c with the fake git and XDG_CONFIG_HOME.
func runGitSetup(c *cli, g *fakeGit, cfgHome, stdin string, args ...string) result {
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := c.env(stdin, out, errb)
	base := e.getenv
	e.getenv = func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return cfgHome
		}
		return base(k)
	}
	e.exec = g.exec
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

func TestSSHGitSetup(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	line := keyLine(t, a.must("", "ssh-key", "generate", "--title", "laptop", "--comment", "alice@example.org"))
	home := t.TempDir()
	g := &fakeGit{cfg: map[string]string{"--global user.email": "alice@example.org"}}
	r := runGitSetup(a, g, home, "", "ssh", "git-setup", "laptop")
	if r.code != 0 {
		t.Fatalf("git-setup: %d %s", r.code, r.err)
	}
	dir := filepath.Join(home, "symbolon", "ssh")
	allowed := filepath.Join(dir, "allowed_signers")
	if g.cfg["--global gpg.format"] != "ssh" || g.cfg["--global gpg.ssh.allowedSignersFile"] != allowed ||
		!strings.HasPrefix(g.cfg["--global user.signingKey"], dir) {
		t.Fatalf("config %v", g.cfg)
	}
	pub, _ := os.ReadFile(g.cfg["--global user.signingKey"])
	as, _ := os.ReadFile(allowed)
	if string(pub) != line+"\n" || string(as) != `alice@example.org namespaces="git" `+line+"\n" {
		t.Fatalf("files %q %q", pub, as)
	}
	if !strings.Contains(r.out, "gpg.format = ssh\n") || !strings.Contains(r.out, "while 'symbolon ssh-agent' runs") {
		t.Fatalf("output %q", r.out)
	}
	// The key is now loaded on this device with the namespace git.
	x := openTestDevice(t, a)
	s, err := x.settings()
	noErr(t, err)
	if len(s.Keys) != 1 || s.Keys[0].Namespaces[0] != "git" {
		t.Fatalf("settings %+v", s.Keys)
	}
	// Again: nothing to overwrite, nothing added twice.
	r = runGitSetup(a, g, home, "", "ssh", "git-setup", "laptop")
	if r.code != 0 || !strings.Contains(r.out, "(unchanged)") {
		t.Fatalf("again: %d %q", r.code, r.out)
	}
	if as2, _ := os.ReadFile(allowed); !bytes.Equal(as, as2) {
		t.Fatal("allowed signers changed")
	}
	s, _ = x.settings()
	if len(s.Keys) != 1 || len(s.Keys[0].Namespaces) != 1 {
		t.Fatalf("settings after the second run %+v", s.Keys)
	}

	// Existing different settings are overwritten only after a confirmation (or --yes); --repo uses --local.
	g.cfg["--global gpg.format"] = "openpgp"
	r = runGitSetup(a, g, home, "n\n", "ssh", "git-setup", "laptop")
	if r.code == 0 || !strings.Contains(r.out, "(now openpgp)") || g.cfg["--global gpg.format"] != "openpgp" {
		t.Fatalf("refused overwrite: %d %q", r.code, r.out)
	}
	if r = runGitSetup(a, g, home, "y\n", "ssh", "git-setup", "laptop"); r.code != 0 || g.cfg["--global gpg.format"] != "ssh" {
		t.Fatalf("confirmed overwrite: %d %s", r.code, r.err)
	}
	g.cfg["--global gpg.format"] = "x509"
	if r = runGitSetup(a, g, home, "", "ssh", "git-setup", "laptop", "--yes"); r.code != 0 {
		t.Fatalf("--yes: %s", r.err)
	}
	g.cfg["--local user.email"] = "alice@example.org"
	if r = runGitSetup(a, g, home, "", "ssh", "git-setup", "laptop", "--repo"); r.code != 0 || g.cfg["--local gpg.format"] != "ssh" {
		t.Fatalf("--repo: %s", r.err)
	}

	// Failures.
	a.must("", "ssh-key", "generate", "--title", "other")
	for name, c := range map[string]struct {
		g    *fakeGit
		home string
		args []string
		want string
	}{
		"no email":     {&fakeGit{cfg: map[string]string{}}, home, nil, "no user.email"},
		"get fails":    {&fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}, failGet: "gpg.format"}, home, nil, "exit status 128"},
		"email fails":  {&fakeGit{cfg: map[string]string{}, failGet: "user.email"}, home, nil, "exit status 128"},
		"set fails":    {&fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}, failSet: "user.signingKey"}, home, nil, "exit status 255"},
		"no git":       {&fakeGit{cfg: map[string]string{}, execErr: true}, home, nil, "executable file not found"},
		"no git (set)": {&fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}, setErr: true}, home, nil, "git vanished"},
		"no home":      {&fakeGit{cfg: map[string]string{}}, "", nil, "neither XDG_CONFIG_HOME nor HOME"},
		"not a key":    {&fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}}, home, []string{"nope"}, "no item"},
		"dir is file":  {&fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}}, writeKey(t, "x", ""), nil, "not a directory"},
	} {
		args := c.args
		if args == nil {
			args = []string{"other"}
		}
		r := runGitSetup(a, c.g, c.home, "", append([]string{"ssh", "git-setup"}, args...)...)
		if r.code == 0 || !strings.Contains(r.err, c.want) {
			t.Errorf("%s: %d %q", name, r.code, r.err)
		}
	}
	a.fail("invalid usage", "", "ssh")
	a.fail("invalid usage", "", "ssh", "bogus")
	a.fail("invalid usage", "", "ssh", "git-setup", "--bogus")
	a.must("", "item", "add", "--type", "note", "--title", "a note")
	if r := runGitSetup(a, g, home, "", "ssh", "git-setup", "a note"); r.code == 0 || !strings.Contains(r.err, "not a loadable") {
		t.Fatalf("note: %q", r.err)
	}

	// Without XDG_CONFIG_HOME the files go to ~/.config; without HOME there is nowhere to write.
	if d, err := gitConfigDir(&env{getenv: func(k string) string { return map[string]string{"HOME": "/home/a"}[k] }}); err != nil ||
		d != "/home/a/.config/symbolon/ssh" {
		t.Fatalf("config dir %q %v", d, err)
	}
	if _, err := gitConfigDir(&env{getenv: func(string) string { return "" }}); err == nil {
		t.Fatal("config dir without HOME")
	}
	// Symlinks at the file paths are refused.
	link := t.TempDir()
	noErr(t, os.MkdirAll(filepath.Join(link, "symbolon", "ssh"), 0o700))
	noErr(t, os.Symlink("/etc/passwd", filepath.Join(link, "symbolon", "ssh", "allowed_signers")))
	g = &fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}}
	if r := runGitSetup(a, g, link, "", "ssh", "git-setup", "other"); r.code == 0 || !strings.Contains(r.err, "symlink") {
		t.Fatalf("symlink: %q", r.err)
	}
	// A symlink at the key file, an allowed signers file that cannot be read.
	id := strings.Fields(a.must("", "ssh-key", "list"))[0]
	for _, l := range strings.Split(a.must("", "ssh-key", "list"), "\n") {
		if strings.Contains(l, " other ") {
			id = strings.Fields(l)[0]
		}
	}
	pl := t.TempDir()
	noErr(t, os.MkdirAll(filepath.Join(pl, "symbolon", "ssh"), 0o700))
	noErr(t, os.Symlink("/etc/passwd", filepath.Join(pl, "symbolon", "ssh", id+".pub")))
	if r := runGitSetup(a, g, pl, "", "ssh", "git-setup", "other"); r.code == 0 || !strings.Contains(r.err, "symlink") {
		t.Fatalf("symlink at the key file: %q", r.err)
	}
	if os.Getuid() != 0 { // root reads any file
		ul := t.TempDir()
		noErr(t, os.MkdirAll(filepath.Join(ul, "symbolon", "ssh"), 0o700))
		noErr(t, os.WriteFile(filepath.Join(ul, "symbolon", "ssh", "allowed_signers"), nil, 0o000))
		if r := runGitSetup(a, g, ul, "", "ssh", "git-setup", "other"); r.code == 0 || !strings.Contains(r.err, "permission denied") {
			t.Fatalf("unreadable allowed signers: %q", r.err)
		}
	}
	// A tampered settings file stops before Git is changed.
	noErr(t, os.WriteFile(filepath.Join(a.home, fileSSHAgent), []byte{0xa0}, 0o600))
	g = &fakeGit{cfg: map[string]string{"--global user.email": "a@example.org"}}
	if r := runGitSetup(a, g, t.TempDir(), "", "ssh", "git-setup", "other"); r.code == 0 || len(g.cfg) != 1 {
		t.Fatalf("tampered settings: %d %v", r.code, g.cfg)
	}
}
