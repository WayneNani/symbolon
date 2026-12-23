package versions

import (
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The data directories of a state. Every secret in them exists only for these tests.
const (
	homeAlice   = "alice"   // CLI: owner of everything below
	homeApp     = "app"     // the app's backend, a paired device of alice
	homeBob     = "bob"     // CLI: member of alice's org, writes in her shared vault; a rotation (devices rm) broke off
	homeMachine = "machine" // a machine of alice that reads the vault prod
)

var (
	recoveryRE   = regexp.MustCompile(`(?m)^\s*1[.:)]?\s+([0-9A-Z]{4,}(?:-[0-9A-Z]+)+)`)
	invitationRE = regexp.MustCompile(`symbolon-org:[a-z2-7]+`)
	safetyRE     = regexp.MustCompile(`safety number: ([0-9 ]+)`)
)

// first returns the first group of re in s.
func first(t *testing.T, re *regexp.Regexp, s string) string {
	t.Helper()
	m := re.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no %s in %s", re, s)
	}
	return strings.TrimSpace(m[len(m)-1])
}

// field returns the value of a "Key: value" line.
func field(t *testing.T, out, key string) string {
	t.Helper()
	return first(t, regexp.MustCompile(`(?m)^\s*`+regexp.QuoteMeta(key)+`:?\s+(.*)$`), out)
}

// signUp creates an account with the CLI of c at a server of srv.
func (c *client) signUp(srv programs, handle string) {
	t := c.w.t
	t.Helper()
	invite := strings.Fields(c.w.admin(srv, "invite")) // the token is the last word
	if r := c.init(invite[len(invite)-1], handle); r.code != 0 {
		t.Fatal(r)
	}
}

// init runs symbolon init and types one of the recovery codes back.
func (c *client) init(invite, handle string) result {
	c.w.t.Helper()
	p := c.start("init", "--server", origin, "--handle", handle, "--name", "laptop")
	p.say(invite)
	p.say(p.expect(recoveryRE.String()))
	return p.wait()
}

// pair pairs a new device: join is the new device's program, codeRE finds the code it shows.
func (c *client) pair(join func() *proc, codeRE string) result {
	t := c.w.t
	t.Helper()
	accept := c.start("pair", "--accept")
	accept.expectAny("(?i)code")
	j := join()
	accept.say(j.expect(codeRE))
	accept.say("y")
	if r := accept.wait(); r.code != 0 {
		t.Fatal(r)
	}
	r := j.wait()
	if r.code != 0 {
		t.Fatal(r)
	}
	return r
}

// pairCLI pairs a CLI device in dir.
func (c *client) pairCLI(p programs, dir, handle, name string) *client {
	c.w.t.Helper()
	n := c.w.client(p, dir)
	c.pair(func() *proc { return n.start("pair", "--server", origin, "--account", handle, "--name", name) },
		`Pairing code:?\s+(\S+)`)
	return n
}

// pairApp pairs the app's backend in dir.
func (c *client) pairApp(p programs, dir, handle, name string) *client {
	c.w.t.Helper()
	n := c.w.client(p, dir)
	c.pair(func() *proc { return n.startApp("pair", origin, handle, name) }, `(?m)^([0-9A-Z-]+)$`)
	return n
}

// addMachine sets up a machine in dir that reads the vault of c. Up to 05 MA-7 (machine windows) the machine asks
// first and the user approves then; since then the user opens the window first.
func (c *client) addMachine(p programs, dir, handle, vault string) *client {
	t := c.w.t
	t.Helper()
	m := c.w.client(p, dir)
	initArgs := []string{"machine", "init", "--server", origin, "--account", handle, "--trust",
		field(t, c.must("", "status"), "Account fingerprint"), "--name", "runner"}
	const printRE = `Machine fingerprint:?\s+(\S.*)`
	approve := c.start("machine", "approve", "--vault", vault)
	var join *proc
	if approve.await("Waiting for the machine") != nil {
		join = m.start(initArgs...)
	} else {
		join = m.start(initArgs...)
		join.expect(printRE)
		approve = c.start("machine", "approve", "--vault", vault)
	}
	approve.say(strings.TrimSpace(join.expect(printRE)))
	if r := approve.wait(); r.code != 0 {
		t.Fatal(r)
	}
	if r := join.wait(); r.code != 0 {
		t.Fatal(r)
	}
	m.must("", "machine", "accept", "--name", vault)
	return m
}

// expectAny waits for output on stdout or stderr.
func (p *proc) expectAny(re string) {
	p.t.Helper()
	r := regexp.MustCompile(re)
	for !r.MatchString(p.out.String() + p.err.String()) {
		select {
		case <-p.done:
			p.t.Fatalf("%s: no %q\nstdout: %s\nstderr: %s", p.what, re, &p.out, &p.err)
		default:
		}
	}
}

// populate lets the clients of p write a world on a server of srv: its database and the directories below dir.
// Everything a client stores appears in it: items with several revisions, an attachment, the trash, secrets vaults, an
// org with a shared vault, verified contacts, a machine, a paired app and a rotation that broke off. A small world has
// no bob and no org.
func populate(w *world, srv, p programs, dir string, small bool) {
	t := w.t
	t.Helper()
	home := func(name string) string { return filepath.Join(dir, name) }
	alice, bob := w.client(p, home(homeAlice)), w.client(p, home(homeBob))
	alice.signUp(srv, "alice")

	alice.must("old-password\n", "item", "add", "--type", "login", "--title", "mail", "--username", "alice@example.org",
		"--url", "https://mail.example.org", "--password")
	alice.must("mail-password\n", "item", "edit", "mail", "--password")
	alice.must("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n", "item", "edit", "mail", "--totp")
	alice.must("line one\nline two\n", "item", "add", "--type", "note", "--title", "diary", "--notes")
	file := filepath.Join(t.TempDir(), "scan.txt")
	ok(t, os.WriteFile(file, []byte("attached\n"), 0o600))
	alice.must("", "item", "attach", "diary", file)
	alice.must("gone\n", "item", "add", "--type", "login", "--title", "trashed", "--password")
	alice.must("", "item", "rm", "trashed", "--yes")
	alice.must("", "vault", "create", "prod")
	alice.must("api-secret\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "API", "--key")

	app := alice.pairApp(p, home(homeApp), "alice", "desktop")
	app.app("add", "from-app", "app-password")
	m := alice.addMachine(p, home(homeMachine), "alice", "prod")
	m.must("", "read", "symbolon://prod/API")
	if small {
		return
	}

	bob.signUp(srv, "bob")
	alice.must("", "org", "create", "family")
	bob.must("", "org", "join", "--name", "family", invitationRE.FindString(alice.must("", "org", "invite", "family")))
	alice.must("y\n", "org", "admit", "family")
	alice.must("", "contact", "verify", "bob", first(t, safetyRE, alice.must("", "contact", "add", "bob")))
	bob.must("", "contact", "verify", "alice", first(t, safetyRE, bob.must("", "contact", "add", "alice")))
	alice.must("", "vault", "create", "--shared", "home")
	alice.must("wifi-password\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	alice.must("", "share", "home", "--with", "bob", "--role", "write")
	bob.accept()
	bob.must("tv-password\n", "item", "add", "--vault", "home", "--type", "login", "--title", "tv", "--password")
	bob.must("bob-password\n", "item", "add", "--type", "login", "--title", "bank", "--password")

	app.app("read") // the marks and the offline copy of what the others wrote
	alice.must("", "status")

	lost := bob.pairCLI(p, filepath.Join(t.TempDir(), "lost"), "bob", "lost phone")
	id := strings.Fields(field(t, lost.must("", "status"), "This device"))[0]
	appends := 0
	w.front.watch(func(_ int, rw http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/AppendVaultLogEntry") {
			appends++
		}
		if appends > 0 { // the rotation of the account is at the server, that of the vaults is not
			rw.WriteHeader(http.StatusServiceUnavailable)
		}
		return appends > 0
	})
	if r := bob.run("y\n", "devices", "rm", id); r.code == 0 {
		t.Fatalf("the removal did not break off: %v", r)
	}
	w.front.watch(nil)
	if _, err := os.Stat(filepath.Join(bob.dir, "journal")); err != nil {
		t.Fatal(err)
	}
}

// accept accepts the owners of the shared vaults that wait (05 SH-11); a state before that rule needs nothing.
func (c *client) accept() {
	c.w.t.Helper()
	out := c.must("", "vault", "list")
	if m := regexp.MustCompile(`vault accept ([0-9a-f]+)`).FindStringSubmatch(out); m != nil {
		c.must("y\n", "vault", "accept", m[1])
	}
}

// secret reads a password as the CLI prints it.
func (c *client) secret(title string, vault ...string) string {
	c.w.t.Helper()
	args := []string{"item", "get"}
	for _, v := range vault {
		args = append(args, "--vault", v)
	}
	return strings.TrimSpace(c.must("", append(args, title, "--field", "password", "--reveal")...))
}

// opens opens the directory name below dir with the programs of p, as its owner's next command does, and reads one
// secret of every vault in it.
func opens(w *world, p programs, dir, name string) {
	t := w.t
	t.Helper()
	c := w.client(p, filepath.Join(dir, name))
	switch name {
	case homeAlice:
		contains(t, c.must("", "status"), "confirmed", "Recovery codes:      8 active", "Vault prod")
		equal(t, c.secret("mail"), "mail-password")
	case homeApp:
		checkApp(t, c)
	case homeMachine:
		equal(t, c.must("", "read", "symbolon://prod/API"), "api-secret\n")
	case homeBob:
		contains(t, c.must("", "status"), "confirmed", "key epoch 1")
		if left, err := os.Stat(filepath.Join(c.dir, "journal")); err == nil && left.Size() > 0 {
			t.Fatal("bob's rotation is still open")
		}
		equal(t, c.secret("bank"), "bob-password")
		equal(t, c.secret("wifi", "home"), "wifi-password")
	}
}

// checkApp compares everything the app shows with what populate wrote; the vault home exists in a full world.
func checkApp(t *testing.T, c *client) {
	t.Helper()
	a := c.app("read")
	want := map[string][]string{
		"mail":     {"username=alice@example.org", "password=mail-password"},
		"diary":    {"notes=line one\nline two", "attachment=scan.txt"},
		"from-app": {"password=app-password"},
		"API":      {"api-key=api-secret"},
	}
	if slices.Contains(a.Vaults, "home") {
		want["wifi"], want["tv"] = []string{"password=wifi-password"}, []string{"password=tv-password"}
	}
	if !maps.EqualFunc(a.Items, want, slices.Equal) {
		t.Fatalf("the app shows %v, want %v", a.Items, want)
	}
}

// check opens every directory of a full world below dir with the programs of p and reads all of what populate wrote.
// It leaves bob's broken rotation completed (first, because the entries of the shared vault wait for its anchor).
func check(w *world, p programs, dir string) {
	w.t.Helper()
	opens(w, p, dir, homeBob)
	w.t.Run("check", func(t *testing.T) {
		each := func(name string, fn func(t *testing.T, c *client)) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w := w.fork(t)
				opens(w, p, dir, name)
				fn(t, w.client(p, filepath.Join(dir, name)))
			})
		}
		each(homeMachine, func(*testing.T, *client) {})
		each(homeApp, func(t *testing.T, c *client) {
			contains(t, strings.Join(c.app("read").Vaults, " "), "prod", "home")
		})
		each(homeBob, func(t *testing.T, c *client) {
			equal(t, c.secret("tv", "home"), "tv-password")
			contains(t, c.must("", "contact", "list"), "alice", "verified")
		})
		each(homeAlice, func(t *testing.T, c *client) {
			file := filepath.Join(t.TempDir(), "out")
			c.must("", "item", "download", "diary", "scan.txt", "--out", file)
			b, err := os.ReadFile(file)
			ok(t, err)
			equal(t, string(b), "attached\n")
			contains(t, c.must("", "item", "history", "mail"), "rev 0", "rev 1", "rev 2")
			c.must("", "trash", "list") // empty 30 days after the freeze
			contains(t, c.must("", "contact", "list"), "bob", "verified")
			contains(t, c.must("", "org", "members", "family"), "bob", "member", "owner")
		})
	})
	if w.t.Failed() {
		w.t.FailNow()
	}
}

// write changes what the directories hold with the programs of p and reads it on the other devices, opening every
// directory again. tag makes the values of several calls different.
func write(w *world, p programs, dir, tag string) {
	w.t.Helper()
	all := func(string) programs { return p }
	writeMixed(w, all, dir, tag)
	machineReads(w, all, dir, tag)
}

// machineReads changes a secret of the vault that the machine reads.
func machineReads(w *world, p func(name string) programs, dir, tag string) {
	w.t.Helper()
	w.client(p(homeAlice), filepath.Join(dir, homeAlice)).must("api "+tag+"\n", "item", "edit", "API", "--vault", "prod", "--key")
	equal(w.t, w.client(p(homeMachine), filepath.Join(dir, homeMachine)).must("", "read", "symbolon://prod/API"), "api "+tag+"\n")
}

// writeMixed is write with programs of its own for each directory, without the machine.
func writeMixed(w *world, p func(name string) programs, dir, tag string) {
	t := w.t
	t.Helper()
	home := func(name string) *client { return w.client(p(name), filepath.Join(dir, name)) }
	alice, app, bob := home(homeAlice), home(homeApp), home(homeBob)
	alice.must("changed "+tag+"\n", "item", "edit", "mail", "--password")
	alice.must(tag+"\n", "item", "add", "--type", "login", "--title", "new "+tag, "--password")
	app.app("edit", "from-app", "app "+tag)
	a := app.app("read")
	contains(t, strings.Join(a.Items["mail"], "\n"), "password=changed "+tag)
	contains(t, strings.Join(a.Items["new "+tag], "\n"), "password="+tag)
	equal(t, alice.secret("from-app"), "app "+tag)
	equal(t, alice.secret("mail"), "changed "+tag)
	bob.must("wifi "+tag+"\n", "item", "edit", "wifi", "--vault", "home", "--password")
	equal(t, alice.secret("wifi", "home"), "wifi "+tag)
	equal(t, bob.secret("wifi", "home"), "wifi "+tag)
	bob.must(tag+"\n", "item", "add", "--type", "login", "--title", "new "+tag, "--password")
	equal(t, bob.secret("new "+tag), tag)
}

func contains(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(got, s) {
			t.Fatalf("no %q in %s", s, got)
		}
	}
}

func equal(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// copyTree copies a data directory with the modes the clients use.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	ok(t, filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o700)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(filepath.Join(to, rel), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			return err
		}
		return out.Close()
	}))
}
