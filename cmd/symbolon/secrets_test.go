package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/machine"
)

func TestSecretsAndMachine(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.fail("exists", "", "vault", "create", "prod")
	a.fail("invalid usage", "", "vault", "create", "bad/name")
	a.fail("invalid usage", "", "vault", "create", "personal")
	a.must("s3cr3t\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "PAYMENT_API_KEY", "--key")
	a.must("pw\n", "item", "add", "--vault", "prod", "--type", "login", "--title", "db", "--username", "app",
		"--password")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "not-an-env-name", "--key")
	if out := a.must("", "vault", "list"); !strings.Contains(out, "prod") || !strings.Contains(out, "personal") {
		t.Fatalf("vault list: %s", out)
	}
	if out := a.must("", "item", "list"); strings.Contains(out, "prod") {
		t.Fatalf("directory record listed: %s", out)
	}
	a.fail("no vault named", "", "item", "list", "--vault", "staging")

	// read
	if out := a.must("", "read", "symbolon://prod/PAYMENT_API_KEY"); out != "s3cr3t\n" {
		t.Fatalf("read: %q", out)
	}
	if out := a.must("", "read", "-n", "symbolon://prod/db/username"); out != "app" {
		t.Fatalf("read field: %q", out)
	}
	a.fail("no field", "", "read", "symbolon://prod/db/nope")
	a.fail("no secret", "", "read", "symbolon://prod/nope")

	// run: secrets only in the child's environment, overriding the inherited value.
	a.must("", "run", "--env", "prod", "--", "printenv", "PAYMENT_API_KEY")
	c := w.execs[len(w.execs)-1]
	if c.name != "printenv" || !slices.Equal(c.args, []string{"PAYMENT_API_KEY"}) {
		t.Fatalf("exec: %+v", c)
	}
	if !slices.Contains(c.environ, "PAYMENT_API_KEY=s3cr3t") || slices.Contains(c.environ, "PAYMENT_API_KEY=outer") ||
		!slices.Contains(c.environ, "db=pw") || !slices.Contains(c.environ, "HOME=/home/test") {
		t.Fatalf("environment: %v", c.environ)
	}
	if r := a.run("", "run", "--env", "prod", "--", "fail"); r.code != 3 {
		t.Fatalf("exit code %d", r.code)
	}
	a.fail("invalid usage", "", "run", "--", "x")

	// inject
	dir := t.TempDir()
	tpl := filepath.Join(dir, "app.env.tpl")
	outFile := filepath.Join(dir, "app.env")
	noErr(t, os.WriteFile(tpl, []byte("KEY={{ symbolon://prod/PAYMENT_API_KEY }}\nUSER={{symbolon://prod/db/username}}\n"), 0o644))
	a.must("", "inject", "-i", tpl, "-o", outFile)
	b, err := os.ReadFile(outFile)
	noErr(t, err)
	if string(b) != "KEY=s3cr3t\nUSER=app\n" {
		t.Fatalf("inject: %q", b)
	}
	fi, err := os.Stat(outFile)
	noErr(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	a.must("", "inject", "-i", tpl, "-o", outFile) // overwrite a regular file
	if out := a.must("X={{ symbolon://prod/db/password }}", "inject", "-i", "-", "-o", "-"); out != "X=pw" {
		t.Fatalf("inject to stdout: %q", out)
	}
	link := filepath.Join(dir, "link")
	noErr(t, os.Symlink(filepath.Join(dir, "target"), link))
	a.fail("symlink", "", "inject", "-i", tpl, "-o", link)
	if _, err := os.Lstat(filepath.Join(dir, "target")); err == nil {
		t.Fatal("wrote through the symlink")
	}
	a.fail("non-regular", "", "inject", "-i", tpl, "-o", dir)
	a.fail("no secret", "{{ symbolon://prod/missing }}", "inject", "-i", "-", "-o", "-")
	a.fail("no such file", "", "inject", "-i", filepath.Join(dir, "missing"), "-o", "-")

	// Machine enrolment (05 §10).
	st := a.must("", "status")
	acct := strings.Fields(statusField(st, "Account"))[1]
	acct = strings.Trim(acct, "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	m.fail("not found", "", "machine", "init", "--server", origin, "--account", "xyz", "--trust", fp)
	m.fail("invalid usage", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp, "--ttl", "1ms")
	m.fail("invalid usage", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp, "--name", "a b")
	m.fail("invalid usage", "", "machine", "init", "--server", origin, "--account", acct, "--trust", "nope")
	// A wrong trust anchor: the admin approves, the machine refuses the owner's log and stores nothing.
	w.onSleep = func() bool {
		a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve",
			"--vault", "prod", "web-00")
		return false
	}
	m.fail("does not match the trust anchor", "", "machine", "init", "--server", origin, "--account", acct,
		"--trust", "0000-0000-0000-0000-0000-0000-0000", "--name", "web-00")
	// The admin types a wrong fingerprint first (refused), then approves with the right one while the machine waits.
	w.onSleep = func() bool {
		a.fail("invalid usage", "", "machine", "approve", "--vault", "personal")
		a.fail("does not match the trust anchor", "0000-0000-0000-0000-0000-0000-0000\n", "machine", "approve",
			"--vault", "prod", "web-01")
		mfp := lastCode(m.out.String(), "Machine fingerprint")
		out := a.must(strings.ToLower(mfp)+"\n", "machine", "approve", "--vault", "prod", "web-01")
		if !strings.Contains(out, "machine accept --name prod --vault") {
			t.Fatalf("approve: %s", out)
		}
		return false
	}
	out := m.must("", "machine", "init", "--server", origin, "--account", "alice", "--trust", fp, "--name", "web-01",
		"--ttl", "1d")
	if !strings.Contains(out, "Approved") || !strings.Contains(out, "machine accept --name") {
		t.Fatalf("machine init: %s", out)
	}
	m.fail("already holds", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	m.fail("no grant", "", "read", "symbolon://prod/PAYMENT_API_KEY")
	m.fail("invalid usage", "", "machine", "accept")
	m.fail("invalid usage", "", "machine", "accept", "--name", "prod", "--vault", "ffffffff")
	if out := m.must("", "machine", "accept", "--name", "prod"); !strings.Contains(out, "3 secrets") {
		t.Fatalf("accept: %s", out)
	}
	if out := a.must("", "vault", "list"); !strings.Contains(out, "machines:") {
		t.Fatalf("vault list without machine: %s", out)
	}
	if out := m.must("", "read", "symbolon://prod/PAYMENT_API_KEY"); out != "s3cr3t\n" {
		t.Fatalf("machine read: %q", out)
	}
	m.must("", "run", "--env", "prod", "--", "env")
	if c := w.execs[len(w.execs)-1]; !slices.Contains(c.environ, "PAYMENT_API_KEY=s3cr3t") {
		t.Fatal("machine run environment")
	}
	// The machine is read-only and the device can still write: a rotated secret is seen live.
	a.must("rotated\n", "item", "edit", "PAYMENT_API_KEY", "--vault", "prod", "--key")
	if out := m.must("", "read", "symbolon://prod/PAYMENT_API_KEY"); out != "rotated\n" {
		t.Fatalf("machine read after rotation: %q", out)
	}

	// Outage: cache within the TTL, fail closed after it (MS-3).
	w.down = true
	r := m.run("", "read", "symbolon://prod/PAYMENT_API_KEY")
	if r.code != 0 || r.out != "rotated\n" || !strings.Contains(r.err, "using secrets cached") {
		t.Fatalf("offline read: %+v", r)
	}
	if out := m.must("", "machine", "status"); !strings.Contains(out, "usable offline until") || !strings.Contains(out, "24h0m0s") {
		t.Fatalf("machine status: %s", out)
	}
	if out := m.must("", "status"); !strings.Contains(out, "Machine fingerprint") {
		t.Fatalf("status on a machine: %s", out)
	}
	w.clock += 24 * 3600
	r = m.fail("expired", "", "read", "symbolon://prod/PAYMENT_API_KEY")
	if r.out != "" {
		t.Fatalf("expired cache printed %q", r.out)
	}
	w.down = false
	m.must("", "read", "symbolon://prod/PAYMENT_API_KEY")
}

// TestRunAndReferenceHardening (security review, LOW): run skips secrets named like loader, shell or interpreter
// hooks unless --allow-env names them and warns when a secret overrides an inherited variable; references match a
// name exactly, an item id only with the explicit id: syntax and at least 8 hex digits, and fail on ambiguity.
func TestRunAndReferenceHardening(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("/evil\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "LD_PRELOAD", "--key")
	a.must("/x\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "PATH", "--key")
	a.must("h\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "HOME_URL", "--key")

	r := a.run("", "run", "--env", "prod", "--", "env")
	c := w.execs[len(w.execs)-1]
	for _, kv := range c.environ {
		if strings.HasPrefix(kv, "LD_PRELOAD=") || kv == "PATH=/x" {
			t.Fatalf("risky secret set: %s", kv)
		}
	}
	if !slices.Contains(c.environ, "HOME_URL=h") || !strings.Contains(r.err, "skipping secret \"LD_PRELOAD\"") {
		t.Fatalf("environment %v, stderr %s", c.environ, r.err)
	}
	a.must("", "run", "--env", "prod", "--allow-env", "PATH", "--", "env")
	c = w.execs[len(w.execs)-1]
	if !slices.Contains(c.environ, "PATH=/x") || slices.Contains(c.environ, "LD_PRELOAD=/evil") {
		t.Fatalf("allowed environment %v", c.environ)
	}

	a.fail("invalid usage", "", "read", "symbolon://prod/id:ab")
	out := a.must("", "item", "list", "--vault", "prod")
	var id string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "HOME_URL") {
			id = strings.Fields(line)[0]
		}
	}
	if len(id) < 8 {
		t.Fatalf("no id in %q", out)
	}
	if got := a.must("", "read", "symbolon://prod/id:"+id[:8]); got != "h\n" {
		t.Fatalf("read by id: %q", got)
	}
	a.fail("no secret", "", "read", "symbolon://prod/"+id[:8]) // a bare prefix is a name, not an id
}

// TestPickAmbiguous: two secrets with one name (written by two devices) or one id prefix are an error, never the
// first match.
func TestPickAmbiguous(t *testing.T) {
	t.Parallel()
	a, b := machine.Secret{Name: "twin"}, machine.Secret{Name: "twin"}
	a.Item[0], b.Item[0] = 0xab, 0xab
	b.Item[15] = 1
	if _, err := pick([]machine.Secret{a, b}, ref{vault: "prod", item: "twin"}); err == nil ||
		!strings.Contains(err.Error(), "2 secrets") {
		t.Fatalf("by name: %v", err)
	}
	if _, err := pick([]machine.Secret{a, b}, ref{vault: "prod", item: "id:AB000000"}); err == nil {
		t.Fatal("ambiguous id prefix accepted")
	}
	if _, err := parseRef("prod/twin"); err == nil { // without symbolon://
		t.Fatal("reference without its scheme accepted")
	}
	got, err := pick([]machine.Secret{a, b}, ref{vault: "prod", item: "id:" + strings.ToUpper(b.Item.String())}) // hex digits in either case
	if err != nil || got.Item != b.Item {
		t.Fatalf("full id: %v", err)
	}
}
