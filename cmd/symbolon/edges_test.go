package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// TestInvariant: a broken invariant panics with an internal error instead of being reported as a user error.
func TestInvariant(t *testing.T) {
	t.Parallel()
	invariant(nil)
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "internal error: injected") {
			t.Fatalf("recovered %v", r)
		}
	}()
	invariant(errInjected)
}

// TestLongDeviceName: a device name longer than the encrypted name field allows is refused before anything is
// stored or sent; init works afterwards in the same directory.
func TestLongDeviceName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	long := strings.Repeat("n", account.MaxName+1)
	if r := a.tryInitNamed("alice", long); r.code != 1 || !strings.Contains(r.err, account.ErrOptions.Error()) {
		t.Fatalf("init with a long name: %+v", r)
	}
	if _, ok := w.handles["alice"]; ok {
		t.Fatal("the account was created at the server")
	}
	a.initAccount("alice")
	b := w.cli()
	b.fail(account.ErrOptions.Error(), "", "pair", "--server", origin, "--account", "alice", "--name", long)
	b.fail(account.ErrOptions.Error(), "y\n"+"code\n", "recover", "--server", origin, "--account", "alice", "--name", long)
	if _, err := os.Stat(filepath.Join(b.home, fileDevice)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("device record after refused joins: %v", err)
	}
}

// TestBlockedDataDirectory: the data directory cannot be created (a file where the sync directory belongs). init
// and recover fail with the file system's error and store no device record; init fails before the account exists
// at the server, so the handle stays free.
func TestBlockedDataDirectory(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	block := func(c *cli, platform bool) {
		noErr(t, os.WriteFile(filepath.Join(c.home, dirSync), nil, 0o600))
		if platform {
			noErr(t, os.WriteFile(filepath.Join(c.home, filePlatform), make([]byte, crypto.KeySize), 0o600))
		}
	}
	noDevice := func(c *cli) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(c.home, fileDevice)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("device record: %v", err)
		}
	}
	// The platform secret is created first: creating the tree fails.
	b := w.cli()
	block(b, false)
	if r := b.tryInit("bob"); r.code != 1 || !strings.Contains(r.err, "not a directory") {
		t.Fatalf("init: %+v", r)
	}
	noDevice(b)
	// The platform secret exists: the tree is created before the account exists at the server.
	c := w.cli()
	block(c, true)
	if r := c.tryInit("carol"); r.code != 1 || !strings.Contains(r.err, "not a directory") {
		t.Fatalf("init with a platform secret: %+v", r)
	}
	noDevice(c)
	if _, taken := w.handles["carol"]; taken {
		t.Fatal("init created the account at the server although the data directory is blocked")
	}
	noErr(t, os.Remove(filepath.Join(c.home, dirSync)))
	c.initAccount("carol")
	r := w.cli()
	block(r, true)
	r.fail("not a directory", "y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	noDevice(r)
}

// TestRecoverWithoutCode: the recovery code prompt reaches the end of the input; nothing is stored and recovery
// works afterwards.
func TestRecoverWithoutCode(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	r := w.cli()
	r.fail("no input", "y\n", "recover", "--server", origin, "--account", "alice")
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
}

// TestItemInputErrors: an unknown vault and a failing read of the notes end item add and item get with a message;
// the personal vault's directory records are no secrets of 'run'.
func TestItemInputErrors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.fail("no vault named", "pw\n", "item", "add", "--vault", "nope", "--title", "t", "--password")
	a.fail("no vault named", "", "item", "get", "--vault", "nope", "t")
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := a.env("", out, errb)
	e.stdin = failingReader{}
	if code := run(context.Background(), []string{"item", "add", "--type", "note", "--title", "n", "--notes"}, e); code != 1 ||
		!strings.Contains(errb.String(), "read failed") {
		t.Fatalf("notes from a failing input: %d %q", code, errb.String())
	}
	if out := a.must("", "item", "list"); strings.Contains(out, "n ") {
		t.Fatalf("item stored: %s", out)
	}
	a.must("", "run", "--env", "personal", "--", "true")
	if env := w.execs[len(w.execs)-1].environ; strings.Contains(strings.Join(env, "\n"), "prod") {
		t.Fatalf("directory record in the environment: %v", env)
	}
}

// TestInjectTargets: an output path below a regular file fails the check before any secret is read; a target that
// turns into a symlink between the check and the rename is refused and left alone (writeSecretFile checks again).
func TestInjectTargets(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	noErr(t, writeFile(file, "x"))
	a.fail("not a directory", "X", "inject", "-i", "-", "-o", filepath.Join(file, "out"))

	target := filepath.Join(dir, "target")
	noErr(t, writeFile(target, "keep"))
	link := filepath.Join(dir, "link")
	noErr(t, os.Symlink(target, link))
	if err := writeSecretFile(link, []byte("secret")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("write through a symlink: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
		t.Fatalf("target: %q %v", b, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".symbolon-inject-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestRollbackWithoutLocalState (FR-2): the device lost its sync state (no high-water mark) and the server rolls
// the account log back. A log from before the device joined does not list it, a log from before a rotation does
// not hold the device's key epoch: the device does not open (the restore fails) and shows nothing.
func TestRollbackWithoutLocalState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	before := w.srv.Writes()
	b := pairWith(w, a, "alice")
	state := filepath.Join(b.home, dirSync, sync.StateFile)
	kept, err := os.ReadFile(state)
	noErr(t, err)
	dropState := func() { noErr(t, os.Remove(state)) }
	newState := []string{"status", "--new-state"}

	w.asOf = before
	dropState()
	r := b.fail("", "y\n", newState...)
	if r.out != "" || strings.Contains(r.err, "removed from the account") {
		t.Fatalf("rolled back to before the pairing: %+v", r)
	}
	w.asOf = 0
	noErr(t, os.WriteFile(state, kept, 0o600)) // restored from a backup
	b.must("", "item", "list")

	// A rotation (alice removes a recovery code); b adopts it. Then a rollback to before the rotation.
	rot := w.srv.Writes()
	a.must("y\n", "devices", "rm", recoveryID(a))
	b.must("", "status")
	w.asOf = rot
	dropState()
	r = b.fail("", "y\n", newState...)
	if r.out != "" || strings.Contains(r.err, "removed from the account") {
		t.Fatalf("rolled back to before the rotation: %+v", r)
	}
}

// TestOrgRoleEdges: 'org role' needs exactly a member and a role, sets owner and member roles after the
// confirmation, and is refused on an unconfirmed device.
func TestOrgRoleEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.fail("invalid usage", "", "org", "role", "fam", "bob")
	if out := a.must("y\n", "org", "role", "fam", "bob", "owner"); !strings.Contains(out, "bob is now owner of fam") {
		t.Fatalf("owner: %s", out)
	}
	if out := a.must("y\n", "org", "role", "fam", "bob", "member"); !strings.Contains(out, "bob is now member of fam") {
		t.Fatalf("member: %s", out)
	}
	if out := a.must("", "org", "members", "fam"); !strings.Contains(out, "member") {
		t.Fatalf("members: %s", out)
	}
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	r.fail("unconfirmed", "y\n", "org", "role", "fam", "bob", "admin")
}

// TestContactEdges: adding a verified contact again asks for no comparison; accounts only seen through logs (an
// org member that is no contact) are not listed as contacts.
func TestContactEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	w.cli().initAccount("carol-unknown")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, c, "fam")
	sn := safetyRE.FindStringSubmatch(a.must("", "contact", "add", "bob"))[1]
	a.must("", "contact", "verify", "bob", sn)
	a.fail("not found", "", "contact", "verify", "carol-unknown", sn) // resolves at the server, never pinned
	if out := a.must("", "contact", "add", "bob"); strings.Contains(out, "Compare the safety number") ||
		!strings.Contains(out, "pin verified") {
		t.Fatalf("verified contact added again: %s", out)
	}
	// carol reads a vault bob wrote to: she learns bob's account while validating his head (pin "seen").
	a.must("", "vault", "create", "--shared", "x")
	a.must("", "share", "x", "--with", "bob", "--role", "write")
	a.must("", "share", "x", "--with", "carol")
	b.must("pw\n", "item", "add", "--vault", "x", "--type", "login", "--title", "wifi", "--password")
	if out := c.must("", "item", "list", "--vault", "x"); !strings.Contains(out, "wifi") {
		t.Fatalf("carol lists %s", out)
	}
	out := c.must("", "contact", "list")
	if !strings.Contains(out, shortID(w.handles["alice"])) || strings.Contains(out, shortID(w.handles["bob"])) {
		t.Fatalf("carol's contacts: %s", out)
	}
}

// TestGroupEdges: empty member names are skipped; group records of other groups and without an id do not name a
// group of the org; a local org record whose org this device never synced and a group record whose group the org
// log does not hold name no group; unshare refuses accounts that never had access; deleted items are not listed as
// items to change.
func TestGroupEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, d := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	d.initAccount("dave")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, d, "fam")
	if out := a.must("", "group", "set", "fam", "g", "", "bob", "--managers", "bob,"); !strings.Contains(out, "1 member(s)") {
		t.Fatalf("group set: %s", out)
	}
	writeRaw(t, a, "", &items.Plain{Type: items.TypeNote, Title: "other", Tags: []string{devicelayer.TagGroup},
		Fields: []items.Field{{Kind: items.KindText, Label: devicelayer.LabelGroup, Value: logs.NewID().String()}}})
	writeRaw(t, a, "", &items.Plain{Type: items.TypeNote, Title: "noid", Tags: []string{devicelayer.TagGroup}})
	if out := a.must("", "org", "members", "fam"); !strings.Contains(out, "group g: "+shortID(w.handles["bob"])) {
		t.Fatalf("members with foreign group records: %s", out)
	}
	a.must("", "vault", "create", "--shared", "x")
	writeRaw(t, a, "", &items.Plain{Type: items.TypeNote, Title: "ghost", Tags: []string{devicelayer.TagOrg},
		Fields: []items.Field{{Kind: items.KindText, Label: devicelayer.LabelOrg, Value: logs.NewID().String()}}})
	a.fail("no group", "", "share", "x", "--with", "ghost/g")
	org, err := openDeviceForTest(t, a).resolveOrg("fam")
	noErr(t, err)
	writeRaw(t, a, "", &items.Plain{Type: items.TypeNote, Title: "lost", Tags: []string{devicelayer.TagGroup},
		Fields: []items.Field{{Kind: items.KindText, Label: devicelayer.LabelOrg, Value: org.String()},
			{Kind: items.KindText, Label: devicelayer.LabelGroup, Value: logs.NewID().String()}}})
	a.fail("not found: group fam/lost", "", "unshare", "x", "--with", "fam/lost")
	a.fail("has no access", "", "unshare", "x", "--with", "dave")

	a.must("pw\n", "item", "add", "--vault", "x", "--type", "login", "--title", "gone", "--password")
	a.must("pw\n", "item", "add", "--vault", "x", "--type", "login", "--title", "kept", "--password")
	a.must("", "share", "x", "--with", "bob")
	a.must("", "item", "rm", "gone", "--vault", "x", "--purge", "--yes")
	out := a.must("", "unshare", "x", "--with", "bob")
	if !strings.Contains(out, "  kept") || strings.Contains(out, "gone") {
		t.Fatalf("items to change: %s", out)
	}
}

// openDeviceForTest opens a cli's device in-process.
func openDeviceForTest(t *testing.T, c *cli) *device {
	t.Helper()
	x, err := openDevice(context.Background(), c.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	noErr(t, err)
	x.e.unlock() // other commands run beside this one
	return x
}

// TestVaultLookupEdges: names that match no vault (also 8 characters or more, compared with the id prefixes),
// two shared vaults that carry the same name (ambiguous), and a vault whose head this device keeps from an
// earlier sync but that is no longer shared with it (status shows its id: its items are not held any more).
func TestVaultLookupEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, c, "fam")
	b.must("", "vault", "create", "own")
	a.must("", "vault", "create", "--shared", "home")
	a.must("pw\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	a.must("", "share", "home", "--with", "bob")
	b.fail("no vault named", "", "item", "list", "--vault", "elsewhere")
	b.fail("no vault named", "", "item", "list", "--vault", "x")
	c.must("", "vault", "create", "--shared", "home")
	c.must("", "share", "home", "--with", "bob")
	b.must("", "contact", "add", "carol") // so far bob only met her in the org (05 SH-11)
	b.fail("names several vaults", "", "item", "list", "--vault", "home")

	home := ""
	for _, l := range strings.Split(a.must("", "vault", "list"), "\n") {
		if strings.HasPrefix(l, "home ") {
			home = strings.Fields(l)[1]
		}
	}
	b.must("", "item", "list", "--vault", home[:8])
	a.must("", "unshare", "home", "--with", "bob")
	out := b.must("", "status")
	if !strings.Contains(out, "Vault "+home+": head") {
		t.Fatalf("status after the unshare: %s", out)
	}
}

// TestDirectoryLookupOrder makes the lookups that stop at the first matching record deterministic: a valid record of
// another org, contact, group and vault with the lowest item ids comes before the records looked up, so every lookup
// also meets a record that does not match (with random ids that happened in some runs only).
func TestDirectoryLookupOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "contact", "add", "bob")
	a.must("", "group", "set", "fam", "g", "bob")
	a.must("", "vault", "create", "other")
	a.must("", "vault", "create", "--org", "fam", "fv")
	a.must("pw\n", "item", "add", "--vault", "fv", "--type", "login", "--title", "wifi", "--password")
	x := openDeviceForTest(t, a)
	other, err := x.resolveVault("other")
	noErr(t, err)
	fv, err := x.resolveVault("fv")
	noErr(t, err)
	field := func(label, value string) []items.Field {
		return []items.Field{{Kind: items.KindText, Label: label, Value: value}}
	}
	decoys := []*items.Plain{
		{Type: items.TypeNote, Title: "decoy-org", Tags: []string{devicelayer.TagOrg}, Fields: field(devicelayer.LabelOrg, logs.NewID().String())},
		{Type: items.TypeNote, Title: "decoy-contact", Tags: []string{devicelayer.TagContact}, Fields: field(devicelayer.LabelAccount, logs.NewID().String())},
		{Type: items.TypeNote, Title: "decoy-group", Tags: []string{devicelayer.TagGroup}, Fields: append(field(devicelayer.LabelOrg, logs.NewID().String()),
			field(devicelayer.LabelGroup, logs.NewID().String())...)},
		{Type: items.TypeNote, Title: "alias", Tags: []string{devicelayer.TagVault}, Fields: field(devicelayer.LabelVault, other.String())},
	}
	for i, p := range decoys {
		writeRawAt(t, a, "", lowID(byte(i+1)), p)
	}
	// An item before the name record of the org vault.
	writeRawAt(t, a, "fv", lowID(1), &items.Plain{Type: items.TypeNote, Title: "first"})
	a.must("", "item", "list", "--vault", "fv")
	a.must("", "item", "list", "--vault", fv.String()[:8])
	a.must("", "share", "fv", "--with", "fam/g")
	if out := lineWith(a.must("", "vault", "list"), "fv "); !strings.Contains(out, "org fam") ||
		!strings.Contains(out, "members: bob") {
		t.Fatalf("vault list: %s", out)
	}
	a.must("", "unshare", "fv", "--with", "bob")
	a.must("", "org", "members", "fam")
}

// TestForkedDeviceRefusesWrites (FR-4): a device whose account log forked refuses every write. The CLI never gets
// such a device from openDevice (the sync fails first); the check guards the writes anyway.
func TestForkedDeviceRefusesWrites(t *testing.T) {
	t.Parallel()
	o := options(make(crypto.Secret, crypto.KeySize), logs.StorageSoftware, "x", nil)
	d, out, err := account.Create(o)
	noErr(t, err)
	l, err := logs.ReplayAccount(d.Log().Account(), out.Account)
	noErr(t, err)
	twin, err := account.Restore(l, d.Saved(), o)
	noErr(t, err)
	_, mine, err := d.AddRecoveryCodes()
	noErr(t, err)
	_, theirs, err := twin.AddRecoveryCodes()
	noErr(t, err)
	noErr(t, d.Sync(append(slices.Clone(out.Account), mine.Account...)))
	if err := d.Sync(append(slices.Clone(out.Account), theirs.Account...)); !errors.Is(err, logs.ErrFork) {
		t.Fatalf("divergent log: %v", err)
	}
	x := &device{d: d}
	if err := x.writable(); !errors.Is(err, logs.ErrFork) {
		t.Fatalf("writable: %v", err)
	}
}

// TestClientConnectorSessions: the production connector returns a session when the server completes the sign-in and
// the account creation.
func TestClientConnectorSessions(t *testing.T) {
	t.Parallel()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	reply := func(m protoMessage) *http.Response {
		b, err := protoMarshal(m)
		noErr(t, err)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/proto"}},
			Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}
	}
	c := clientConnector{rt: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/BeginAuthoritySignIn"):
			return reply(&symbolonv1.BeginAuthoritySignInResponse{ChallengeId: make([]byte, 16), Challenge: make([]byte, 32)}), nil
		case strings.HasSuffix(r.URL.Path, "/FinishAuthoritySignIn"):
			return reply(&symbolonv1.FinishAuthoritySignInResponse{SessionToken: token}), nil
		case strings.HasSuffix(r.URL.Path, "/CreateAccount"):
			return reply(&symbolonv1.CreateAccountResponse{SessionToken: token}), nil
		}
		return nil, errInjected
	})}
	ctx := context.Background()
	if _, err := c.SignIn(ctx, origin, logs.NewID(), logs.NewID(), crypto.GenerateAuthorityKeys()); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	d, out, err := account.Create(options(make(crypto.Secret, 32), logs.StorageSoftware, "x", nil))
	noErr(t, err)
	if _, err := c.CreateAccount(ctx, origin, "invite", "alice", out.Account[0], d.Keys()); err != nil {
		t.Fatalf("create: %v", err)
	}
}

// TestMachineEdges: machine init and accept need a data directory; init fails when the server cannot be reached;
// approve skips a request that does not decode and refuses a name that matches no waiting machine; a machine is
// approved again (another vault) only on a device that compared its fingerprint or got the pin with its pairing,
// and not after the server revoked it. The re-approval is swept with failing transport calls.
func TestMachineEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("", "vault", "create", "staging")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	initArgs := []string{"machine", "init", "--server", origin, "--account", acct, "--trust", fp}

	nohome := &env{stdin: strings.NewReader(""), stdout: &strings.Builder{}, stderr: &strings.Builder{},
		getenv: func(string) string { return "" }, net: memConnector{w},
		hidden: func(e *env, _ string) (string, error) { return readLine(e.reader()) }}
	for _, args := range [][]string{initArgs, {"machine", "accept", "--name", "prod"}} {
		nohome.stderr = &strings.Builder{}
		if code := run(t.Context(), args, nohome); code != 1 ||
			!strings.Contains(nohome.stderr.(*strings.Builder).String(), "neither SYMBOLON_HOME") {
			t.Fatalf("%v without a home: %d %s", args, code, nohome.stderr)
		}
	}
	a2 := pairWith(w, a, "alice") // paired before the machine exists: the pairing hands over no pin of it
	m := w.cli()
	w.anonErr = errInjected
	m.fail("injected", "", initArgs...)
	w.anonErr = nil

	w.onSleep = func() bool {
		w.mreqTamper = func([]byte) []byte { return []byte("garbage") }
		a.fail("timed out", "", "machine", "approve", "--vault", "prod")
		w.mreqTamper = nil
		a.fail("timed out", "", "machine", "approve", "--vault", "prod", "zzzz")
		a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve", "--vault", "prod")
		return false
	}
	m.must("", initArgs...)
	m.must("", "machine", "accept", "--name", "prod")
	mid := strings.Fields(statusField(m.must("", "machine", "status"), "Machine"))[0]
	id, err := parseID(mid)
	noErr(t, err)

	t.Run("reapprove", func(t *testing.T) {
		freshSweep(t, faultCall, w, func(w *world) result {
			return w.of(a).run("", "machine", "approve", "--vault", "staging", mid[:8])
		})
	})
	a2.fail("timed out", "", "machine", "approve", "--vault",
		"staging", mid[:8])
	w.mrevoked = []logs.ID{id}
	a.fail("timed out", "", "machine", "approve", "--vault", "staging", mid[:8])
	w.mrevoked = nil
	a.must("", "machine", "approve", "--vault", "staging", mid[:8])
	if out := m.must("", "machine", "accept", "--name", "staging"); !strings.Contains(out, "0 secrets") {
		t.Fatalf("accept staging: %s", out)
	}
}

// TestEmptyVaultLog: a directory record names a vault the server created without a genesis entry (an interrupted
// creation by another client): its log is empty, and vault list shows it without kind and members.
func TestEmptyVaultLog(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	v := logs.NewID()
	noErr(t, w.srv.Session(w.handles["alice"]).CreateVault(context.Background(), v))
	writeRaw(t, a, "", &items.Plain{Type: items.TypeNote, Title: "empty", Tags: []string{devicelayer.TagVault},
		Fields: []items.Field{{Kind: items.KindText, Label: devicelayer.LabelVault, Value: v.String()}}})
	if line := lineWith(a.must("", "vault", "list"), "empty "); line != fmt.Sprintf("%-24s %s", "empty", v) {
		t.Fatalf("vault list: %q", line)
	}
}

// TestAdmitInvisibleInvitee: an account that redeemed an invitation but whose log the server does not serve to the
// admin is skipped, not admitted.
func TestAdmitInvisibleInvitee(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, c := w.cli(), w.cli()
	a.initAccount("alice")
	c.initAccount("carol")
	a.must("", "org", "create", "fam")
	c.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "fam")))
	w.hidden = []logs.ID{w.handles["carol"]}
	out := a.must("y\n", "org", "admit", "fam")
	if !strings.Contains(out, "no longer visible") || strings.Contains(out, "Admitted") {
		t.Fatalf("admit: %s", out)
	}
}

// TestUnsupportedItems (IT-13): items whose plaintext is outside the schema (a newer client wrote them) are listed
// as unsupported with their id only, are never found by title, and their content never reaches 'run'.
func TestUnsupportedItems(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("hunter2\n", "item", "add", "--title", "mail", "--password")
	alien := func(args ...string) result {
		out, errb := &bytes.Buffer{}, &bytes.Buffer{}
		e := a.env("", out, errb)
		e.entries = func(read func() ([]entry, error)) ([]entry, error) {
			es, err := read()
			for i := range es {
				es[i].plain = nil
			}
			return es, err
		}
		code := run(context.Background(), args, e)
		return result{out: out.String(), err: errb.String(), code: code}
	}
	if r := alien("item", "list"); r.code != 0 || !strings.Contains(r.out, "(unsupported item)") || strings.Contains(r.out, "mail") {
		t.Fatalf("item list: %+v", r)
	}
	if r := alien("item", "get", "mail"); r.code != 1 || !strings.Contains(r.err, "no item mail") {
		t.Fatalf("item get: %+v", r)
	}
	if r := alien("run", "--env", "personal", "--", "true"); r.code != 0 ||
		strings.Contains(strings.Join(w.execs[len(w.execs)-1].environ, "\n"), "hunter2") {
		t.Fatalf("run: %+v", r)
	}
}
