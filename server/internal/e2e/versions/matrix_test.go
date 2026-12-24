package versions

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// TestMatrix runs the programs of each older state (envOld, built by scripts/versions.sh) against those of this tree in
// both directions. Every command of a compatible state has to work without an alarm (client.must); a state whose
// format is not read has to be refused with a reason, and nothing may be lost.
func TestMatrix(t *testing.T) {
	if os.Getenv(envOld) == "" {
		t.Skip(envOld + " is not set; the matrix runs every night (scripts/versions.sh test)")
	}
	cur := current(t)
	for _, s := range states {
		t.Run(s.name, func(t *testing.T) {
			old := s.old(t)
			run := func(name string, fn func(t *testing.T, s state, old, cur programs)) {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					fn(t, s, old, cur)
				})
			}
			if s.refused {
				run("old devices, new server", refusedDevices)
				run("new accounts", refusedAccounts)
				run("export and import", exportImport)
				return
			}
			run("new devices, old server", newDevices)
			if s.apart {
				run("old devices, new server", staleDevices)
				run("export and import", exportImport)
				return
			}
			run("old devices, new server", oldDevices)
			run("devices of both", mixedDevices)
			run("written by old clients on the new server", func(t *testing.T, _ state, old, cur programs) { crossWritten(t, cur, old, cur) })
			run("written by new clients on the old server", func(t *testing.T, _ state, old, cur programs) { crossWritten(t, old, cur, old) })
			run("written by new clients on the new server", func(t *testing.T, _ state, old, cur programs) { crossWritten(t, cur, cur, old) })
			run("export and import", exportImport)
		})
	}
}

// oldDevices: the operator updates the server first, the devices follow later, and one goes back.
func oldDevices(t *testing.T, s state, old, cur programs) {
	w, dir := s.load(t)
	w.serve(cur)
	check(w, old, dir)
	write(w, old, dir, "old")
	write(w, cur, dir, "updated")
	write(w, old, dir, "downgraded")
}

// staleDevices: a device of a state apart meets the updated server. It still reads and writes; once it is updated, it holds
// what it wrote, and the old programs refuse its directory and leave it alone.
func staleDevices(t *testing.T, s state, old, cur programs) {
	w, dir := s.load(t)
	w.serve(cur)
	alice := func(p programs) *client { return w.client(p, filepath.Join(dir, homeAlice)) }
	alice(old).must("written by the old one\n", "item", "edit", "mail", "--password")
	equal(t, alice(cur).secret("mail"), "written by the old one")
	alice(cur).must("", "status")
	before := digest(t, alice(old).dir)
	if r := alice(old).run("", "status"); r.code != 1 || r.out != "" || r.err != "symbolon: sync: invalid client state\n" {
		t.Fatalf("not refused: %v", r)
	}
	if digest(t, alice(old).dir) != before {
		t.Fatal("the refused directory changed")
	}
	write(w, cur, dir, "updated")
}

// newDevices: the devices are updated before the server.
func newDevices(t *testing.T, s state, old, cur programs) {
	w, dir := s.load(t)
	w.run(old)
	check(w, cur, dir)
	write(w, cur, dir, "new")
	// The old server cannot store a removal safely (05 RV-9): it is refused before anything changes.
	alice := w.client(cur, filepath.Join(dir, homeAlice))
	if r := alice.run("", "unshare", "home", "--with", "bob"); r.code != 1 || !strings.Contains(r.err, "the server is too old for this") {
		t.Fatalf("not refused with a clear message: %v", r)
	}
	write(w, cur, dir, "still a member")
	n := alice.pairCLI(cur, filepath.Join(t.TempDir(), "phone"), "alice", "phone")
	phone := strings.Fields(field(t, n.must("", "status"), "This device"))[0]
	if r := alice.run("y\n", "devices", "rm", phone); r.code != 1 || !strings.Contains(r.err, "nothing was changed") {
		t.Fatalf("not refused with a clear message: %v", r)
	}
	write(w, cur, dir, "nothing waits")
	w.serve(cur)
	write(w, cur, dir, "after the server")
	alice.must("y\n", "devices", "rm", phone)
	write(w, cur, dir, "without the phone")
	alice.must("", "unshare", "home", "--with", "bob")
	if r := w.client(cur, filepath.Join(dir, homeBob)).run("", "item", "list", "--vault", "home"); r.code == 0 {
		t.Fatalf("bob still reads the vault: %v", r)
	}
}

// mixedDevices: devices of one account and members of one vault run different versions, and remove devices, revoke
// access and rotate keys under each other. Once a current program did the latter in a vault, the older ones stop there
// (03 VL-11) until they are updated.
func mixedDevices(t *testing.T, s state, old, cur programs) {
	for _, alice := range []programs{old, cur} {
		other := old
		if alice == old {
			other = cur
		}
		t.Run("alice "+alice.name, func(t *testing.T) {
			t.Parallel()
			w, dir := s.load(t)
			w.serve(cur)
			check(w, cur, dir)
			pick := func(name string) programs {
				if name == homeAlice {
					return alice
				}
				return other
			}
			home := func(name string) *client { return w.client(pick(name), filepath.Join(dir, name)) }
			writeMixed(w, pick, dir, "one")
			machineReads(w, pick, dir, "one")

			// A new device of each version, paired by the other one; alice removes it, which rotates her keys.
			n := home(homeAlice).pairCLI(other, filepath.Join(t.TempDir(), "phone"), "alice", "phone")
			equal(t, n.secret("mail"), "changed one")
			home(homeAlice).must("y\n", "devices", "rm", strings.Fields(field(t, n.must("", "status"), "This device"))[0])
			if r := n.run("", "item", "list"); r.code == 0 {
				t.Fatalf("the removed device still reads: %v", r)
			}
			if alice == cur {
				updateNeeded(w, old, dir)
				other = cur
			}
			writeMixed(w, pick, dir, "two")
			// The rotation gave alice's vaults new keys. The machine reads on with the current programs (07 MS-7), also
			// after older ones, which may lack that, ran in its directory once more.
			upgraded := func(name string) programs {
				if name == homeMachine {
					return cur
				}
				return pick(name)
			}
			machineReads(w, upgraded, dir, "two")
			w.client(old, filepath.Join(dir, homeMachine)).run("", "read", "symbolon://prod/API")
			machineReads(w, upgraded, dir, "three")

			// bob loses the shared vault, which rotates its key, and gets it back.
			home(homeAlice).must("", "unshare", "home", "--with", "bob")
			if r := home(homeBob).run("", "item", "list", "--vault", "home"); r.code == 0 {
				t.Fatalf("bob still reads the vault: %v", r)
			}
			home(homeAlice).must("", "share", "home", "--with", "bob", "--role", "write")
			home(homeBob).accept()
			writeMixed(w, pick, dir, "three")
		})
	}
}

// updateNeeded: devices of an older state meet vaults whose log names a head (03 VL-11). They say that they need an update,
// not that something is wrong, write nothing there, and go on with everything else.
func updateNeeded(w *world, old programs, dir string) {
	t := w.t
	t.Helper()
	stored := func() []string {
		return testdb.Exec(t, w.db.admin, "select format('%s %s', (select count(*) from app.log_entries), (select count(*) from app.vault_heads))")
	}
	bob, machine := w.client(old, filepath.Join(dir, homeBob)), w.client(old, filepath.Join(dir, homeMachine))
	before := stored()
	for _, r := range []result{
		bob.run("", "item", "get", "--vault", "home", "wifi", "--field", "password", "--reveal"),
		bob.run("lost\n", "item", "edit", "wifi", "--vault", "home", "--password"),
		machine.run("", "read", "symbolon://prod/API"),
	} {
		if r.code == 0 || r.out != "" || !strings.Contains(r.err, "update needed") || strings.Contains(r.err, "SECURITY") {
			t.Errorf("not refused with a clear message: %v", r)
		}
	}
	c := w.client(old, filepath.Join(dir, homeApp))
	app := c.appResult(c.startApp("read").wait())
	if len(app.Sync.FailedVaults) != 2 || app.Items["mail"] == nil {
		t.Errorf("the app shows %+v", app)
	}
	if after := stored(); !slices.Equal(after, before) {
		t.Fatalf("the server holds %v, before %v", after, before)
	}
	equal(t, bob.secret("bank"), "bob-password")
}

// crossWritten: clients of writer create everything on a server of srv, then the devices change to reader.
func crossWritten(t *testing.T, srv, writer, reader programs) {
	w := newWorld(t, newDatabase(t))
	w.serve(srv)
	dir := t.TempDir()
	populate(w, srv, writer, dir, false)
	check(w, reader, dir)
	write(w, reader, dir, "one")
	write(w, writer, dir, "two")
}

// refusedDevices: devices of an unreadable state meet the updated server. They are refused with the reason, and still
// open against the old server and its database.
func refusedDevices(t *testing.T, s state, old, cur programs) {
	w, dir := s.load(t)
	w.admin(cur, "migrate", abandon)
	w.run(cur)
	alice, machine := w.client(old, filepath.Join(dir, homeAlice)), w.client(old, filepath.Join(dir, homeMachine))
	for _, r := range []result{
		alice.run("", "status"),
		alice.run("password\n", "item", "add", "--title", "new", "--password"),
		machine.run("", "read", "symbolon://prod/API"),
	} {
		if r.code == 0 || !strings.Contains(r.err, "created with version 0.1") || strings.Contains(r.err, "SECURITY") {
			t.Fatalf("not refused with a clear message: %v", r)
		}
	}
	back := newWorld(t, newDatabase(t))
	back.db.restore(t, filepath.Join(s.frozen(), dumpFile))
	notMigrated(back, cur)
	back.run(old)
	for _, name := range []string{homeAlice, homeApp, homeMachine} {
		opens(back, old, dir, name)
	}
}

// refusedAccounts: a client and a server whose formats differ create no half account and do not use up the invite.
func refusedAccounts(t *testing.T, _ state, old, cur programs) {
	for _, c := range []struct{ srv, client programs }{{cur, old}, {old, cur}} {
		w := newWorld(t, newDatabase(t))
		w.serve(c.srv)
		lines := strings.Fields(w.admin(c.srv, "invite"))
		invite := lines[len(lines)-1]
		if r := w.client(c.client, t.TempDir()).init(invite, "alice"); r.code == 0 || !strings.Contains(r.err, "invalid bundle") {
			t.Fatalf("%s at a server of %s: %v", c.client.name, c.srv.name, r)
		}
		if r := w.client(c.srv, t.TempDir()).init(invite, "alice"); r.code != 0 {
			t.Fatalf("the invite is gone: %v", r)
		}
	}
}

// exportCode is the code an encrypted export prints.
var exportCode = regexp.MustCompile(`[0-9A-Z]{4}(-[0-9A-Z]{4}){6}`)

// exportImport moves an account by its encrypted export. An export of a refused state is opened by the version that
// wrote it, which needs neither the account nor a server; the import then takes the JSON file.
func exportImport(t *testing.T, s state, old, cur programs) {
	w, dir := s.load(t)
	w.run(old)
	out := t.TempDir()
	file := filepath.Join(out, "export.sym")
	code := exportCode.FindString(w.client(old, filepath.Join(dir, homeAlice)).must("", "account", "export", "--out", file)) + "\n"

	n := newWorld(t, newDatabase(t))
	n.serve(cur)
	c := n.client(cur, t.TempDir())
	c.signUp(cur, "alice")
	if s.refused {
		if r := c.run(code, "import", file); r.code == 0 || !strings.Contains(r.err, "version 0.1") {
			t.Fatalf("not refused with a clear message: %v", r)
		}
		plain := filepath.Join(out, "export.json")
		n.client(old, t.TempDir()).must(code, "account", "export", "--open", file, "--out", plain)
		file, code = plain, ""
	}
	c.must(code, "import", file)
	equal(t, c.secret("mail"), "mail-password")
	equal(t, c.secret("from-app"), "app-password")
	attachment := filepath.Join(out, "scan.txt")
	c.must("", "item", "download", "diary", "scan.txt", "--out", attachment)
	b, err := os.ReadFile(attachment)
	ok(t, err)
	equal(t, string(b), "attached\n")
}
