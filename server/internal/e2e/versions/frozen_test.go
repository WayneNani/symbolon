package versions

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/migrations"
)

// crashes is how many different states of a data directory the first opening is killed in, in a pull request: the
// first ones, in which files of the old and the new program lie side by side. Every night it is all of them (thorough).
const crashes = 3

func thorough() bool { return os.Getenv(envOld) != "" }

// TestFrozen updates each frozen state to the programs of this tree: the server's database, then the devices.
func TestFrozen(t *testing.T) {
	cur := current(t)
	fresh := newWorld(t, newDatabase(t))
	fresh.admin(cur, "migrate")
	schema := testdb.Exec(t, fresh.db.admin, schemaSQL)
	for _, s := range states {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			w, dir := s.load(t)
			w.notStarted(cur)
			migrate := []string{"migrate"}
			if s.refused {
				notMigrated(w, cur)
				w.notStarted(cur)
				migrate = append(migrate, abandon)
			}
			contains(t, w.admin(cur, migrate...), "schema at version "+newest(t))
			// The same schema as a new server has: no migration that a server already ran was changed.
			if got := testdb.Exec(t, w.db.admin, schemaSQL); !slices.Equal(got, schema) {
				t.Fatalf("the migrated schema differs from a new one:\nonly migrated: %q\nonly new: %q", without(got, schema), without(schema, got))
			}
			if s.refused {
				w.run(cur)
				refuses(w, cur, dir)
				// Without the old account the next update needs no switch.
				w.admin(cur, "delete-account", "alice", "--yes")
				w.admin(cur, "migrate")
				return
			}
			migrated := w.db.clone(t) // for crash: a server with a rotation that broke off, not yet completed
			w.run(cur)
			t.Run("use", func(t *testing.T) {
				t.Parallel()
				w := w.fork(t)
				check(w, cur, dir)
				write(w, cur, dir, "one")
			})
			t.Run("disk full", func(t *testing.T) {
				t.Parallel()
				diskFull(w.fork(t), cur, s.homes(t))
			})
			for _, home := range []string{homeAlice, homeApp, homeMachine, homeBob} {
				t.Run("crash "+home, func(t *testing.T) {
					t.Parallel()
					crash(t, cur, s, migrated, home)
				})
			}
		})
	}
}

// abandon makes migrate go on although nobody can read the accounts of the database after it.
const abandon = "--abandon-0.1"

// notMigrated: symbolon-admin leaves a database with accounts of version 0.1 alone and says what to do.
func notMigrated(w *world, p programs) {
	t := w.t
	t.Helper()
	state := func() []string {
		return append(testdb.Exec(t, w.db.admin, schemaSQL), testdb.Exec(t, w.db.admin, "select g::text from public.goose_db_version g")...)
	}
	before := state()
	r := w.adminResult(p, "migrate")
	if r.code != 1 || r.out != "" {
		t.Fatalf("migrated: %v", r)
	}
	contains(t, r.err, "accounts: 1, machines: 1", "Nothing was changed", "symbolon account export", abandon)
	if !slices.Equal(state(), before) {
		t.Fatal("the refused migration changed the database")
	}
}

// without returns the elements of a that b does not have.
func without(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(x string) bool { return slices.Contains(b, x) })
}

// newest is the version of the newest migration, as symbolon-admin prints it.
func newest(t *testing.T) string {
	t.Helper()
	files, err := fs.Glob(migrations.FS, "*.sql")
	ok(t, err)
	return strings.TrimLeft(files[len(files)-1][:5], "0") // sorted, five digits
}

// firstOpening runs what opens a directory first after an update.
func (c *client) firstOpening(name string) *proc {
	c.w.t.Helper()
	switch name {
	case homeApp:
		return c.startApp("read")
	case homeMachine:
		return c.start("read", "symbolon://prod/API")
	default:
		return c.start("status")
	}
}

// crash kills the first opening of a frozen directory at requests to the server: the directory then holds what was
// written up to there. The next opening has to work and show everything. db is the migrated database.
func crash(t *testing.T, p programs, s state, db database, name string) {
	server := func(t *testing.T) *world {
		t.Helper()
		w := newWorld(t, db.clone(t))
		w.run(p)
		return w
	}
	// A first run finds the requests before which the directory changed.
	w := server(t)
	c := w.client(p, filepath.Join(s.homes(t), name))
	var at []int
	last := digest(t, c.dir)
	w.front.watch(func(n int, _ http.ResponseWriter, _ *http.Request) bool {
		if d := digest(t, c.dir); d != last {
			at, last = append(at, n), d
		}
		return false
	})
	if r := c.firstOpening(name).wait(); r.code != 0 {
		t.Fatal(r)
	}
	if len(at) == 0 {
		t.Fatal("the first opening wrote nothing before its last request")
	}
	next := []programs{p}
	if thorough() {
		next = append(next, s.old(t)) // the version that wrote it reads the directory too, see refusesWritten
	} else {
		at = at[:min(crashes, len(at))]
	}
	for i := range len(at) * len(next) {
		n, next := at[i/len(next)], next[i%len(next)]
		t.Run(fmt.Sprintf("%d then %s", n, next.name), func(t *testing.T) {
			t.Parallel()
			w := server(t)
			dir := s.homes(t)
			c := w.client(p, filepath.Join(dir, name))
			started := make(chan *proc, 1)
			w.front.watch(func(i int, _ http.ResponseWriter, _ *http.Request) bool {
				if i != n {
					return i > n
				}
				_ = (<-started).cmd.Process.Kill()
				return true
			})
			run := c.firstOpening(name)
			started <- run
			if r := run.wait(); r.code == 0 {
				t.Fatalf("not killed: %v", r)
			}
			w.front.watch(nil)
			if next != p && name == homeBob {
				refusesWritten(w, p, next, dir)
			}
			opens(w, next, dir, name)
		})
	}
}

// refusesWritten: bob's first opening completes a rotation. It records every own head before the upload, until the
// accepted chain reaches its position (07 CS-13b), in a field that older clients do not know: killed in between, it
// leaves a state that they refuse as a whole. They must leave it alone. The current programs p open it, and once they
// have written to both vaults no record is left and the older ones read the directory again. Any other refusal fails
// in opens.
func refusesWritten(w *world, p, old programs, dir string) {
	t := w.t
	t.Helper()
	c := w.client(old, filepath.Join(dir, homeBob))
	before := digest(t, c.dir)
	r := c.run("", "status")
	if r.code != 1 || r.out != "" || r.err != "symbolon: sync: invalid client state\n" {
		return
	}
	if digest(t, c.dir) != before {
		t.Fatal("the refused directory changed")
	}
	opens(w, p, dir, homeBob)
	c = w.client(p, c.dir)
	for _, vault := range []string{"personal", "home"} {
		c.must("password\n", "item", "add", "--vault", vault, "--type", "login", "--title", "settled", "--password")
	}
}

// diskFull opens every directory while no file can be written: nothing may be lost, and the next opening works.
func diskFull(w *world, p programs, dir string) {
	t := w.t
	for _, name := range []string{homeAlice, homeApp, homeMachine} {
		c := w.client(p, filepath.Join(dir, name))
		before := digest(t, c.dir)
		// The limit is 0 bytes per file; pipes are not files.
		full := func(program string, args ...string) result {
			return start(t, c.environ(), "/bin/sh", append([]string{"-c", `ulimit -f 0; exec "$@"`, "sh", p.path(program)}, args...)...).wait()
		}
		switch name {
		case homeApp:
			full("appdriver", c.dir, "read")
		default:
			if r := full("symbolon", "read", "symbolon://prod/API"); r.code == 0 && name != homeMachine {
				t.Fatalf("the full disk went unnoticed: %v", r)
			}
		}
		if digest(t, c.dir) != before {
			t.Fatalf("%s changed on a full disk", name)
		}
		opens(w, p, dir, name)
	}
}

// refuses opens the directories of a state whose format this version does not read (spec/28 CM-5): every command says
// so and leaves the directory as it is.
func refuses(w *world, p programs, dir string) {
	t := w.t
	t.Helper()
	before := digest(t, dir)
	const say = "version 0.1 wrote it"
	alice, machine := w.client(p, filepath.Join(dir, homeAlice)), w.client(p, filepath.Join(dir, homeMachine))
	for _, r := range []result{
		alice.run("", "status"),
		alice.run("", "item", "list"),
		alice.run("password\n", "item", "add", "--title", "new", "--password"),
		machine.run("", "machine", "status"),
		machine.run("", "read", "symbolon://prod/API"),
	} {
		if r.code != 1 || r.out != "" || !strings.Contains(r.err, say) || strings.Contains(r.err, "SECURITY") {
			t.Fatalf("not refused with a clear message: %v", r)
		}
	}
	if a := w.client(p, filepath.Join(dir, homeApp)).appResult(w.client(p, filepath.Join(dir, homeApp)).startApp("read").wait()); a.Error != "unlock-failed" {
		t.Fatalf("app: %+v", a)
	}
	if digest(t, dir) != before {
		t.Fatal("the refused directory changed")
	}
}

// ignored are files without content: locks, and temporary files of a write that broke off.
var ignored = regexp.MustCompile(`/\.[^/]*$`)

// digest is the hash of all files below dir.
func digest(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || ignored.MatchString(path) {
			return err
		}
		b, err := os.ReadFile(path)
		_, _ = fmt.Fprintf(h, "%s %d %s", path, len(b), b)
		return err
	})
	if err != nil {
		t.Error(err) // also called while a server answers
	}
	return string(h.Sum(nil))
}
