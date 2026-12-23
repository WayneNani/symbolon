package versions

import (
	"compress/gzip"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// database is one database of the test cluster.
type database struct{ name, admin, owner, app string } // the name and its URLs per role

func newDatabase(t *testing.T) database {
	t.Helper()
	owner := testdb.Empty(t, true)
	u, err := url.Parse(owner)
	ok(t, err)
	super, err := url.Parse(os.Getenv(testdb.EnvURL))
	ok(t, err)
	super.Path = u.Path
	u.User = url.UserPassword("app_rw", "app_rw") // testdb/roles.sql
	return database{name: strings.TrimPrefix(u.Path, "/"), admin: super.String(), owner: owner, app: u.String()}
}

// clone copies the database; nobody may be connected to it.
func (d database) clone(t *testing.T) database {
	t.Helper()
	c := newDatabase(t) // drops it at the end of the test
	for _, q := range []string{"drop database " + c.name, "create database " + c.name + " template " + d.name + " owner app_owner"} {
		testdb.Exec(t, os.Getenv(testdb.EnvURL), q)
	}
	return c
}

// schemaSQL lists everything the migrations define in the schema app, one line each. dump drops blank lines, also in
// functions.
const schemaSQL = `
select x from (
  select format('column %s.%s %s default %s not null %s', c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
                pg_get_expr(d.adbin, d.adrelid), a.attnotnull)
    from pg_attribute a join pg_class c on c.oid = a.attrelid left join pg_attrdef d on (d.adrelid, d.adnum) = (a.attrelid, a.attnum)
   where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'v') and a.attnum > 0 and not a.attisdropped
  union all select format('relation %s kind %s rls %s %s acl %s', relname, relkind, relrowsecurity, relforcerowsecurity,
                (select string_agg(i::text, ' ' order by i::text) from unnest(relacl) i))
    from pg_class where relnamespace = 'app'::regnamespace
  union all select format('column %s.%s acl %s', c.relname, a.attname, (select string_agg(i::text, ' ' order by i::text) from unnest(a.attacl) i))
    from pg_attribute a join pg_class c on c.oid = a.attrelid where c.relnamespace = 'app'::regnamespace and a.attacl is not null
  union all select format('constraint %s %s %s', conrelid::regclass, conname, pg_get_constraintdef(oid))
    from pg_constraint where connamespace = 'app'::regnamespace and contype <> 'n' -- not null: above
  union all select indexdef from pg_indexes where schemaname = 'app'
  union all select pg_get_triggerdef(t.oid) from pg_trigger t join pg_class c on c.oid = t.tgrelid
   where c.relnamespace = 'app'::regnamespace and not t.tgisinternal
  union all select format('policy %s %s %s %s %s %s %s', tablename, policyname, permissive, roles, cmd, qual, with_check)
    from pg_policies where schemaname = 'app'
  union all select format('%s acl %s', regexp_replace(pg_get_functiondef(p.oid), '\n(--[^\n]*)?(?=\n)', '', 'g'), (select string_agg(i::text, ' ' order by i::text) from unnest(p.proacl) i))
    from pg_proc p where p.pronamespace = 'app'::regnamespace
) s(x) order by x collate "C"`

// psqlOnly matches the lines of a dump that only psql understands.
var psqlOnly = regexp.MustCompile(`(?m)^\\(un)?restrict .*$`)

// dumpFile is the frozen database: gzip, because the keys and signatures in it are hex text.
const dumpFile = "server.sql.gz"

// dump writes the database as SQL statements, without the rows that only a running server needs for minutes.
func (d database) dump(t *testing.T, file string) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "pg_dump", "--dbname="+d.admin, "--inserts", "--rows-per-insert=50",
		"--exclude-table-data=app.proof_nonces", "--exclude-table-data=app.sessions").Output()
	ok(t, err)
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	ok(t, err)
	b, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	ok(t, err)
	for l := range strings.Lines(psqlOnly.ReplaceAllString(string(out), "")) {
		if s := strings.TrimSpace(l); s != "" && s != "--" { // the comments name the objects, the empty lines nothing
			_, err := io.WriteString(b, l)
			ok(t, err)
		}
	}
	ok(t, b.Close())
	ok(t, f.Close())
}

// restore runs a dump in the empty database.
func (d database) restore(t *testing.T, file string) {
	t.Helper()
	f, err := os.Open(file)
	ok(t, err)
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	ok(t, err)
	sql, err := io.ReadAll(z)
	ok(t, err)
	testdb.Exec(t, d.admin, string(sql))
}
