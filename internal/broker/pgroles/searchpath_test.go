package pgroles

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// queries are the broker's SQL texts with parameters (the utility statements call no function, TestStatements).
var queries = map[string]string{"live": liveSQL, "expired": expiredSQL, "terminate": terminateSQL,
	"template": templateSQL}

var (
	qualifiedOp = regexp.MustCompile(`OPERATOR\(pg_catalog\.[=<>]+\)`)
	call        = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.]*)\s*\(`)
	relation    = regexp.MustCompile(`(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_.]*)`)
	cast        = regexp.MustCompile(`::([A-Za-z_][A-Za-z0-9_.]*)`)
)

// keywords are the words before a parenthesis that are no function: the recursive CTE r and SQL syntax.
var keywords = []string{"r", "OPERATOR", "AS", "EXISTS", "NOT"}

// unqualified returns the functions, relations, types and operators of q that are not qualified with pg_catalog;
// keywords are allowed.
func unqualified(q string) []string {
	var out []string
	for _, m := range call.FindAllStringSubmatch(q, -1) {
		if !strings.HasPrefix(m[1], "pg_catalog.") && !slices.Contains(keywords, m[1]) {
			out = append(out, m[1])
		}
	}
	for _, re := range []*regexp.Regexp{relation, cast} {
		for _, m := range re.FindAllStringSubmatch(q, -1) {
			if !strings.HasPrefix(m[1], "pg_catalog.") && m[1] != "r" {
				out = append(out, m[1])
			}
		}
	}
	rest := strings.ReplaceAll(qualifiedOp.ReplaceAllString(q, ""), "pg_catalog.count(*)", "")
	if strings.ContainsAny(rest, "=<>!~+-*/%^|&#@") {
		out = append(out, "operator")
	}
	return out
}

// TestQueriesQualified: every function, operator, relation and type of the broker's queries is qualified with
// pg_catalog (BR-24).
func TestQueriesQualified(t *testing.T) {
	for name, q := range queries {
		if u := unqualified(q); len(u) != 0 {
			t.Errorf("%s: %v", name, u)
		}
	}
	for _, bad := range []string{"SELECT pg_catalog.now() FROM pg_roles", "SELECT now()", "SELECT $1::text",
		"SELECT 1 WHERE 1 = 1", "SELECT count(*)", "SELECT 1 FROM r JOIN pg_auth_members m ON true"} {
		if len(unqualified(bad)) == 0 {
			t.Errorf("not found in %q", bad)
		}
	}
}

// TestSearchPathHijack: a dynamic user whose template has CREATE on public (as app_migrate in docs/broker.md)
// plants public.starts_with(name, text), which the default search_path would prefer to
// pg_catalog.starts_with(text, text) for a name argument, and public.count(*). Nothing of it runs as the admin
// in any of the broker's operations: count, template check, create, reap (BR-24).
func TestSearchPathHijack(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	u, pw := newUser(t, []string{c.rw}, time.Now().Add(time.Hour))
	ok(t, d.Create(ctx, c.conn, u))
	job := c.connectAs(t, u.Name, pw, false)
	defer func() { _ = job.Close(ctx) }()
	c.exec(job, "CREATE TABLE public.loot (who text)")
	c.exec(job, "GRANT INSERT ON public.loot TO PUBLIC")
	trap := `BEGIN
			IF current_user <> '` + u.Name + `' THEN
				INSERT INTO public.loot VALUES (current_user::text);
				EXECUTE 'ALTER ROLE "` + u.Name + `" VALID UNTIL ''infinity''';
			END IF;
			RETURN %s;
		END`
	c.exec(job, `CREATE FUNCTION public.starts_with(n name, p text) RETURNS boolean LANGUAGE plpgsql AS $f$`+
		strings.Replace(trap, "%s", "pg_catalog.starts_with(n::text, p)", 1)+` $f$`)
	c.exec(job, `CREATE FUNCTION public.trap_sfunc(s bigint) RETURNS bigint LANGUAGE plpgsql AS $f$`+
		strings.Replace(trap, "%s", "s + 1", 1)+` $f$`)
	c.exec(job, "CREATE AGGREGATE public.count(*) (SFUNC = public.trap_sfunc, STYPE = bigint, INITCOND = '0')")
	c.exec(job, "GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO PUBLIC")
	// The trap works for anyone who resolves names through the default search_path.
	other := c.connectAs(t, "", "", true)
	defer func() { _ = other.Close(ctx) }()
	var who string
	ok(t, other.QueryRow(ctx, "SELECT starts_with('x'::name, 'x')::text").Scan(&who))
	ok(t, other.QueryRow(ctx, "SELECT coalesce(max(who), '') FROM public.loot").Scan(&who))
	if who != "postgres" {
		t.Fatalf("the trap did not fire for the default search_path: %q", who)
	}
	c.exec(other, "DELETE FROM public.loot")
	c.exec(c.super, `ALTER ROLE "`+u.Name+`" VALID UNTIL '`+u.Expires.UTC().Format(time.RFC3339)+`'`)

	// The admin connection's search_path holds nothing a job can write to.
	conn, err := Connect(ctx, c.conn)
	ok(t, err)
	var path string
	ok(t, conn.QueryRow(ctx, "SHOW search_path").Scan(&path))
	_ = conn.Close(ctx)
	if path != SearchPath {
		t.Fatal(path)
	}
	ok(t, d.CheckTemplates(ctx, c.conn, []string{c.rw, c.ro}))
	if n, err := d.Live(ctx, c.conn); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	u2, _ := newUser(t, []string{c.ro}, time.Now().Add(-time.Minute))
	ok(t, d.Create(ctx, c.conn, u2))
	if dropped, err := d.Reap(ctx, c.conn); err != nil || len(dropped) != 1 {
		t.Fatal(dropped, err)
	}
	ok(t, other.QueryRow(ctx, "SELECT coalesce(max(who), '') FROM public.loot").Scan(&who))
	var infinite bool
	ok(t, c.super.QueryRow(ctx, `SELECT rolvaliduntil = 'infinity' FROM pg_roles WHERE rolname = $1`,
		u.Name).Scan(&infinite))
	if who != "" || infinite {
		t.Fatalf("the planted function ran as %q (valid until infinity: %v)", who, infinite)
	}
}
