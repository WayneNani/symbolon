package pgroles

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestNoReassign: a dynamic user (template with CREATE on a schema, as app_migrate in docs/broker.md) plants a
// SECURITY DEFINER function and a view over a table it may read. The reaper drops both with the user and hands
// nothing to the application's owner, so a later dynamic user of a read-only template cannot run code or read
// data with the owner's rights (BR-25, B20). Objects the job creates as the owner (SET ROLE) stay.
func TestNoReassign(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	dbc := c.connectAs(t, "", "", true)
	defer func() { _ = dbc.Close(ctx) }()
	c.exec(dbc, "CREATE TABLE public.owner_secret (s text)")
	c.exec(dbc, "INSERT INTO public.owner_secret VALUES ('crown-jewels')")
	c.exec(dbc, "ALTER TABLE public.owner_secret OWNER TO "+c.owner)
	c.exec(dbc, "GRANT CREATE, USAGE ON SCHEMA public TO "+c.owner)
	// The migration template may act as the owner explicitly (docs/broker.md).
	mig := "tpl_mig_" + suffix()
	c.roleList = append(c.roleList, mig)
	c.exec(c.super, "CREATE ROLE "+mig+" NOLOGIN")
	c.exec(c.super, "GRANT "+c.owner+" TO "+mig+" WITH INHERIT FALSE, SET TRUE")
	c.exec(c.super, "GRANT "+mig+" TO "+c.admin+" WITH ADMIN OPTION")
	c.exec(dbc, "GRANT CREATE, USAGE ON SCHEMA public TO "+mig)
	ok(t, d.CheckTemplates(ctx, c.conn, []string{c.rw, c.ro, mig}))

	u, pw := newUser(t, []string{mig}, time.Now().Add(time.Hour))
	ok(t, d.Create(ctx, c.conn, u))
	job := c.connectAs(t, u.Name, pw, false)
	c.exec(job, `CREATE FUNCTION public.planted(q text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER
		SET search_path = public AS $$ DECLARE r text; BEGIN EXECUTE q INTO r; RETURN r; END $$`)
	c.exec(job, "GRANT EXECUTE ON FUNCTION public.planted(text) TO PUBLIC")
	c.exec(job, "SET ROLE "+c.owner)
	c.exec(job, "CREATE TABLE public.migrated (x int)")
	c.exec(job, "RESET ROLE")
	_ = job.Close(ctx)
	// The same through the startup option role (PGOPTIONS="-c role=…" in docs/examples/broker/forgejo-migrate.yml).
	cfg, err := pgx.ParseConfig(os.Getenv(EnvURL))
	ok(t, err)
	cfg.Database, cfg.User, cfg.Password = c.db, u.Name, pw
	cfg.RuntimeParams["role"] = c.owner
	asOwner, err := pgx.ConnectConfig(ctx, cfg)
	ok(t, err)
	c.exec(asOwner, "CREATE TABLE public.migrated_too (x int)")
	_ = asOwner.Close(ctx)
	c.exec(c.super, `ALTER ROLE "`+u.Name+`" VALID UNTIL '2000-01-01'`)
	dropped, err := d.Reap(ctx, c.conn)
	ok(t, err)
	if len(dropped) != 1 || dropped[0] != u.Name {
		t.Fatal(dropped)
	}
	var fns int
	ok(t, dbc.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE proname = 'planted'`).Scan(&fns))
	var owner, owner2 string
	ok(t, dbc.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'migrated'`).Scan(&owner))
	ok(t, dbc.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'migrated_too'`).Scan(&owner2))
	if fns != 0 || owner != c.owner || owner2 != c.owner {
		t.Fatal(fns, owner, owner2)
	}

	// A read-only job finds nothing to call.
	u2, pw2 := newUser(t, []string{c.ro}, time.Now().Add(time.Hour))
	ok(t, d.Create(ctx, c.conn, u2))
	job2 := c.connectAs(t, u2.Name, pw2, false)
	defer func() { _ = job2.Close(ctx) }()
	var got string
	if err := job2.QueryRow(ctx, "SELECT public.planted('SELECT s FROM public.owner_secret')").Scan(&got); err == nil ||
		!strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("read through a planted function: %q %v", got, err)
	}
}
