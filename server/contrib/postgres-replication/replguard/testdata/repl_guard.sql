-- The guard's role for the database tests of server/contrib/postgres-replication (development password; a real
-- setup creates it with its own secret, README.md): reads the replication state and may change the one parameter
-- synchronous_standby_names and reload the configuration, nothing else. Run in the database the guard connects to
-- (a function grant holds in one database only).
do $$
begin
  if not exists (select from pg_roles where rolname = 'repl_guard') then
    create role repl_guard login password 'repl_guard' nosuperuser nocreatedb nocreaterole nobypassrls;
  end if;
end $$;
grant pg_monitor to repl_guard;
grant alter system on parameter synchronous_standby_names to repl_guard;
grant execute on function pg_reload_conf() to repl_guard;
