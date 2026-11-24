-- Cluster roles for tests and local development (idempotent). The passwords are for disposable test clusters
-- only. Production creates the same roles with real secrets and the same settings (server/README.md).
do $$
begin
  if not exists (select from pg_roles where rolname = 'app_owner') then
    create role app_owner login password 'app_owner' nosuperuser nocreatedb nocreaterole nobypassrls;
  end if;
  if not exists (select from pg_roles where rolname = 'app_rw') then
    create role app_rw login password 'app_rw' nosuperuser nocreatedb nocreaterole nobypassrls;
  end if;
end $$;

-- A runaway query, a lock queue or a transaction left open cannot hold connections and locks for long.
-- internal/store/invariants_test.go checks these settings on every test database.
alter role app_rw set statement_timeout = '5s';
alter role app_rw set lock_timeout = '2s';
alter role app_rw set idle_in_transaction_session_timeout = '10s';

-- The optional mailer's role (spec/18 MC-10): login only; migration 00020 grants it the two queue functions.
do $$
begin
  if not exists (select from pg_roles where rolname = 'app_mailer') then
    create role app_mailer login password 'app_mailer' nosuperuser nocreatedb nocreaterole nobypassrls;
  end if;
end $$;
alter role app_mailer set statement_timeout = '5s';
alter role app_mailer set lock_timeout = '2s';
alter role app_mailer set idle_in_transaction_session_timeout = '10s';
