-- Symbolon server schema. Runs as app_owner. The runtime role app_rw owns nothing and reaches data only through
-- RLS policies and the SECURITY DEFINER functions allowlisted in internal/store/invariants_test.go.
--
-- The server is untrusted by its clients: every log entry, head, blob, envelope, request and rendezvous message is an
-- opaque byte string whose signatures the server cannot verify. The database enforces sizes, one write per position,
-- sequence continuity, limits and who may read or write which rows; clients enforce the real rules from their
-- validated logs. It never interprets content.
--
-- Identity of a transaction (set by internal/store, transaction-local):
--   app.account_id    the session's account (uuid text), empty for anonymous requests and machines
--   app.authority_id  the authority that created the session, empty for WebAuthn, machine and anonymous requests
--   app.machine_id    the machine of a machine session
--   app.privileges    the session's privileges, comma separated (second layer behind the RPC interceptor)
-- Identifiers that the spec defines as 16 random bytes are stored as uuid; no version bits are implied.
--
-- Error codes of the functions (internal/store maps them): 42501 not allowed, 23505 position or id taken, SY001 does
-- not continue the chain, SY002 invalid input, SY003 invite, SY004 unknown account, SY005 no such object, SY006 only
-- admin or owner, SY010 rate or count limit, SY011 IdP login, SY012 authority too young, SY013 and SY014 storage quotas.
--
-- Sections: 1 foundations and audit log, 2 accounts and authorities, 3 machines, 4 sign-in and sessions, 5 rendezvous
-- (pairing, confirmation, machine requests), 6 account envelopes, recovery and gossip, 7 orgs, 8 vaults, 9 IdP policy,
-- 10 TK envelopes, 11 signed logs and vault heads, 12 former members, 13 items, 14 attachments and purge, 15 access log,
-- 16 emergency access, 17 org proposals, 18 access requests, 19 share links, 20 request links, 21 email confirmation,
-- 22 agent requests, 23 transparency log, 24 notifications, 25 account lifecycle (disable, delete, export).

-- The integer columns are small counts and indexes, each bounded by a check:
-- squawk-ignore-file prefer-bigint-over-int

-- +goose Up
-- +goose StatementBegin
set local lock_timeout = '5s';
set local statement_timeout = '5min';
-- Functions name tables and functions of later sections.
set local check_function_bodies = off;

----------------------------------------------------------------------------------------------------------------------
-- 1 Foundations and audit log
----------------------------------------------------------------------------------------------------------------------

create schema app;
alter default privileges for role app_owner revoke execute on functions from public;
grant usage on schema app to app_rw;

-- The server compares the schema version with the migrations it was built with before it serves, and does not start on
-- an older or a newer schema (docs/betrieb.md, "Upgrade"). goose keeps the version in public.goose_db_version, which
-- belongs to app_owner; the runtime role may read the number and nothing else there, neither the times nor write.
grant select (version_id) on public.goose_db_version to app_rw;

-- Every table has row level security, forced so that the owner is bound too. The owner (migrations, symbolon-admin,
-- SECURITY DEFINER functions) may change everything except the audit log, hence the policy owner_all of each table; of
-- the audit log it may only delete what is past the retention (spec/05 AU-7).

-- Session privileges. Proto methods declare one of them (or "public"/"authenticated"); sessions carry a subset.
create table app.privileges (code text primary key);
insert into app.privileges (code) values
  ('account.read'), ('account.write'), ('vault.read'), ('vault.write'), ('machine.read'), ('agent.request');
alter table app.privileges enable row level security, force row level security;
create policy owner_all on app.privileges to app_owner using (true) with check (true);
create policy app_rw_read on app.privileges for select to app_rw using (true);
grant select on app.privileges to app_rw;

-- A deleted account keeps its row as a tombstone; its handle is replaced by a random placeholder "deleted.<hex>"
-- (handle stays NOT NULL), so the real handle is freed and no longer stored.
create table app.accounts (
  id          uuid primary key,
  handle      text not null constraint accounts_handle_key unique
              constraint accounts_handle_format check (handle ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
  created_at  timestamptz not null default now(),
  disabled_at timestamptz,
  deleted_at  timestamptz
);

-- Append-only until the retention ends (guard_audit_log below): rows arrive through the audit trigger and the audited
-- fetch functions. Never ciphertext.
create table app.audit_log (
  id         bigint generated always as identity primary key,
  at         timestamptz not null default now(),
  actor      uuid,  -- account of the session; null = anonymous request or system (symbolon-admin, migration)
  table_name text not null,
  op         text not null,
  row_key    jsonb,
  detail     jsonb
);
create index audit_log_actor_idx on app.audit_log (actor, id) where actor is not null;  -- export_account()
create index audit_log_at_idx on app.audit_log (at);  -- purge_logs()

create function app.current_account_id() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select a.id from app.accounts a
   where a.id = nullif(current_setting('app.account_id', true), '')::uuid and a.disabled_at is null
$$;

-- The authority of the current session (05 §17), or null (WebAuthn, machine and anonymous requests).
create function app.current_authority_id() returns uuid
language sql stable set search_path = app, pg_temp
as $$ select nullif(current_setting('app.authority_id', true), '')::uuid $$;

-- Second layer for session privileges (the RPC interceptor is the first).
create function app.may(p_privilege text) returns boolean
language sql stable set search_path = app, pg_temp
as $$ select p_privilege = any (string_to_array(current_setting('app.privileges', true), ',')) $$;

-- Audit trigger: records the table, the operation, the key columns named in the trigger arguments and, for
-- updates, the names of the changed columns. Never column values beyond the keys, so no ciphertext.
create function app.audit() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_row jsonb := to_jsonb(coalesce(new, old));
  v_key jsonb := '{}';
  v_changed jsonb;
  k text;
begin
  foreach k in array tg_argv loop
    v_key := v_key || jsonb_build_object(k, v_row -> k);
  end loop;
  if tg_op = 'UPDATE' then
    select jsonb_agg(n.key order by n.key) into v_changed
      from jsonb_each(to_jsonb(new)) n where n.value is distinct from to_jsonb(old) -> n.key;
  end if;
  insert into app.audit_log (actor, table_name, op, row_key, detail)
  values (app.current_account_id(), tg_table_name, tg_op, v_key,
          case when v_changed is not null then jsonb_build_object('changed', v_changed) end);
  return null;
end
$$;

create function app.bump_version() returns trigger
language plpgsql set search_path = app, pg_temp
as $$ begin new.version := old.version + 1; return new; end $$;

alter table app.audit_log enable row level security, force row level security;
create policy owner_read   on app.audit_log for select to app_owner using (true);
create policy owner_insert on app.audit_log for insert to app_owner with check (true);
create policy owner_delete on app.audit_log for delete to app_owner using (true);

create trigger accounts_audit after insert or update or delete on app.accounts
  for each row execute function app.audit('id');
alter table app.accounts enable row level security, force row level security;
create policy owner_all on app.accounts to app_owner using (true) with check (true);
create policy app_rw_own on app.accounts for select to app_rw using (id = app.current_account_id());
grant select on app.accounts to app_rw;
grant execute on function app.current_account_id(), app.current_authority_id(), app.may(text) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 2 Accounts and authorities (spec/02 §3, spec/05 AD-1, SK-4)
--
-- RegisterAuthority is a claim of a signed-in session (02 LC-1): the server cannot read the account log, clients check
-- whether the log lists an authority. A session alone could register an authority of its own and sign a deletion
-- request with it, so the database decides which authority may delete the account (app.deletion_allowed_from): for 7
-- days the owner's clients can warn about an authority the account log does not list (AuthService.ListAuthorities) and
-- revoke it. The time of the registration is the database's: app_rw cannot write created_at. The founding authority is
-- the one whose row the transaction of app.create_account wrote: both rows carry that transaction's now(), and no later
-- transaction can.
----------------------------------------------------------------------------------------------------------------------

-- Single-use invites for account creation (symbolon-admin invite). Only the token hash is stored.
create table app.invites (
  token_hash bytea primary key check (octet_length(token_hash) = 32),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at    timestamptz,
  account_id uuid references app.accounts
);
create trigger invites_audit after insert or update or delete on app.invites
  for each row execute function app.audit('account_id', 'expires_at');
alter table app.invites enable row level security, force row level security;
create policy owner_all on app.invites to app_owner using (true) with check (true);

-- Authorities the account's clients registered. The bundle is public; the server parses it only to verify sign-in
-- signatures. Size limits of bundles here and for machines: crypto.MaxBundleSize, with room for later generations
-- (spec/28 CM-17).
create table app.authorities (
  account_id uuid   not null references app.accounts,
  id         uuid   not null,
  kind       text   not null check (kind in ('device', 'passkey', 'recovery', 'emergency')),
  kid        bytea  not null check (octet_length(kid) = 32),
  bundle     bytea  not null check (octet_length(bundle) between 1 and 8192),
  created_at timestamptz not null default now(),
  removed_at timestamptz,
  version    bigint not null default 1,
  primary key (account_id, id),
  constraint authorities_kid_key unique (account_id, kid)
);
create trigger authorities_audit after insert or update or delete on app.authorities
  for each row execute function app.audit('account_id', 'id', 'kind');
alter table app.authorities enable row level security, force row level security;
create policy owner_all on app.authorities to app_owner using (true) with check (true);

create trigger authorities_version before update on app.authorities
  for each row execute function app.bump_version();
create policy app_rw_read on app.authorities for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.authorities for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.authorities for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id());
grant select, insert (account_id, id, kind, kid, bundle), update (removed_at) on app.authorities to app_rw;

-- WebAuthn credentials: public key and counters as go-webauthn's Credential JSON. A credential names the authority it
-- belongs to when the ceremony begins, before that authority is registered (05 SK-4).
create table app.webauthn_credentials (
  credential_id bytea primary key check (octet_length(credential_id) between 1 and 1023),
  account_id    uuid   not null references app.accounts,
  authority_id  uuid,   -- PRF passkey authority (spec/02 §3.2); null for a login-only credential
  credential    jsonb  not null,
  created_at    timestamptz not null default now(),
  last_used_at  timestamptz,
  removed_at    timestamptz,
  version       bigint not null default 1
);
create index webauthn_credentials_account_idx on app.webauthn_credentials (account_id);
create trigger webauthn_credentials_audit after insert or update or delete on app.webauthn_credentials
  for each row execute function app.audit('account_id', 'credential_id', 'authority_id');
alter table app.webauthn_credentials enable row level security, force row level security;
create policy owner_all on app.webauthn_credentials to app_owner using (true) with check (true);

create trigger webauthn_credentials_version before update on app.webauthn_credentials
  for each row execute function app.bump_version();

-- Refuses a credential for an authority that is registered already or has a credential: it would sign in under the name
-- of the owner's own passkey.
create function app.check_credential_authority() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('credentials:' || new.account_id::text, 0));
  if exists (select 1 from app.authorities a where a.account_id = new.account_id and a.id = new.authority_id)
     or exists (select 1 from app.webauthn_credentials c
                 where c.account_id = new.account_id and c.authority_id = new.authority_id) then
    raise exception using errcode = '23505', message = 'the authority is registered or has a credential';
  end if;
  return new;
end
$$;

create trigger webauthn_credentials_authority before insert on app.webauthn_credentials
  for each row when (new.authority_id is not null) execute function app.check_credential_authority();
create policy app_rw_read on app.webauthn_credentials for select to app_rw
  using (account_id = app.current_account_id());
create policy app_rw_insert on app.webauthn_credentials for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.webauthn_credentials for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id());
grant select, insert (credential_id, account_id, authority_id, credential), update (removed_at)
  on app.webauthn_credentials to app_rw;

-- Functions for requests without an account identity (here account creation and sign-in, below pairing, recovery and
-- links). Each does one narrow thing; app_rw has no direct grants on the tables behind them.

-- Consumes an invite and creates the account. The caller then sets app.account_id and adds the first authority
-- and the genesis entry in the same transaction.
create function app.create_account(p_invite_hash bytea, p_id uuid, p_handle text) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  -- The invite first, so a caller without one learns nothing about taken handles or ids.
  perform 1 from app.invites
   where token_hash = p_invite_hash and used_at is null and expires_at > now() for update;
  if not found then
    raise exception using errcode = 'SY003', message = 'invalid invite';
  end if;
  insert into app.accounts (id, handle) values (p_id, p_handle);
  update app.invites set used_at = now(), account_id = p_id where token_hash = p_invite_hash;
end
$$;

create function app.resolve_account(p_handle text) returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$ select id from app.accounts where handle = p_handle and disabled_at is null $$;

-- Active WebAuthn credentials of an active account, for login.
create function app.login_credentials(p_account uuid)
returns table (credential_id bytea, authority_id uuid, credential jsonb)
language sql stable security definer set search_path = app, pg_temp
as $$
  select c.credential_id, c.authority_id, c.credential
    from app.webauthn_credentials c join app.accounts a on a.id = c.account_id
   where c.account_id = p_account and c.removed_at is null and a.disabled_at is null
   order by c.created_at, c.credential_id
$$;

-- Locks the row of an active account until the end of the transaction; SY004 for an unknown, disabled or deleted one.
-- Called only from definer functions.
--
-- A sign-in spans several transactions: the server reads the authority, credential or machine, verifies the signature
-- and then creates the session. The functions that create it therefore check the account themselves, on its locked row:
-- a session either exists before a disable, which then ends it, or is not created. Lock order: the account row comes
-- first everywhere (sign-in, disable, erasure). FOR SHARE does not block other sign-ins and conflicts with the FOR
-- UPDATE of disable and erasure.
create function app.lock_active_account(p_account uuid) returns void
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform 1 from app.accounts where id = p_account and disabled_at is null for share;
  if not found then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
end
$$;

-- Stores the updated counters and flags after a successful assertion. The first statement of a passkey login, so it
-- takes the account lock.
create function app.record_credential_use(p_account uuid, p_credential_id bytea, p_credential jsonb)
returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform app.lock_active_account(p_account);
  update app.webauthn_credentials set credential = p_credential, last_used_at = now()
   where account_id = p_account and credential_id = p_credential_id and removed_at is null;
end
$$;

-- When the current account's authority may delete the account (AD-1): the account's creation for its founding
-- authority, 7 days after the registration for another device or passkey authority. Null for every other kind and
-- for an unknown or removed authority. Runs with the caller's rights (own rows only).
create function app.deletion_allowed_from(p_authority uuid) returns timestamptz
language sql stable set search_path = app, pg_temp
as $$
  select case when x.created_at = a.created_at then a.created_at else x.created_at + interval '7 days' end
    from app.authorities x join app.accounts a on a.id = x.account_id
   where x.account_id = app.current_account_id() and x.id = p_authority and x.removed_at is null
     and x.kind in ('device', 'passkey')
$$;

grant execute on function app.create_account(bytea, uuid, text), app.resolve_account(text),
  app.login_credentials(uuid), app.record_credential_use(uuid, bytea, jsonb),
  app.deletion_allowed_from(uuid) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 3 Machines over the network (spec/05 §10 MA-1…MA-6, §17 SV-9)
--
-- A machine is a read-only principal of vault logs. An admin device registers the machine's bundle for its account
-- after comparing the fingerprint; the machine signs in with that bundle and gets a session with the privileges
-- machine.read and agent.request. Machine sessions carry no account identity: internal/store sets app.machine_id
-- instead of app.account_id, so every account policy denies them, and the machine policies admit exactly the owner's
-- account log and the logs, heads, blobs and own TK envelopes of the vaults granted to the machine (app.machine_vault).
-- The machine's request and the admin's response travel through the rendezvous table (kind 'machine') like a pairing.
----------------------------------------------------------------------------------------------------------------------

create table app.machines (
  id         uuid   primary key,
  account_id uuid   not null references app.accounts,
  kid        bytea  not null check (octet_length(kid) = 32),
  bundle     bytea  not null check (octet_length(bundle) between 1 and 8192),
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  version    bigint not null default 1,
  constraint machines_kid_key unique (account_id, kid)
);
create index machines_account_idx on app.machines (account_id);
create trigger machines_audit after insert or update or delete on app.machines
  for each row execute function app.audit('account_id', 'id');
alter table app.machines enable row level security, force row level security;
create policy owner_all on app.machines to app_owner using (true) with check (true);

create trigger machines_version before update on app.machines
  for each row execute function app.bump_version();
create policy app_rw_read on app.machines for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.machines for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.machines for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id());
grant select (id, account_id, kid, bundle, created_at, revoked_at, version),
      insert (id, account_id, kid, bundle),
      update (revoked_at) on app.machines to app_rw;

-- The machine of the current transaction (app.machine_id) if it is registered, not revoked and its account active.
create function app.current_machine() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.id from app.machines m join app.accounts a on a.id = m.account_id
   where m.id = nullif(current_setting('app.machine_id', true), '')::uuid
     and m.revoked_at is null and a.disabled_at is null
$$;

-- The account that registered the current machine.
create function app.machine_account() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$ select m.account_id from app.machines m where m.id = app.current_machine() $$;

-- Bundle of a registered, not revoked machine of an active account, for sign-in (SV-9).
create function app.signin_machine(p_account uuid, p_machine uuid) returns bytea
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.bundle from app.machines m join app.accounts a on a.id = m.account_id
   where m.account_id = p_account and m.id = p_machine and m.revoked_at is null and a.disabled_at is null
$$;

grant execute on function app.current_machine(), app.machine_account(), app.signin_machine(uuid, uuid) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 4 Sign-in and sessions (spec/05 §17)
--
-- A session is bound to a short-lived Ed25519 session public key that the sign-in certifies; every request proof
-- verifies under it.
--
-- Public sign-in challenges (authority, machine, WebAuthn login) are not stored at begin: the challenge is a MAC of the
-- server over account, subject, time and a random nonce (internal/auth, SV-2a). Only an accepted sign-in records its
-- challenge, in app.used_challenges, so a challenge is usable once. app.auth_challenges holds the challenges of
-- signed-in sessions (WebAuthn registration, account deletion), which only the account itself can open.
----------------------------------------------------------------------------------------------------------------------

-- Only the token hash is stored.
create table app.sessions (
  token_hash    bytea  primary key check (octet_length(token_hash) = 32),
  account_id    uuid   not null references app.accounts,
  method        text   not null check (method in ('account', 'authority', 'webauthn', 'machine')),
  authority_id  uuid,
  credential_id bytea,
  machine_id    uuid   references app.machines,
  session_key   bytea  not null check (octet_length(session_key) = 32),
  privileges    text[] not null,
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  revoked_at    timestamptz,
  version       bigint not null default 1
);
create index sessions_account_idx on app.sessions (account_id);
create index sessions_expiry_idx on app.sessions (expires_at);
comment on column app.sessions.session_key is 'Ed25519 session public key; request proofs verify under it';
create trigger sessions_audit after insert or update on app.sessions
  for each row execute function app.audit('account_id', 'method', 'authority_id');
-- app.purge_logs() records the number of long expired sessions it deletes, not each.
create trigger sessions_audit_delete after delete on app.sessions
  for each row when (old.expires_at >= now() - interval '30 days')
  execute function app.audit('account_id', 'method', 'authority_id');
alter table app.sessions enable row level security, force row level security;
create policy owner_all on app.sessions to app_owner using (true) with check (true);

create trigger sessions_version before update on app.sessions
  for each row execute function app.bump_version();

-- Sessions are created and looked up through definer functions; a session may see and end its account's sessions, a
-- machine its own (SignOut).
create policy app_rw_read on app.sessions for select to app_rw using (account_id = app.current_account_id());
create policy app_rw_update on app.sessions for update to app_rw
  using (account_id = app.current_account_id()) with check (account_id = app.current_account_id());
create policy app_rw_machine_read on app.sessions for select to app_rw using (machine_id = app.current_machine());
create policy app_rw_machine_update on app.sessions for update to app_rw
  using (machine_id = app.current_machine()) with check (machine_id = app.current_machine());
grant select (token_hash, account_id, method, authority_id, credential_id, machine_id, privileges, created_at,
              expires_at, revoked_at, version),
      update (revoked_at) on app.sessions to app_rw;

-- Creates a session bound to a session public key after the caller verified the sign-in. Privileges must come from the
-- catalog.
create function app.create_session(p_token_hash bytea, p_account uuid, p_method text, p_authority uuid,
                                   p_credential bytea, p_session_key bytea, p_privileges text[], p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '7 days');
begin
  if cardinality(p_privileges) = 0
     or not p_privileges <@ (select array_agg(code) from app.privileges) then
    raise exception using errcode = 'SY002', message = 'unknown privilege';
  end if;
  perform app.lock_active_account(p_account);
  insert into app.sessions (token_hash, account_id, method, authority_id, credential_id, session_key, privileges,
                            expires_at)
  values (p_token_hash, p_account, p_method, p_authority, p_credential, p_session_key, p_privileges, v_expires);
  return v_expires;
end
$$;

-- Creates a machine session after the caller verified the sign-in; it may also ask for approvals (spec/23 AG-2).
create function app.create_machine_session(p_token_hash bytea, p_account uuid, p_machine uuid,
                                                      p_session_key bytea, p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '7 days');
begin
  perform app.lock_active_account(p_account);
  insert into app.sessions (token_hash, account_id, method, machine_id, session_key, privileges, expires_at)
  values (p_token_hash, p_account, 'machine', p_machine, p_session_key, array['machine.read', 'agent.request'],
          v_expires);
  return v_expires;
end
$$;

-- The session behind a token hash: unexpired, not revoked, account active, and the authority, credential or
-- machine that created it still active.
create function app.session_by_token(p_token_hash bytea)
returns table (account_id uuid, authority_id uuid, machine_id uuid, session_key bytea, privileges text[],
               expires_at timestamptz)
language sql stable security definer set search_path = app, pg_temp
as $$
  select s.account_id, s.authority_id, s.machine_id, s.session_key, s.privileges, s.expires_at
    from app.sessions s join app.accounts a on a.id = s.account_id
   where s.token_hash = p_token_hash and s.revoked_at is null and s.expires_at > now() and a.disabled_at is null
     and (s.authority_id is null or exists (
           select 1 from app.authorities x
            where x.account_id = s.account_id and x.id = s.authority_id and x.removed_at is null))
     and (s.credential_id is null or exists (
           select 1 from app.webauthn_credentials c
            where c.credential_id = s.credential_id and c.removed_at is null))
     and (s.machine_id is null or exists (
           select 1 from app.machines m
            where m.account_id = s.account_id and m.id = s.machine_id and m.revoked_at is null))
$$;

-- Challenges of signed-in sessions. Short TTL, single use.
create table app.auth_challenges (
  id           uuid  primary key,
  kind         text  not null check (kind in ('authority', 'webauthn-login', 'webauthn-register', 'machine',
                                              'account-delete')),
  account_id   uuid  not null, -- no foreign key: begin must not reveal whether the account exists
  authority_id uuid,
  session_key  bytea constraint auth_challenges_session_key_check check (octet_length(session_key) = 32),
  challenge    bytea not null check (octet_length(challenge) = 32),
  data         bytea check (octet_length(data) <= 65536), -- go-webauthn SessionData (JSON)
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null
);
create index auth_challenges_account_idx on app.auth_challenges (account_id, expires_at);
alter table app.auth_challenges enable row level security, force row level security;
create policy owner_all on app.auth_challenges to app_owner using (true) with check (true);

-- Stores a challenge for at most 5 minutes; at most 32 open challenges per account.
create function app.create_challenge(p_id uuid, p_kind text, p_account uuid, p_authority uuid, p_session_key bytea,
                                     p_challenge bytea, p_data bytea, p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '5 minutes');
begin
  delete from app.auth_challenges where expires_at <= now();
  perform pg_advisory_xact_lock(hashtextextended('challenge:' || p_account::text, 0));
  if (select count(*) from app.auth_challenges where account_id = p_account) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open challenges';
  end if;
  insert into app.auth_challenges (id, kind, account_id, authority_id, session_key, challenge, data, expires_at)
  values (p_id, p_kind, p_account, p_authority, p_session_key, p_challenge, p_data, v_expires);
  return v_expires;
end
$$;

-- Removes and returns an unexpired challenge (single use).
create function app.take_challenge(p_id uuid, p_kind text)
returns table (account_id uuid, authority_id uuid, session_key bytea, challenge bytea, data bytea)
language sql security definer set search_path = app, pg_temp
as $$
  delete from app.auth_challenges c
   where c.id = p_id and c.kind = p_kind and c.expires_at > now()
  returning c.account_id, c.authority_id, c.session_key, c.challenge, c.data
$$;

-- MAC keys of the stateless sign-in challenges (SV-2a). The server proposes a fresh random key with every read; it
-- is stored only when no key is younger than a day. A key is kept for a day and 10 minutes, so challenges sealed
-- with the previous key (5 minutes) still open after a rotation.
create table app.challenge_keys (
  id         bigint generated always as identity primary key,
  key        bytea       not null check (octet_length(key) = 32),
  created_at timestamptz not null default now()
);
comment on column app.challenge_keys.key
  is 'sensitive: MAC key of the sign-in challenges, read only through app.challenge_keys';
create trigger challenge_keys_audit after insert or update or delete on app.challenge_keys
  for each row execute function app.audit('id');
alter table app.challenge_keys enable row level security, force row level security;
create policy owner_all on app.challenge_keys to app_owner using (true) with check (true);

-- Returns the current challenge keys, newest first, after storing p_candidate if no key is younger than a day and
-- removing keys older than a day and 10 minutes.
create function app.challenge_keys(p_candidate bytea) returns table (id bigint, key bytea, created_at timestamptz)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
begin
  perform pg_advisory_xact_lock(hashtextextended('challenge-keys', 0));
  delete from app.challenge_keys k where k.created_at < now() - interval '1 day 10 minutes';
  if not exists (select 1 from app.challenge_keys k where k.created_at > now() - interval '1 day') then
    insert into app.challenge_keys (key) values (p_candidate);
  end if;
  return query select k.id, k.key, k.created_at from app.challenge_keys k order by k.id desc;
end
$$;

-- Tags of accepted stateless challenges until they expire: a challenge signs in once (SV-2a). Logged, unlike the
-- proof nonces: a crash must not reopen the replay of a sign-in.
create table app.used_challenges (
  tag        bytea       primary key check (octet_length(tag) = 32),
  expires_at timestamptz not null
);
create index used_challenges_expiry_idx on app.used_challenges (expires_at);
alter table app.used_challenges enable row level security, force row level security;
create policy owner_all on app.used_challenges to app_owner using (true) with check (true);

-- Records the tag of an accepted challenge and reports whether it was new. Kept until p_expires plus a minute
-- (clock difference between server and database), at most 10 minutes; each call removes a bounded batch of
-- expired tags.
create function app.use_challenge(p_tag bytea, p_expires timestamptz) returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.used_challenges
   where tag in (select u.tag from app.used_challenges u where u.expires_at <= now() limit 500 for update skip locked);
  insert into app.used_challenges (tag, expires_at)
  values (p_tag, least(p_expires + interval '1 minute', now() + interval '10 minutes'))
  on conflict (tag) do nothing;
  return found;
end
$$;

-- Nonces of accepted request proofs until they leave the proof window. Unlogged: no WAL per request; after a
-- database crash the table is empty, which reopens the replay window once for at most the proof lifetime.
create unlogged table app.proof_nonces (
  nonce      bytea primary key check (octet_length(nonce) = 16),
  expires_at timestamptz not null
);
create index proof_nonces_expiry_idx on app.proof_nonces (expires_at);
alter table app.proof_nonces enable row level security, force row level security;
create policy owner_all on app.proof_nonces to app_owner using (true) with check (true);

-- Records a nonce and reports whether it was new. Expiry is capped at 2 minutes; each call removes a bounded
-- batch of expired nonces (skip locked, so concurrent requests do not queue behind the cleanup).
create function app.use_nonce(p_nonce bytea, p_expires timestamptz) returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.proof_nonces
   where nonce in (select n.nonce from app.proof_nonces n where n.expires_at <= now() limit 500 for update skip locked);
  insert into app.proof_nonces (nonce, expires_at) values (p_nonce, least(p_expires, now() + interval '2 minutes'))
  on conflict (nonce) do nothing;
  return found;
end
$$;

grant execute on function app.create_session(bytea, uuid, text, uuid, bytea, bytea, text[], interval),
  app.create_machine_session(bytea, uuid, uuid, bytea, interval), app.session_by_token(bytea),
  app.create_challenge(uuid, text, uuid, uuid, bytea, bytea, bytea, interval), app.take_challenge(uuid, text),
  app.challenge_keys(bytea), app.use_challenge(bytea, timestamptz), app.use_nonce(bytea, timestamptz) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 5 Rendezvous: pairing (spec/05 §3), head confirmation (§3.1) and machine requests (§10)
--
-- A pairing or machine request (public) is stored only while a device of the account has opened the account's pairing
-- or machine window (a session with account.write): 10 minutes, at most 8 requests per window (PR-11, MA-7). Without a
-- window nobody can occupy the account's places, however many addresses they send from. Answering a request closes its
-- window, and so does disabling or deleting the account. The windows are separate: a pairing window admits no machine
-- request and a machine window no pairing.
----------------------------------------------------------------------------------------------------------------------

-- 10 minutes, one request and one response.
create table app.pairing_sessions (
  id              uuid   primary key,
  kind            text   not null check (kind in ('pairing', 'confirm', 'machine')),
  account_id      uuid   not null references app.accounts,
  request         bytea  not null check (octet_length(request) between 1 and 16384),
  poll_token_hash bytea  not null check (octet_length(poll_token_hash) = 32),
  response        bytea  check (octet_length(response) between 1 and 393216),
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  completed_at    timestamptz,
  version         bigint not null default 1,
  constraint pairing_sessions_completed check ((response is null) = (completed_at is null))
);
create index pairing_sessions_account_idx on app.pairing_sessions (account_id, kind);
create index pairing_sessions_expiry_idx on app.pairing_sessions (expires_at);
create trigger pairing_sessions_audit after insert or update or delete on app.pairing_sessions
  for each row execute function app.audit('account_id', 'kind');
alter table app.pairing_sessions enable row level security, force row level security;
create policy owner_all on app.pairing_sessions to app_owner using (true) with check (true);

create trigger pairing_sessions_version before update on app.pairing_sessions
  for each row execute function app.bump_version();
create policy app_rw_read on app.pairing_sessions for select to app_rw
  using (account_id = app.current_account_id() and expires_at > now() and app.may('account.write'));
create policy app_rw_insert on app.pairing_sessions for insert to app_rw
  with check (account_id = app.current_account_id() and kind = 'confirm' and app.may('account.write'));
create policy app_rw_update on app.pairing_sessions for update to app_rw
  using (account_id = app.current_account_id() and expires_at > now() and app.may('account.write'))
  with check (account_id = app.current_account_id());
grant select (id, kind, account_id, request, created_at, expires_at, completed_at, version),
      insert (id, kind, account_id, request, poll_token_hash, expires_at),
      update (response, completed_at) on app.pairing_sessions to app_rw;

create table app.pairing_windows (
  account_id uuid        primary key references app.accounts,
  opened_at  timestamptz not null default now(),
  expires_at timestamptz not null
);
create index pairing_windows_expiry_idx on app.pairing_windows (expires_at);
create trigger pairing_windows_audit after insert or update or delete on app.pairing_windows
  for each row execute function app.audit('account_id');
alter table app.pairing_windows enable row level security, force row level security;
create policy owner_all on app.pairing_windows to app_owner using (true) with check (true);

create table app.machine_windows (
  account_id uuid        primary key references app.accounts,
  opened_at  timestamptz not null default now(),
  expires_at timestamptz not null
);
create index machine_windows_expiry_idx on app.machine_windows (expires_at);
create trigger machine_windows_audit after insert or update or delete on app.machine_windows
  for each row execute function app.audit('account_id');
alter table app.machine_windows enable row level security, force row level security;
create policy owner_all on app.machine_windows to app_owner using (true) with check (true);

-- Opens (or renews) the pairing window of the caller's account for 10 minutes: only a session with account.write of
-- an active account. Pairing requests stored before count no longer against the window. Returns the expiry.
create function app.open_pairing_window() returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_expires timestamptz := now() + interval '10 minutes';
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'account sessions only';
  end if;
  if not exists (select 1 from app.accounts where id = v_me and disabled_at is null and deleted_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  insert into app.pairing_windows (account_id, opened_at, expires_at) values (v_me, now(), v_expires)
  on conflict (account_id) do update set opened_at = excluded.opened_at, expires_at = excluded.expires_at;
  return v_expires;
end
$$;

-- The same for the machine window.
create function app.open_machine_window() returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_expires timestamptz := now() + interval '10 minutes';
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'account sessions only';
  end if;
  if not exists (select 1 from app.accounts where id = v_me and disabled_at is null and deleted_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  insert into app.machine_windows (account_id, opened_at, expires_at) values (v_me, now(), v_expires)
  on conflict (account_id) do update set opened_at = excluded.opened_at, expires_at = excluded.expires_at;
  return v_expires;
end
$$;

-- Stores a pairing request from a device without a session, only while the account's pairing window is open
-- (42501 otherwise, after the unknown-account check), and at most 8 per window.
create function app.create_pairing(p_id uuid, p_account uuid, p_request bytea, p_poll_hash bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + interval '10 minutes';
  v_opened timestamptz;
begin
  delete from app.pairing_sessions where expires_at <= now();
  delete from app.pairing_windows where expires_at <= now();
  if not exists (select 1 from app.accounts where id = p_account and disabled_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('pairing:' || p_account::text, 0));
  select w.opened_at into v_opened from app.pairing_windows w where w.account_id = p_account;
  if not found then
    raise exception using errcode = '42501', message = 'no pairing window';
  end if;
  if (select count(*) from app.pairing_sessions
       where account_id = p_account and kind = 'pairing' and created_at >= v_opened) >= 8 then
    raise exception using errcode = 'SY010', message = 'too many open pairings';
  end if;
  insert into app.pairing_sessions (id, kind, account_id, request, poll_token_hash, expires_at)
  values (p_id, 'pairing', p_account, p_request, p_poll_hash, v_expires);
  return v_expires;
end
$$;

-- Stores a machine request from a machine without a session, only while the account's machine window is open
-- (42501 otherwise, after the unknown-account check), and at most 8 per window.
create function app.create_machine_request(p_id uuid, p_account uuid, p_request bytea, p_poll_hash bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + interval '10 minutes';
  v_opened timestamptz;
begin
  delete from app.pairing_sessions where expires_at <= now();
  delete from app.machine_windows where expires_at <= now();
  if not exists (select 1 from app.accounts where id = p_account and disabled_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('machine:' || p_account::text, 0));
  select w.opened_at into v_opened from app.machine_windows w where w.account_id = p_account;
  if not found then
    raise exception using errcode = '42501', message = 'no machine window';
  end if;
  if (select count(*) from app.pairing_sessions
       where account_id = p_account and kind = 'machine' and created_at >= v_opened) >= 8 then
    raise exception using errcode = 'SY010', message = 'too many machine requests';
  end if;
  insert into app.pairing_sessions (id, kind, account_id, request, poll_token_hash, expires_at)
  values (p_id, 'machine', p_account, p_request, p_poll_hash, v_expires);
  return v_expires;
end
$$;

-- Close the account's window when one of its pairings is completed or one of its machine requests is answered (the
-- runtime role answers with an update and may not delete).
create function app.close_pairing_window() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.pairing_windows where account_id = new.account_id;
  return null;
end
$$;

create trigger pairing_sessions_close_window after update of completed_at on app.pairing_sessions
  for each row when (new.kind = 'pairing' and new.completed_at is not null and old.completed_at is null)
  execute function app.close_pairing_window();
create function app.close_machine_window() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.machine_windows where account_id = new.account_id;
  return null;
end
$$;

create trigger pairing_sessions_close_machine_window after update of completed_at on app.pairing_sessions
  for each row when (new.kind = 'machine' and new.completed_at is not null and old.completed_at is null)
  execute function app.close_machine_window();

-- A disabled or deleted account has no window (the erasure and symbolon-admin run as the owner).
create function app.forget_pairing_window() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.pairing_windows where account_id = new.id;
  return null;
end
$$;

create trigger accounts_forget_pairing_window after update of disabled_at, deleted_at on app.accounts
  for each row when (new.disabled_at is not null or new.deleted_at is not null)
  execute function app.forget_pairing_window();
create function app.forget_machine_window() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.machine_windows where account_id = new.id;
  return null;
end
$$;

create trigger accounts_forget_machine_window after update of disabled_at, deleted_at on app.accounts
  for each row when (new.disabled_at is not null or new.deleted_at is not null)
  execute function app.forget_machine_window();

-- Returns the response once it exists and deletes the session (PR-5). Confirmations additionally require the caller's
-- account; pairings and machine requests are taken by creators without a session. The account is locked before the
-- request, in the order of the erasure; for a disabled account the answer is that of an unknown request.
create function app.take_rendezvous_response(p_kind text, p_id uuid, p_poll_hash bytea)
returns table (ready boolean, response bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_response bytea;
begin
  perform 1 from app.accounts a
   where a.id = (select s.account_id from app.pairing_sessions s where s.id = p_id) and a.disabled_at is null for share;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such session';
  end if;
  select s.response into v_response from app.pairing_sessions s
   where s.id = p_id and s.kind = p_kind and s.poll_token_hash = p_poll_hash and s.expires_at > now()
     and (p_kind in ('pairing', 'machine') or s.account_id = app.current_account_id())
   for update;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such session';
  end if;
  if v_response is null then
    return query select false, null::bytea;
    return;
  end if;
  delete from app.pairing_sessions where id = p_id;
  return query select true, v_response;
end
$$;

grant execute on function app.open_pairing_window(), app.open_machine_window(),
  app.create_pairing(uuid, uuid, bytea, bytea), app.create_machine_request(uuid, uuid, bytea, bytea),
  app.take_rendezvous_response(text, uuid, bytea) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 6 Account envelopes, recovery (spec/05 §4) and gossip (spec/07 §7)
--
-- Ciphertext is read only through audited functions, here and in the later sections: app_rw cannot select the columns
-- marked sensitive; the functions apply the same access rule as the RLS policies and write one audit row per returned
-- object (spec/05 §15, konzept 12.2).
----------------------------------------------------------------------------------------------------------------------

-- SC envelopes and AK wraps of an account, addressed by an opaque recipient tag (spec/02 §10).
create table app.envelopes (
  seq        bigint generated always as identity primary key, -- sync cursor
  account_id uuid   not null references app.accounts,
  id         uuid   not null,
  recipient  bytea  not null check (octet_length(recipient) between 1 and 64),
  log_seq    bigint check (log_seq >= 0),
  payload    bytea  not null check (octet_length(payload) between 1 and 327680),
  created_at timestamptz not null default now(),
  constraint envelopes_id_key unique (account_id, id)
);
create index envelopes_recipient_idx on app.envelopes (account_id, recipient, seq);
comment on column app.envelopes.payload
  is 'sensitive: ciphertext, read only through app.fetch_envelopes and app.fetch_recovery_envelopes (audited per envelope)';
create trigger envelopes_audit after insert or update or delete on app.envelopes
  for each row execute function app.audit('account_id', 'id');
alter table app.envelopes enable row level security, force row level security;
create policy owner_all on app.envelopes to app_owner using (true) with check (true);

create policy app_rw_read on app.envelopes for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.envelopes for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
grant select (seq, account_id, id, recipient, log_seq, created_at),
      insert (account_id, id, recipient, log_seq, payload) on app.envelopes to app_rw;

create function app.fetch_envelopes(p_recipient bytea, p_after bigint, p_limit integer)
returns table (seq bigint, id uuid, recipient bytea, log_seq bigint, payload bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_account uuid := app.current_account_id();
begin
  if v_account is null or not app.may('account.read') then
    return;
  end if;
  return query
    with hit as (
      select e.seq, e.id, e.recipient, e.log_seq, e.payload from app.envelopes e
       where e.account_id = v_account and e.recipient = p_recipient and e.seq > p_after
       order by e.seq limit least(greatest(p_limit, 1), 65)),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key)
      select v_account, 'envelopes', 'FETCH', jsonb_build_object('account_id', v_account, 'id', h.id) from hit h)
    select h.seq, h.id, h.recipient, h.log_seq, h.payload from hit h order by h.seq;
end
$$;

-- Unauthenticated recovery fetches (spec/05 §4 step 2): the per-account rate limit counts these rows, and the row
-- of the current transaction opens the account's recovery material to it (app.recovery_account()).
create table app.recovery_fetches (
  id         bigint generated always as identity primary key,
  account_id uuid not null references app.accounts,
  at         timestamptz not null default now(),
  txid       xid8 not null default pg_current_xact_id()
);
create index recovery_fetches_account_idx on app.recovery_fetches (account_id, at);
alter table app.recovery_fetches enable row level security, force row level security;
create policy owner_all on app.recovery_fetches to app_owner using (true) with check (true);

-- Account whose recovery material this transaction may read (after app.begin_recovery), or null.
create function app.recovery_account() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select f.account_id from app.recovery_fetches f
   where f.txid = pg_current_xact_id_if_assigned() order by f.id desc limit 1
$$;

-- Opens the recovery material of an account to this transaction: at most 10 fetches per account and hour.
-- Returns null for an unknown or disabled handle.
create function app.begin_recovery(p_handle text) returns uuid
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_account uuid;
begin
  select id into v_account from app.accounts where handle = p_handle and disabled_at is null;
  if v_account is null then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtextextended('recovery:' || v_account::text, 0));
  delete from app.recovery_fetches where account_id = v_account and at < now() - interval '30 days';
  if (select count(*) from app.recovery_fetches
       where account_id = v_account and at > now() - interval '1 hour') >= 10 then
    raise exception using errcode = 'SY010', message = 'recovery rate limit';
  end if;
  insert into app.recovery_fetches (account_id) values (v_account);
  return v_account;
end
$$;

-- Newest envelope per active recovery authority of the account opened by app.begin_recovery in this transaction, also
-- of the emergency authority while app.emergency_open admits it (spec/12 EA-27).
create function app.fetch_recovery_envelopes()
returns table (seq bigint, id uuid, recipient bytea, log_seq bigint, payload bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_account uuid := app.recovery_account();
begin
  if v_account is null then
    return;
  end if;
  return query
    with hit as (
      select distinct on (e.recipient) e.seq, e.id, e.recipient, e.log_seq, e.payload
        from app.envelopes e
        join app.authorities x on x.account_id = e.account_id and x.kid = e.recipient
       where e.account_id = v_account and x.removed_at is null
         and (x.kind = 'recovery' or (x.kind = 'emergency' and app.emergency_open(v_account, x.id)))
       order by e.recipient, e.log_seq desc nulls last, e.seq desc),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select null, 'envelopes', 'FETCH', jsonb_build_object('account_id', v_account, 'id', h.id),
             '{"via": "recovery"}'::jsonb
        from hit h)
    select h.seq, h.id, h.recipient, h.log_seq, h.payload from hit h order by h.seq;
end
$$;

-- Head cross-check between own devices (XC-1, XC-2): the newest gossip record per authority of an account. A record is
-- opaque to the server: {authority, epoch, counter, sealed} with sealed = CAEAD under the account key of the uploading
-- device's high-water marks and heads. The server keeps one record per (account, authority) and replaces it on every
-- upload; clients ignore counters they have already seen (XC-3), so a server that serves an older record achieves
-- nothing a withheld one would not. The record is not marked sensitive: it reveals at most the positions the server
-- itself served, so app_rw reads it directly for the own account (no audited fetch).
create table app.gossip (
  account_id   uuid   not null,
  authority_id uuid   not null,
  record       bytea  not null check (octet_length(record) between 1 and 131072),
  updated_at   timestamptz not null default now(),
  version      bigint not null default 1,
  primary key (account_id, authority_id),
  -- only registered authorities of the account (RegisterAuthority, CreateAccount) have a slot
  constraint gossip_authority_fkey foreign key (account_id, authority_id) references app.authorities (account_id, id)
);
comment on column app.gossip.record is 'opaque gossip record (spec/07 XC-1), sealed by the client; not sensitive';
create trigger gossip_audit after insert or update or delete on app.gossip
  for each row execute function app.audit('account_id', 'authority_id');
alter table app.gossip enable row level security, force row level security;
create policy owner_all on app.gossip to app_owner using (true) with check (true);

create policy app_rw_read on app.gossip for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.gossip for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.gossip for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id() and app.may('account.write'));
grant select (account_id, authority_id, record, updated_at, version),
      insert (account_id, authority_id, record),
      update (record, updated_at, version) on app.gossip to app_rw;
grant execute on function app.fetch_envelopes(bytea, bigint, integer), app.recovery_account(),
  app.begin_recovery(text), app.fetch_recovery_envelopes() to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 7 Orgs (spec/05 §8)
--
-- The server cannot verify signatures. Vault and org membership is a server-side access mirror that clients maintain
-- from the grants, revokes, add-member and remove-member entries they append; it decides only who may read and write
-- which opaque bytes. Clients enforce the real rules from the validated logs (VL-3, VL-4, OL-3, OL-4).
--
-- Linking rule (consent): an account becomes visible to another only through a shared vault or org. Org membership
-- starts only by redeeming an invitation whose secret the inviter handed out of band; a vault admin may add an
-- account to a vault only if it shares an org with the admin (or is a member of that vault already). Between admitted
-- members any may share a vault with any other, and sharing needs the recipient's account log, so narrowing the reads
-- further would not hide it.
--
-- Roles besides owner, admin and member (SH-1, SH-2):
--   invited  an account that redeemed an invitation but is not a member in the org log yet. It reads only the org
--            log's genesis (to check the OrgRef it pinned and learn the owner) and the owner's account log; it is
--            not linked to the other members: they cannot read its account log (except the org's owners and
--            admins, who compare its safety number before they admit it), it cannot read theirs, and no vault admin
--            can add it to a vault. So a leaked invitation reveals neither the member list nor the members' account
--            logs. The admitting client moves it to "member" after appending add-member.
--   manager  a member that manages a group (OL-3): it may append to the org log (a set-group with unchanged
--            managers), but not change the mirror or create invitations.
----------------------------------------------------------------------------------------------------------------------

create table app.orgs (
  id            uuid primary key,
  owner_account uuid not null references app.accounts,
  created_at    timestamptz not null default now()
);
create trigger orgs_audit after insert or update or delete on app.orgs
  for each row execute function app.audit('id', 'owner_account');
alter table app.orgs enable row level security, force row level security;
create policy owner_all on app.orgs to app_owner using (true) with check (true);

-- Server-side role of an account in an org (mirror of the org log).
create table app.org_members (
  org_id     uuid not null references app.orgs,
  account_id uuid not null references app.accounts,
  role       text not null check (role in ('owner', 'admin', 'manager', 'member', 'invited')),
  created_at timestamptz not null default now(),
  primary key (org_id, account_id)
);
create index org_members_account_idx on app.org_members (account_id);
create trigger org_members_audit after insert or update or delete on app.org_members
  for each row execute function app.audit('org_id', 'account_id', 'role');
alter table app.org_members enable row level security, force row level security;
create policy owner_all on app.org_members to app_owner using (true) with check (true);

-- Invitations to an org: the hash of a secret the inviter's client generated and handed to the invitee out of band.
create table app.org_invites (
  id          uuid  primary key,
  org_id      uuid  not null references app.orgs,
  token_hash  bytea not null check (octet_length(token_hash) = 32),
  created_by  uuid  not null references app.accounts,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  redeemed_by uuid  references app.accounts,
  redeemed_at timestamptz,
  constraint org_invites_redeemed check ((redeemed_by is null) = (redeemed_at is null))
);
create index org_invites_org_idx on app.org_invites (org_id, expires_at);
create trigger org_invites_audit after insert or update or delete on app.org_invites
  for each row execute function app.audit('org_id', 'id', 'redeemed_by');
alter table app.org_invites enable row level security, force row level security;
create policy owner_all on app.org_invites to app_owner using (true) with check (true);

-- Role of the current account in an org, or null; null also while the org's IdP gate refuses the session (section 9).
-- Definer: the org policies call it.
create function app.org_role(p_org uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.org_members m
   where m.org_id = p_org and m.account_id = app.current_account_id()
     and (m.role = 'invited' or app.idp_open(p_org))
$$;

-- The current account's mirror role in an org without the gate: only for presenting a login and reading the mirror
-- (IP-14 exemptions).
create function app.org_member_role(p_org uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.org_members m where m.org_id = p_org and m.account_id = app.current_account_id()
$$;

-- Whether two accounts are both admitted members of some org. Called only from definer functions.
create function app.shares_org(p_a uuid, p_b uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.org_members a join app.org_members b on b.org_id = a.org_id
                  where a.account_id = p_a and b.account_id = p_b
                    and a.role <> 'invited' and b.role <> 'invited')
$$;

-- Whether the current session and p_account are both admitted members of an org whose gate admits the session
-- (app.org_role, IP-14). Called only from definer functions.
create function app.shares_open_org(p_account uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.org_members b
                  where b.account_id = p_account and b.role <> 'invited'
                    and coalesce(app.org_role(b.org_id), 'invited') <> 'invited')
$$;

-- The creator of an org becomes its owner.
create function app.org_add_owner() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.org_members (org_id, account_id, role) values (new.id, new.owner_account, 'owner');
  return null;
end
$$;

create trigger orgs_owner after insert on app.orgs
  for each row execute function app.org_add_owner();
-- Changes the server-side role of a current member of an org the caller owns or administers; null or '' removes
-- it. New members arrive only through invitations. At least one owner remains.
create function app.set_org_member(p_org uuid, p_account uuid, p_role text) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or coalesce(app.org_role(p_org), '') not in ('owner', 'admin') then
    raise exception using errcode = '42501', message = 'not an org admin';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('org-members:' || p_org::text, 0));
  if not exists (select 1 from app.org_members where org_id = p_org and account_id = p_account) then
    raise exception using errcode = 'SY005', message = 'not a member';
  end if;
  if coalesce(p_role, '') = '' then
    delete from app.org_members where org_id = p_org and account_id = p_account;
  else
    update app.org_members set role = p_role where org_id = p_org and account_id = p_account;
  end if;
  if not exists (select 1 from app.org_members where org_id = p_org and role = 'owner') then
    raise exception using errcode = 'SY002', message = 'the org needs an owner';
  end if;
end
$$;

-- Stores an invitation of an org the caller owns or administers, valid 7 days; at most 32 open per org.
create function app.create_org_invite(p_org uuid, p_id uuid, p_hash bytea) returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + interval '7 days';
begin
  if not app.may('vault.write') or coalesce(app.org_role(p_org), '') not in ('owner', 'admin') then
    raise exception using errcode = '42501', message = 'not an org admin';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('org-invites:' || p_org::text, 0));
  if (select count(*) from app.org_invites
       where org_id = p_org and redeemed_at is null and expires_at > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open invitations';
  end if;
  insert into app.org_invites (id, org_id, token_hash, created_by, expires_at)
  values (p_id, p_org, p_hash, app.current_account_id(), v_expires);
  return v_expires;
end
$$;

-- Redeems an open invitation once: the caller becomes an invited account of the org (an admin admits it with
-- add-member and moves it to "member"). A wrong or used secret, or an expired invitation, is "no such invitation".
create function app.redeem_org_invite(p_org uuid, p_hash bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_id uuid;
begin
  if v_me is null or not app.may('vault.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select i.id into v_id from app.org_invites i
   where i.org_id = p_org and i.token_hash = p_hash and i.redeemed_at is null and i.expires_at > now()
   for update;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such invitation';
  end if;
  update app.org_invites set redeemed_by = v_me, redeemed_at = now() where id = v_id;
  insert into app.org_members (org_id, account_id, role) values (p_org, v_me, 'invited')
  on conflict (org_id, account_id) do nothing;
end
$$;

create policy app_rw_read on app.orgs for select to app_rw using (app.org_member_role(id) is not null);
create policy app_rw_insert on app.orgs for insert to app_rw
  with check (owner_account = app.current_account_id() and app.may('vault.write'));
create policy app_rw_read on app.org_members for select to app_rw
  using (account_id = app.current_account_id()
         or app.org_role(org_id) in ('owner', 'admin', 'manager', 'member'));
create policy app_rw_read on app.org_invites for select to app_rw
  using (coalesce(app.org_role(org_id), '') in ('owner', 'admin'));
grant select, insert on app.orgs to app_rw;
grant select on app.org_members to app_rw;
grant select (id, org_id, created_by, created_at, expires_at, redeemed_by, redeemed_at) on app.org_invites to app_rw;
grant execute on function app.org_role(uuid), app.org_member_role(uuid), app.shares_org(uuid, uuid),
  app.set_org_member(uuid, uuid, text), app.create_org_invite(uuid, uuid, bytea),
  app.redeem_org_invite(uuid, bytea) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 8 Vaults and their members (spec/05 §9)
----------------------------------------------------------------------------------------------------------------------

create table app.vaults (
  id            uuid primary key,
  owner_account uuid not null references app.accounts,
  created_at    timestamptz not null default now()
);
create trigger vaults_audit after insert or update or delete on app.vaults
  for each row execute function app.audit('id', 'owner_account');
alter table app.vaults enable row level security, force row level security;
create policy owner_all on app.vaults to app_owner using (true) with check (true);

-- Server-side access list (second layer, mirror of the vault log).
create table app.vault_members (
  vault_id   uuid not null references app.vaults,
  account_id uuid not null references app.accounts,
  role       text not null check (role in ('read', 'write', 'admin')),
  created_at timestamptz not null default now(),
  primary key (vault_id, account_id)
);
create index vault_members_account_idx on app.vault_members (account_id);
create trigger vault_members_audit after insert or update or delete on app.vault_members
  for each row execute function app.audit('vault_id', 'account_id', 'role');
alter table app.vault_members enable row level security, force row level security;
create policy owner_all on app.vault_members to app_owner using (true) with check (true);

-- The position in the vault log of the last accepted change of an account's role in the access mirror (spec/05 RV-9),
-- also for accounts that were removed: a late call that carries a role from an older log must not bring it back. The
-- rows go with the vault and when the account is deleted (AD-3).
create table app.vault_role_positions (
  vault_id   uuid   not null references app.vaults on delete cascade,
  account_id uuid   not null references app.accounts,
  log_seq    bigint not null check (log_seq >= 0),
  primary key (vault_id, account_id)
);
create index vault_role_positions_account_idx on app.vault_role_positions (account_id);
create trigger vault_role_positions_audit after insert or update or delete on app.vault_role_positions
  for each row execute function app.audit('vault_id', 'account_id');
alter table app.vault_role_positions enable row level security, force row level security;
create policy owner_all on app.vault_role_positions to app_owner using (true) with check (true);

-- Role of the current account in a vault, or null; null also while the IdP gate of the vault's org refuses the session
-- (section 9). Definer: the vault_members policy calls it.
create function app.vault_role(p_vault uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.vault_members m
   where m.vault_id = p_vault and m.account_id = app.current_account_id() and app.vault_idp_open(p_vault)
$$;

-- Null for a caller without a role in the vault, so callers test it with "is not true" (a plain "not" would let null
-- through).
create function app.can_write_vault(p_vault uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$ select app.vault_role(p_vault) in ('write', 'admin') and app.may('vault.write') $$;

-- The creator of a vault becomes its admin.
create function app.vault_add_owner() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.vault_members (vault_id, account_id, role) values (new.id, new.owner_account, 'admin');
  return null;
end
$$;

create trigger vaults_owner after insert on app.vaults
  for each row execute function app.vault_add_owner();

-- Sets an account's server-side role in a vault the caller administers; null or '' removes it. A new member must share
-- an org with the caller through the gate (consent through the org invitation). At least one admin remains. p_log_seq
-- is the position in the vault log that the role comes from (RV-9).
create function app.set_vault_member(p_vault uuid, p_account uuid, p_role text, p_log_seq bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me   uuid := app.current_account_id();
  v_last bigint;
begin
  if v_me is null or not app.may('vault.write') or app.vault_role(p_vault) is distinct from 'admin' then
    raise exception using errcode = '42501', message = 'not a vault admin';
  end if;
  perform 1 from app.accounts a where a.id = p_account for key share;
  perform pg_advisory_xact_lock(hashtextextended('vault-members:' || p_vault::text, 0));
  if app.vault_role(p_vault) is distinct from 'admin' then
    raise exception using errcode = '42501', message = 'not a vault admin';
  end if;
  select max(e.seq) into v_last from app.log_entries e where e.log_kind = 'vault' and e.log_id = p_vault;
  if p_log_seq > coalesce(v_last, -1) then
    raise exception using errcode = '23505', message = 'the log does not reach the stated position';
  elsif exists (select 1 from app.vault_role_positions r
                 where r.vault_id = p_vault and r.account_id = p_account and r.log_seq > p_log_seq) then
    raise exception using errcode = '23505', message = 'the role was changed from a later position';
  end if;
  if coalesce(p_role, '') = '' then
    delete from app.vault_members where vault_id = p_vault and account_id = p_account;
  elsif exists (select 1 from app.vault_members where vault_id = p_vault and account_id = p_account) then
    update app.vault_members set role = p_role where vault_id = p_vault and account_id = p_account;
  elsif app.shares_open_org(p_account) then
    insert into app.vault_members (vault_id, account_id, role) values (p_vault, p_account, p_role);
  else
    raise exception using errcode = '42501', message = 'the account shares no org with the caller';
  end if;
  if not exists (select 1 from app.vault_members where vault_id = p_vault and role = 'admin') then
    raise exception using errcode = 'SY002', message = 'the vault needs an admin';
  end if;
  -- An account that does not exist or was deleted is passed over silently: the caller learns nothing about it.
  insert into app.vault_role_positions as r (vault_id, account_id, log_seq)
  select p_vault, a.id, p_log_seq from app.accounts a
   where a.id = p_account and a.deleted_at is null
  on conflict (vault_id, account_id) do update set log_seq = excluded.log_seq where r.log_seq <> excluded.log_seq;
end
$$;

create policy app_rw_read on app.vaults for select to app_rw using (app.vault_role(id) is not null);
create policy app_rw_insert on app.vaults for insert to app_rw
  with check (owner_account = app.current_account_id() and app.may('vault.write'));
create policy app_rw_read on app.vault_members for select to app_rw
  using (account_id = app.current_account_id() or app.vault_role(vault_id) = 'admin');
grant select, insert on app.vaults to app_rw;
grant select on app.vault_members to app_rw;
grant execute on function app.vault_role(uuid), app.can_write_vault(uuid),
  app.set_vault_member(uuid, uuid, text, bigint) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 9 IdP policy (spec/24-idp.md IP-9…IP-20)
--
-- An org whose signed policy has the key idp requires that members' sessions are backed by a recent login at the org's
-- OpenID Connect IdP. The server cannot verify the signed policy, so clients mirror it: app.org_idp holds issuer,
-- client id, max_age and group per org; app.vault_orgs records which vaults belong to such an org (set once by a vault
-- admin, never moved). internal/api verifies a presented ID token (core/oidc, IP-10) against the operator's key sets
-- and stores only the login's expiry per (account, device authority, org) in app.idp_logins and a hash of the IdP
-- subject per (account, org) in app.idp_subjects (IP-11, IP-12).
--
-- The gate (IP-14) lives in the role functions: app.org_role and app.vault_role return null for a session whose
-- (account, authority) has no unexpired login for a mirrored org (and for the vaults linked to it), so every policy
-- and definer function that asks them treats the account as without a role. An invited account is not gated: it
-- reads only the org log's genesis, which it needs to pin the org before it is admitted (and it cannot log in yet).
-- Machine sessions have no account identity and never reach these functions; the account logs of co-members
-- (app.shares_org) are exempt. A malicious server ignores all of this (IP-3); it is access control against stolen
-- sessions and for offboarding, not part of the confidentiality argument.
----------------------------------------------------------------------------------------------------------------------

create table app.org_idp (
  org_id     uuid        primary key references app.orgs on delete cascade,
  issuer     text        not null check (octet_length(issuer) between 1 and 255),
  client_id  text        not null check (octet_length(client_id) between 1 and 255),
  max_age    integer     not null check (max_age between 3600 and 604800),
  grp        text        not null check (octet_length(grp) <= 255),
  policy_seq bigint      not null check (policy_seq >= 0),
  updated_at timestamptz not null default now()
);
create trigger org_idp_audit after insert or update or delete on app.org_idp
  for each row execute function app.audit('org_id');
alter table app.org_idp enable row level security, force row level security;
create policy owner_all on app.org_idp to app_owner using (true) with check (true);

create table app.vault_orgs (
  vault_id   uuid        primary key references app.vaults on delete cascade,
  org_id     uuid        not null references app.orgs on delete cascade,
  created_at timestamptz not null default now()
);
create index vault_orgs_org_idx on app.vault_orgs (org_id);
create trigger vault_orgs_audit after insert or update or delete on app.vault_orgs
  for each row execute function app.audit('vault_id', 'org_id');
alter table app.vault_orgs enable row level security, force row level security;
create policy owner_all on app.vault_orgs to app_owner using (true) with check (true);

create table app.idp_logins (
  account_id   uuid        not null,
  authority_id uuid        not null,
  org_id       uuid        not null,
  valid_until  timestamptz not null,
  primary key (account_id, authority_id, org_id),
  foreign key (account_id, authority_id) references app.authorities (account_id, id) on delete cascade,
  foreign key (org_id, account_id) references app.org_members (org_id, account_id) on delete cascade
);
create index idp_logins_org_idx on app.idp_logins (org_id);
create trigger idp_logins_audit after insert or update or delete on app.idp_logins
  for each row execute function app.audit('account_id', 'authority_id', 'org_id');
alter table app.idp_logins enable row level security, force row level security;
create policy owner_all on app.idp_logins to app_owner using (true) with check (true);

create table app.idp_subjects (
  account_id uuid  not null,
  org_id     uuid  not null,
  subject    bytea not null check (octet_length(subject) = 32),
  primary key (account_id, org_id),
  foreign key (org_id, account_id) references app.org_members (org_id, account_id) on delete cascade
);
create trigger idp_subjects_audit after insert or update or delete on app.idp_subjects
  for each row execute function app.audit('account_id', 'org_id');
alter table app.idp_subjects enable row level security, force row level security;
create policy owner_all on app.idp_subjects to app_owner using (true) with check (true);

-- Whether the current session may act in org p_org under its mirror (IP-14): no mirror, or an unexpired login of
-- the session's (account, authority).
create function app.idp_open(p_org uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select not exists (select 1 from app.org_idp i where i.org_id = p_org)
      or exists (select 1 from app.idp_logins l
                  where l.org_id = p_org and l.account_id = app.current_account_id()
                    and l.authority_id = app.current_authority_id() and l.valid_until > now())
$$;

-- Whether the current session may use vault p_vault: not linked to an org, or the org is open (IP-14).
create function app.vault_idp_open(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select coalesce((select app.idp_open(v.org_id) from app.vault_orgs v where v.vault_id = p_vault), true)
$$;

-- Whether the current account is a member of vault p_vault (any role, without the gate): link rows are readable for
-- members.
create function app.vault_idp_member(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.vault_members m where m.vault_id = p_vault and m.account_id = app.current_account_id())
$$;

-- Whether the current session is refused in org p_org by the gate (for the API's explicit error): the account is
-- a member past the invitation, the org has a mirror and the session holds no unexpired login.
create function app.idp_gated(p_org uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(app.org_member_role(p_org), 'invited') <> 'invited' and not app.idp_open(p_org)
$$;

-- Whether the vault is linked to an org whose gate refuses the current session (an admitted member without an
-- unexpired login, IP-14). Definer: the link rows are readable only for vault members.
create function app.vault_idp_gated(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select coalesce((select app.idp_gated(v.org_id) from app.vault_orgs v where v.vault_id = p_vault), false)
$$;

-- The org of a linked vault the current account is a member of (for the API's explicit error), or null.
create function app.vault_idp_org(p_vault uuid) returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select v.org_id from app.vault_orgs v
    join app.vault_members m on m.vault_id = v.vault_id and m.account_id = app.current_account_id()
   where v.vault_id = p_vault
$$;

-- Sets the mirror of an org (IP-15): owners and admins only, through the gate. A change of issuer, client id, max_age
-- or group ends every login of the org; a change of issuer also every subject binding. The mirror never goes back to an
-- older policy position (SY001); the same position is allowed: an owner or admin repairs a mirror that differs from the
-- signed policy at that position. policy_seq stays a hint the server cannot verify (IP-3): a logged-in admin can claim
-- the current position with other values; honest clients are not affected (IP-17).
create function app.set_org_idp(p_org uuid, p_issuer text, p_client text, p_max_age integer, p_group text,
                                           p_seq bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_old app.org_idp;
  v_had boolean;
begin
  if not app.may('vault.write') or coalesce(app.org_role(p_org), '') not in ('owner', 'admin') then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  select * into v_old from app.org_idp where org_id = p_org for update;
  v_had := found;
  if v_had and p_seq < v_old.policy_seq then
    raise exception using errcode = 'SY001', message = 'older policy position than the mirror';
  end if;
  if v_had and (v_old.issuer, v_old.client_id, v_old.max_age, v_old.grp)
                is not distinct from (p_issuer, p_client, p_max_age, p_group) then
    update app.org_idp set policy_seq = p_seq, updated_at = now() where org_id = p_org;
    return;
  end if;
  insert into app.org_idp (org_id, issuer, client_id, max_age, grp, policy_seq)
  values (p_org, p_issuer, p_client, p_max_age, p_group, p_seq)
  on conflict (org_id) do update set issuer = excluded.issuer, client_id = excluded.client_id,
    max_age = excluded.max_age, grp = excluded.grp, policy_seq = excluded.policy_seq, updated_at = now();
  delete from app.idp_logins where org_id = p_org;
  if v_had and v_old.issuer is distinct from p_issuer then
    delete from app.idp_subjects where org_id = p_org;
  end if;
end
$$;

-- Drops the mirror of an org (IP-15) with its logins and subject bindings: owners and admins only, through the gate.
create function app.clear_org_idp(p_org uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or coalesce(app.org_role(p_org), '') not in ('owner', 'admin') then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  delete from app.org_idp where org_id = p_org;
  if not found then
    raise exception using errcode = 'SY005', message = 'no IdP mirror';
  end if;
  delete from app.idp_logins where org_id = p_org;
  delete from app.idp_subjects where org_id = p_org;
end
$$;

-- Links an org-owned vault to its org (IP-15): a vault admin that is an admitted member of the org, once; linking
-- it again to the same org is a no-op, to another org a conflict.
create function app.link_vault_org(p_vault uuid, p_org uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or app.vault_role(p_vault) is distinct from 'admin'
     or coalesce(app.org_role(p_org), 'invited') = 'invited' then
    raise exception using errcode = '42501', message = 'vault admins of the org only';
  end if;
  insert into app.vault_orgs (vault_id, org_id) values (p_vault, p_org) on conflict (vault_id) do nothing;
  if not exists (select 1 from app.vault_orgs where vault_id = p_vault and org_id = p_org) then
    raise exception using errcode = '23505', message = 'vault linked to another org';
  end if;
end
$$;

-- Records a login that internal/api verified (IP-9…IP-12) against the mirror values p_issuer, p_client, p_max_age and
-- p_group: only a device-authority session of an admitted member, only while the mirror's row (locked until the
-- transaction ends) still has exactly these values, so a concurrent app.set_org_idp either ends this login with all
-- others or is seen by it (SY005). The first login binds the subject, another subject is refused (SY011). The expiry is
-- capped at now + max_age. Returns the stored expiry.
create function app.put_idp_login(p_org uuid, p_issuer text, p_client text, p_max_age integer, p_group text,
                                  p_subject bytea, p_valid_until timestamptz) returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_authority uuid := app.current_authority_id();
  v_idp app.org_idp;
  v_until timestamptz;
begin
  if v_me is null or v_authority is null or not app.may('vault.read')
     or coalesce(app.org_member_role(p_org), 'invited') = 'invited' then
    raise exception using errcode = '42501', message = 'device sessions of org members only';
  end if;
  select * into v_idp from app.org_idp where org_id = p_org for share;
  if not found or (v_idp.issuer, v_idp.client_id, v_idp.max_age, v_idp.grp)
                  is distinct from (p_issuer, p_client, p_max_age, p_group) then
    raise exception using errcode = 'SY005', message = 'no such IdP mirror';
  end if;
  insert into app.idp_subjects (account_id, org_id, subject) values (v_me, p_org, p_subject)
  on conflict (account_id, org_id) do nothing;
  if not exists (select 1 from app.idp_subjects
                  where account_id = v_me and org_id = p_org and subject = p_subject) then
    raise exception using errcode = 'SY011', message = 'another IdP subject is bound';
  end if;
  v_until := least(p_valid_until, now() + make_interval(secs => v_idp.max_age));
  if v_until <= now() then
    raise exception using errcode = 'SY011', message = 'login already expired';
  end if;
  insert into app.idp_logins (account_id, authority_id, org_id, valid_until)
  values (v_me, v_authority, p_org, v_until)
  on conflict (account_id, authority_id, org_id) do update set valid_until = excluded.valid_until;
  return v_until;
end
$$;

-- Removes the subject binding of a member (IP-12): owners and admins only, through the gate.
create function app.reset_idp_subject(p_org uuid, p_account uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or coalesce(app.org_role(p_org), '') not in ('owner', 'admin') then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  delete from app.idp_subjects where org_id = p_org and account_id = p_account;
  if not found then
    raise exception using errcode = 'SY005', message = 'no subject bound';
  end if;
end
$$;

-- Operator escape (symbolon-admin idp-clear, IP-15): drops the mirror of an org without any account identity.
create function app.operator_clear_org_idp(p_org uuid) returns boolean
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.idp_logins where org_id = p_org;
  delete from app.idp_subjects where org_id = p_org;
  delete from app.org_idp where org_id = p_org;
  return found;
end
$$;

-- The mirror is readable by the org's admitted members (needed to log in, IP-14 exemption).
create policy app_rw_read on app.org_idp for select to app_rw
  using (app.may('vault.read') and coalesce(app.org_member_role(org_id), 'invited') <> 'invited');
-- Links are readable for the vaults the caller is a member of.
create policy app_rw_read on app.vault_orgs for select to app_rw
  using (app.may('vault.read') and app.vault_idp_member(vault_id));
-- Own logins; owners and admins (through the gate) read the logins of their org (the offboarding hint, IP-19).
create policy app_rw_read on app.idp_logins for select to app_rw
  using (app.may('vault.read') and (account_id = app.current_account_id()
                                    or coalesce(app.org_role(org_id), '') in ('owner', 'admin')));
create policy app_rw_read on app.idp_subjects for select to app_rw
  using (app.may('vault.read') and account_id = app.current_account_id());
grant select on app.org_idp, app.vault_orgs, app.idp_logins, app.idp_subjects to app_rw;
grant execute on function app.idp_open(uuid), app.vault_idp_open(uuid), app.vault_idp_member(uuid),
  app.idp_gated(uuid), app.vault_idp_gated(uuid), app.vault_idp_org(uuid),
  app.set_org_idp(uuid, text, text, integer, text, bigint), app.clear_org_idp(uuid), app.link_vault_org(uuid, uuid),
  app.put_idp_login(uuid, text, text, integer, text, bytea, timestamptz), app.reset_idp_subject(uuid, uuid) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 10 TK envelopes for vault members and machines (spec/02 §10 op "tk"), written by vault admins
----------------------------------------------------------------------------------------------------------------------

-- Addressed to member accounts of a vault.
create table app.vault_envelopes (
  seq            bigint generated always as identity primary key, -- sync cursor
  vault_id       uuid   not null references app.vaults,
  account_id     uuid   not null references app.accounts,
  id             uuid   not null,
  log_seq        bigint not null check (log_seq >= 0),
  payload        bytea  not null check (octet_length(payload) between 1 and 327680),
  sender_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  constraint vault_envelopes_id_key unique (account_id, id)
);
create index vault_envelopes_recipient_idx on app.vault_envelopes (account_id, vault_id, seq);
comment on column app.vault_envelopes.payload
  is 'sensitive: ciphertext, read only through app.fetch_vault_envelopes (audited per envelope)';
create trigger vault_envelopes_audit after insert or update or delete on app.vault_envelopes
  for each row execute function app.audit('vault_id', 'account_id', 'id');
alter table app.vault_envelopes enable row level security, force row level security;
create policy owner_all on app.vault_envelopes to app_owner using (true) with check (true);

-- A member's own rows are gated like everything else of the vault (IP-14).
create policy app_rw_read on app.vault_envelopes for select to app_rw
  using ((account_id = app.current_account_id() and app.vault_idp_open(vault_id))
         or app.vault_role(vault_id) = 'admin');
create policy app_rw_insert on app.vault_envelopes for insert to app_rw
  with check (sender_account = app.current_account_id() and app.vault_role(vault_id) = 'admin'
              and app.may('vault.write')
              and exists (select 1 from app.vault_members m
                           where m.vault_id = vault_envelopes.vault_id and m.account_id = vault_envelopes.account_id));
grant select (seq, vault_id, account_id, id, log_seq, sender_account, created_at),
      insert (vault_id, account_id, id, log_seq, payload, sender_account) on app.vault_envelopes to app_rw;

-- TK envelopes of the current account in a vault it is a member of, after a cursor, audited per envelope.
create function app.fetch_vault_envelopes(p_vault uuid, p_after bigint, p_limit integer)
returns table (seq bigint, id uuid, log_seq bigint, payload bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_account uuid := app.current_account_id();
begin
  if v_account is null or app.vault_role(p_vault) is null or not app.may('vault.read') then
    return;
  end if;
  return query
    with hit as (
      select e.seq, e.id, e.log_seq, e.payload from app.vault_envelopes e
       where e.account_id = v_account and e.vault_id = p_vault and e.seq > p_after
       order by e.seq limit least(greatest(p_limit, 1), 65)),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key)
      select v_account, 'vault_envelopes', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'account_id', v_account, 'id', h.id) from hit h)
    select h.seq, h.id, h.log_seq, h.payload from hit h order by h.seq;
end
$$;

-- Server-side read access of a machine to a vault (second layer; the vault-log grant is what machines check).
create table app.machine_grants (
  vault_id   uuid not null references app.vaults,
  machine_id uuid not null references app.machines,
  created_at timestamptz not null default now(),
  primary key (vault_id, machine_id)
);
create index machine_grants_machine_idx on app.machine_grants (machine_id);
create trigger machine_grants_audit after insert or update or delete on app.machine_grants
  for each row execute function app.audit('vault_id', 'machine_id');
alter table app.machine_grants enable row level security, force row level security;
create policy owner_all on app.machine_grants to app_owner using (true) with check (true);

-- Whether the current machine session may read the vault, the one check behind every read of a machine session (log,
-- heads, blobs, envelopes, the list of its grants): granted, created by the machine's account, and that account still a
-- member, in any role (MA-4…MA-6): app.vaults.owner_account never changes, but another admin can remove the creator.
-- The raw membership is read, not app.vault_role: machine sessions are exempt from the IdP gate (spec/24 IP-14).
create function app.machine_vault(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.machine_grants g
                   join app.vaults v on v.id = g.vault_id
                   join app.vault_members m on m.vault_id = v.id and m.account_id = v.owner_account
                  where g.vault_id = p_vault and g.machine_id = app.current_machine()
                    and v.owner_account = app.machine_account())
$$;

create policy app_rw_read on app.machine_grants for select to app_rw
  using ((machine_id = app.current_machine() and app.may('machine.read'))
         or app.vault_role(vault_id) = 'admin');
create policy app_rw_insert on app.machine_grants for insert to app_rw
  with check (app.vault_role(vault_id) = 'admin' and app.may('vault.write')
              and exists (select 1 from app.machines m
                           where m.id = machine_id and m.account_id = app.current_account_id()
                             and m.revoked_at is null));
grant select, insert on app.machine_grants to app_rw;

-- Addressed to machines, read by the machine.
create table app.machine_envelopes (
  seq        bigint generated always as identity primary key, -- sync cursor
  vault_id   uuid   not null,
  machine_id uuid   not null,
  id         uuid   not null,
  log_seq    bigint not null check (log_seq >= 0),
  payload    bytea  not null check (octet_length(payload) between 1 and 327680),
  created_at timestamptz not null default now(),
  constraint machine_envelopes_id_key unique (machine_id, id),
  constraint machine_envelopes_grant_fkey foreign key (vault_id, machine_id)
    references app.machine_grants (vault_id, machine_id)
);
create index machine_envelopes_machine_idx on app.machine_envelopes (machine_id, vault_id, seq);
comment on column app.machine_envelopes.payload
  is 'sensitive: ciphertext, read only through app.fetch_machine_envelopes (audited per envelope)';
create trigger machine_envelopes_audit after insert or update or delete on app.machine_envelopes
  for each row execute function app.audit('vault_id', 'machine_id', 'id');
alter table app.machine_envelopes enable row level security, force row level security;
create policy owner_all on app.machine_envelopes to app_owner using (true) with check (true);

create policy app_rw_read on app.machine_envelopes for select to app_rw
  using (app.vault_role(vault_id) = 'admin');
create policy app_rw_insert on app.machine_envelopes for insert to app_rw
  with check (app.vault_role(vault_id) = 'admin' and app.may('vault.write'));
grant select (seq, vault_id, machine_id, id, log_seq, created_at),
      insert (vault_id, machine_id, id, log_seq, payload) on app.machine_envelopes to app_rw;

-- TK envelopes of the current machine for a granted vault after a cursor, audited per envelope; the audit row names the
-- vault, so that its admins see the fetch (AU-4).
create function app.fetch_machine_envelopes(p_vault uuid, p_after bigint, p_limit integer)
returns table (seq bigint, id uuid, log_seq bigint, payload bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_machine uuid := app.current_machine();
begin
  if not app.machine_vault(p_vault) or not app.may('machine.read') then
    return;
  end if;
  return query
    with hit as (
      select e.seq, e.id, e.log_seq, e.payload from app.machine_envelopes e
       where e.machine_id = v_machine and e.vault_id = p_vault and e.seq > p_after
       order by e.seq limit least(greatest(p_limit, 1), 65)),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select null, 'machine_envelopes', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'machine_id', v_machine, 'id', h.id),
             jsonb_build_object('machine', v_machine)
        from hit h)
    select h.seq, h.id, h.log_seq, h.payload from hit h order by h.seq;
end
$$;

grant execute on function app.fetch_vault_envelopes(uuid, bigint, integer), app.machine_vault(uuid),
  app.fetch_machine_envelopes(uuid, bigint, integer) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 11 Signed logs (spec/03) and vault heads (spec/04 §2)
--
-- One write per position, no gaps (primary key and the chain triggers). The log and the head chain of a vault are also
-- checked against each other in one step (spec/04 SY-10). An entry that ends a right names the last head of the vault
-- (03 §5.1), and a head names its position in the log. If the two cross, clients that saw the head first and clients
-- that saw the entry first would disagree for good. The server therefore stores both values as the client states them,
-- next to the opaque objects, and compares them:
--   * an entry that names a head is stored only while the chain ends exactly at that head (-1: only while it is empty);
--   * a head for position p with number n is stored only if for every stored entry at q that names head s:
--     q > p => n <= s, and n = s => the same hash; q <= p => n > s.
-- All entries that name a head are compared, not only the two around p: after a backup that lost heads the end of the
-- chain, and with it s, can be lower than in an older entry. There is one such entry per change that ends a right.
--
-- Both triggers take one lock per vault ("vault-chain:<id>") and read after they hold it: in a volatile function under
-- read committed every statement sees what was committed when it starts, so the second of two concurrent writers sees
-- the first. The account row comes first, as in the erasure and in app.put_item_blobs: the foreign key of the author
-- would take it after the lock, while the erasure holds it and waits for the vault's rows. No transaction takes the
-- lock of the chains together with the one of the memberships or the rows of the quotas.
--
-- A refusal is 23505, like a position that is taken: an ordinary lost race. The client syncs and tries again.
----------------------------------------------------------------------------------------------------------------------

create table app.log_entries (
  log_kind       text   not null check (log_kind in ('account', 'org', 'vault')),
  log_id         uuid   not null,
  seq            bigint not null check (seq >= 0),
  prev_hash      bytea  check (octet_length(prev_hash) = 32),
  entry_hash     bytea  not null check (octet_length(entry_hash) = 32),
  entry          bytea  not null check (octet_length(entry) between 1 and 1048576),
  author_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  bound_seq      bigint,
  bound_hash     bytea,
  primary key (log_kind, log_id, seq),
  constraint log_entries_genesis check ((seq = 0) = (prev_hash is null)),
  constraint log_entries_bound check (
    (bound_seq is null and bound_hash is null)
    or (log_kind = 'vault' and bound_seq = -1 and bound_hash is null)
    or (log_kind = 'vault' and bound_seq >= 0 and bound_hash is not null and octet_length(bound_hash) = 32))
);
create index log_entries_bound_idx on app.log_entries (log_id, seq) where bound_seq is not null;
comment on column app.log_entries.bound_seq
  is 'number of the head that a vault-log entry names, as stated by the client; -1: the empty chain, null: none';
create trigger log_entries_audit after insert or update or delete on app.log_entries
  for each row execute function app.audit('log_kind', 'log_id', 'seq');
alter table app.log_entries enable row level security, force row level security;
create policy owner_all on app.log_entries to app_owner using (true) with check (true);

create table app.vault_heads (
  vault_id       uuid   not null references app.vaults,
  seq            bigint not null check (seq >= 0),
  prev_hash      bytea  check (octet_length(prev_hash) = 32),
  head_hash      bytea  not null check (octet_length(head_hash) = 32),
  head           bytea  not null check (octet_length(head) between 1 and 65536),
  author_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  log_seq        bigint not null constraint vault_heads_log_seq check (log_seq >= 0),
  primary key (vault_id, seq),
  constraint vault_heads_first check ((seq = 0) = (prev_hash is null))
);
comment on column app.vault_heads.log_seq
  is 'position in the vault log that the head names, as stated by the client';
create trigger vault_heads_audit after insert or update or delete on app.vault_heads
  for each row execute function app.audit('vault_id', 'seq');
alter table app.vault_heads enable row level security, force row level security;
create policy owner_all on app.vault_heads to app_owner using (true) with check (true);

-- Write rules shared by the RLS policies and the continuity triggers. Org logs are written by the server-side owners,
-- admins and group managers of the org.
create function app.can_write_log(p_kind text, p_log uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select (p_kind = 'account' and p_log = app.current_account_id() and app.may('account.write'))
      or (p_kind = 'vault' and app.vault_role(p_log) = 'admin' and app.may('vault.write'))
      or (p_kind = 'org' and app.org_role(p_log) in ('owner', 'admin', 'manager') and app.may('vault.write'))
$$;

-- Serialises the two chains of a vault for the rest of the transaction. Called only from the triggers below.
create function app.lock_vault_chains(p_vault uuid) returns void
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform 1 from app.accounts a where a.id = app.current_account_id() and a.deleted_at is null for key share;
  if not found then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('vault-chain:' || p_vault::text, 0));
end
$$;

-- Continuity: seq n > 0 needs seq n - 1 with entry_hash = prev_hash; a vault-log entry that names a head: the chain
-- ends there (SY-10). Definer, so the check does not depend on read privileges; it runs only for callers that may
-- write.
create function app.check_log_chain() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_seq  bigint;
  v_hash bytea;
begin
  if app.can_write_log(new.log_kind, new.log_id) is not true then -- null for a stranger
    return new; -- the RLS policy rejects the row; no hint about existing positions, no wait for the lock
  end if;
  if new.log_kind = 'vault' then
    perform app.lock_vault_chains(new.log_id);
  end if;
  if new.seq > 0 and not exists (
       select 1 from app.log_entries p
        where p.log_kind = new.log_kind and p.log_id = new.log_id and p.seq = new.seq - 1
          and p.entry_hash = new.prev_hash) then
    raise exception using errcode = 'SY001', message = 'entry does not continue the log';
  end if;
  if new.log_kind = 'vault' and new.bound_seq is not null then
    select h.seq, h.head_hash into v_seq, v_hash from app.vault_heads h
     where h.vault_id = new.log_id order by h.seq desc limit 1;
    if coalesce(v_seq, -1) <> new.bound_seq or v_hash is distinct from new.bound_hash then
      raise exception using errcode = '23505', message = 'the entry does not name the end of the head chain';
    end if;
  end if;
  return new;
end
$$;

create trigger log_entries_chain before insert on app.log_entries
  for each row execute function app.check_log_chain();

-- Continuity of the head chain, and the head against the entries that name one (SY-10).
create function app.check_head_chain() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if app.can_write_vault(new.vault_id) is not true then
    return new;
  end if;
  perform app.lock_vault_chains(new.vault_id);
  if new.seq > 0 and not exists (
       select 1 from app.vault_heads p
        where p.vault_id = new.vault_id and p.seq = new.seq - 1 and p.head_hash = new.prev_hash) then
    raise exception using errcode = 'SY001', message = 'head does not continue the chain';
  end if;
  if exists (select 1 from app.log_entries e
              where e.log_kind = 'vault' and e.log_id = new.vault_id and e.bound_seq is not null
                and case when e.seq > new.log_seq
                         then new.seq > e.bound_seq or (new.seq = e.bound_seq and new.head_hash <> e.bound_hash)
                         else new.seq <= e.bound_seq end) then
    raise exception using errcode = '23505', message = 'the head contradicts an entry of the log that names a head';
  end if;
  return new;
end
$$;

create trigger vault_heads_chain before insert on app.vault_heads
  for each row execute function app.check_head_chain();

-- Whether the current account may read the log of another account (SH-2): co-member of a vault, both admitted to an
-- org, an owner or admin of an org to which the other account is invited, or the other account authored log entries or
-- heads in one of the caller's vaults or orgs (a removed member's earlier objects stay verifiable; in an org the caller
-- is only invited to: its genesis). Also a deleted account that was once a member of a vault or org the caller belongs
-- to (AD-5: those logs can name it).
create function app.may_read_account(p_account uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  with me as (select app.current_account_id() as id)
  select exists (select 1 from me where me.id is not null and (
           exists (select 1 from app.vault_members a join app.vault_members b on b.vault_id = a.vault_id
                    where a.account_id = me.id and b.account_id = p_account)
        or app.shares_org(me.id, p_account)
        or exists (select 1 from app.org_members a join app.org_members b on b.org_id = a.org_id
                    where a.account_id = me.id and a.role in ('owner', 'admin')
                      and b.account_id = p_account and b.role = 'invited')
        or exists (select 1 from app.vault_members m join app.log_entries e
                     on e.log_kind = 'vault' and e.log_id = m.vault_id
                    where m.account_id = me.id and e.author_account = p_account)
        or exists (select 1 from app.org_members m join app.log_entries e
                     on e.log_kind = 'org' and e.log_id = m.org_id
                    where m.account_id = me.id and e.author_account = p_account
                      and (m.role <> 'invited' or e.seq = 0))
        or exists (select 1 from app.vault_members m join app.vault_heads h on h.vault_id = m.vault_id
                    where m.account_id = me.id and h.author_account = p_account)
        or exists (select 1 from app.accounts d
                     join app.past_members t on t.account_id = d.id
                     join app.vault_members m on m.vault_id = t.vault_id
                    where d.id = p_account and d.deleted_at is not null and m.account_id = me.id)
        or exists (select 1 from app.accounts d
                     join app.past_members t on t.account_id = d.id
                     join app.org_members m on m.org_id = t.org_id
                    where d.id = p_account and d.deleted_at is not null and m.account_id = me.id
                      and m.role <> 'invited')))
$$;

-- The vaults whose log and heads the current session may read: those in which its account has a role (as app.vault_role
-- says, the IdP gate included), or those granted to its machine.
create function app.readable_vaults() returns uuid[]
language sql stable security definer set search_path = app, pg_temp
as $$
  select coalesce(array_agg(v.vault_id), '{}') from (
    select m.vault_id from app.vault_members m left join app.vault_orgs o on o.vault_id = m.vault_id
     where m.account_id = app.current_account_id() and (o.org_id is null or app.idp_open(o.org_id))
       and app.may('vault.read')
    union all
    select g.vault_id from app.machine_grants g
     where g.machine_id = app.current_machine() and app.machine_vault(g.vault_id) and app.may('machine.read')) v
$$;

-- A scalar subquery runs once per statement, a bare function call once per row. Other accounts' logs are read through
-- app.fetch_peer_log (section 16).
create policy app_rw_read on app.log_entries for select to app_rw
  using ((log_kind = 'account' and log_id = (select app.current_account_id()) and (select app.may('account.read')))
         or (log_kind = 'account' and log_id = (select app.recovery_account()))
         or (log_kind = 'account' and log_id = (select app.machine_account()) and (select app.may('machine.read')))
         or (log_kind = 'vault' and log_id = any ((select app.readable_vaults())::uuid[]))
         or (log_kind = 'org' and (select app.may('vault.read'))
             and app.org_member_role(log_id) in ('owner', 'admin', 'manager', 'member'))
         or (log_kind = 'org' and (select app.may('vault.read')) and seq = 0
             and app.org_member_role(log_id) = 'invited'));
create policy app_rw_insert on app.log_entries for insert to app_rw
  with check (author_account = app.current_account_id() and app.can_write_log(log_kind, log_id));
create policy app_rw_read on app.vault_heads for select to app_rw
  using (vault_id = any ((select app.readable_vaults())::uuid[]));
create policy app_rw_insert on app.vault_heads for insert to app_rw
  with check (author_account = app.current_account_id() and app.can_write_vault(vault_id));
grant select, insert on app.log_entries, app.vault_heads to app_rw;
grant execute on function app.can_write_log(text, uuid), app.readable_vaults() to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 12 Former members (spec/05 SH-2a, SH-2b)
--
-- A vault log names every account it ever granted (VL-3 resolves the grantee's account log to validate the grant,
-- even after a revoke), an org log every account it ever added. A fresh device could not validate them if it could not
-- read those account logs. So former members keep a readable prefix; nothing written after they left (devices,
-- rotations, recovery changes) reaches the others:
--   * SH-2a: two accounts that stopped sharing any vault and any org keep reading each other's account log up to its
--     length at that moment (app.former_peers, in both directions). No new information flows, and the consent was given
--     when they shared.
--   * SH-2b: every current member of a vault (any role), also one that joined later, reads a former member's account log
--     up to its length when that membership ended (app.former_vault_members). The vault log names the account anyway,
--     and the account consented to the vault's members by being one.
-- A cut-off only grows (they may share and stop sharing again). The readable prefix is the largest that applies
-- (app.former_peer_upto).
--
-- "Sharing" is the mirror relation of SH-2: a common vault (any role) or a common org in which both are admitted (role
-- other than invited). It is checked when a vault membership is deleted, or an admitted org membership is deleted or
-- turned into an invitation. Race-free:
--   * one transaction-scoped advisory lock ("sharing-ends") serialises the end-of-sharing checks, so of two
--     concurrent removals that together end the sharing, the second sees the first (read committed: each statement
--     after the lock takes a new snapshot) and records the pair;
--   * appends to an account log take the advisory lock "account-log:<id>", and the recording takes it before it counts
--     the entries: an append in flight is either counted or waits until the sharing has ended, so no entry a co-member
--     could read while still sharing lies beyond its cut-off.
-- Sharing again restores the normal rules (the full log; the row stays and only matters once they stop again). A
-- deleted account is governed by AD-5 alone: its rows go when deleted_at is set.
--
-- The runtime role neither reads nor writes the two tables. GetPeerAccountLog tells the caller that it reads a prefix
-- (independent of whether the account's log continued).
----------------------------------------------------------------------------------------------------------------------

create table app.former_peers (
  reader_account uuid        not null references app.accounts,
  account_id     uuid        not null references app.accounts,
  upto           bigint      not null check (upto >= 0),
  ended_at       timestamptz not null default now(),
  primary key (reader_account, account_id),
  constraint former_peers_other check (reader_account <> account_id)
);
create index former_peers_account_idx on app.former_peers (account_id);
create trigger former_peers_audit after insert or update or delete on app.former_peers
  for each row execute function app.audit('reader_account', 'account_id');
alter table app.former_peers enable row level security, force row level security;
create policy owner_all on app.former_peers to app_owner using (true) with check (true);

create table app.former_vault_members (
  vault_id   uuid        not null references app.vaults on delete cascade,
  account_id uuid        not null references app.accounts,
  upto       bigint      not null check (upto >= 0),
  ended_at   timestamptz not null default now(),
  primary key (vault_id, account_id)
);
create index former_vault_members_account_idx on app.former_vault_members (account_id);
create trigger former_vault_members_audit after insert or update or delete on app.former_vault_members
  for each row execute function app.audit('vault_id', 'account_id');
alter table app.former_vault_members enable row level security, force row level security;
create policy owner_all on app.former_vault_members to app_owner using (true) with check (true);

-- Appends to an account log are serialised with the recording of cut-offs (app.end_sharing).
create function app.lock_account_log() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('account-log:' || new.log_id::text, 0));
  return new;
end
$$;

create trigger log_entries_account_lock before insert on app.log_entries
  for each row when (new.log_kind = 'account') execute function app.lock_account_log();
-- The number of entries of an account log. Called only from app.end_sharing.
create function app.account_log_length(p_account uuid) returns bigint
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(max(e.seq) + 1, 0) from app.log_entries e where e.log_kind = 'account' and e.log_id = p_account
$$;

-- Whether two accounts share a vault (mirror membership, any role) or are both admitted members of an org (SH-2).
create function app.shares_any(p_a uuid, p_b uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.vault_members a join app.vault_members b on b.vault_id = a.vault_id
                  where a.account_id = p_a and b.account_id = p_b)
      or app.shares_org(p_a, p_b)
$$;

-- Records that two accounts stopped sharing, if they did: each keeps reading the other's account log up to its
-- current length (SH-2a). Runs inside the membership triggers, as the owner role (memberships change only through
-- definer functions and symbolon-admin).
create function app.end_sharing(p_a uuid, p_b uuid) returns void
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('sharing-ends', 0));
  if app.shares_any(p_a, p_b) then
    return;
  end if;
  perform pg_advisory_xact_lock(hashtextextended('account-log:' || least(p_a, p_b)::text, 0));
  perform pg_advisory_xact_lock(hashtextextended('account-log:' || greatest(p_a, p_b)::text, 0));
  insert into app.former_peers as f (reader_account, account_id, upto)
  values (p_a, p_b, app.account_log_length(p_b)), (p_b, p_a, app.account_log_length(p_a))
  on conflict (reader_account, account_id) do update set upto = greatest(f.upto, excluded.upto), ended_at = now();
end
$$;

-- A vault membership ended: record the vault cut-off (SH-2b) if other members remain, then check every remaining
-- member for the end of the sharing (SH-2a).
create function app.vault_member_left() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_peer uuid;
begin
  perform pg_advisory_xact_lock(hashtextextended('sharing-ends', 0));
  if exists (select 1 from app.vault_members m where m.vault_id = old.vault_id and m.account_id <> old.account_id) then
    perform pg_advisory_xact_lock(hashtextextended('account-log:' || old.account_id::text, 0));
    insert into app.former_vault_members as f (vault_id, account_id, upto)
    values (old.vault_id, old.account_id, app.account_log_length(old.account_id))
    on conflict (vault_id, account_id) do update set upto = greatest(f.upto, excluded.upto), ended_at = now();
  end if;
  for v_peer in select m.account_id from app.vault_members m
                 where m.vault_id = old.vault_id and m.account_id <> old.account_id order by m.account_id loop
    perform app.end_sharing(old.account_id, v_peer);
  end loop;
  return null;
end
$$;

create trigger vault_members_left after delete on app.vault_members
  for each row execute function app.vault_member_left();
-- An admitted org membership ended (deleted, or turned into an invitation): check every remaining admitted member.
create function app.org_member_left() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_peer uuid;
begin
  for v_peer in select m.account_id from app.org_members m
                 where m.org_id = old.org_id and m.account_id <> old.account_id and m.role <> 'invited'
                 order by m.account_id loop
    perform app.end_sharing(old.account_id, v_peer);
  end loop;
  return null;
end
$$;

create trigger org_members_left after delete on app.org_members
  for each row when (old.role <> 'invited') execute function app.org_member_left();
create trigger org_members_invited after update of role on app.org_members
  for each row when (old.role <> 'invited' and new.role = 'invited') execute function app.org_member_left();

-- A deleted account's cut-offs and its positions in the access mirror go. It cannot become a member again, so no late
-- call can bring a role back.
create function app.forget_former_peers() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.former_peers where reader_account = new.id or account_id = new.id;
  delete from app.former_vault_members where account_id = new.id;
  delete from app.vault_role_positions where account_id = new.id;
  return null;
end
$$;

create trigger accounts_forget_former_peers after update of deleted_at on app.accounts
  for each row when (old.deleted_at is null and new.deleted_at is not null)
  execute function app.forget_former_peers();
-- The prefix of another account's log that the caller reads as a former co-member (SH-2a) or as a member of a vault
-- the account has left (SH-2b): the largest applicable cut-off (null: none).
create function app.former_peer_upto(p_account uuid) returns bigint
language sql stable security definer set search_path = app, pg_temp
as $$
  select max(u.upto) from (
    select f.upto from app.former_peers f
     where f.reader_account = app.current_account_id() and f.account_id = p_account
    union all
    select h.upto from app.former_vault_members h join app.vault_members m on m.vault_id = h.vault_id
     where h.account_id = p_account and m.account_id = app.current_account_id()) u
$$;

----------------------------------------------------------------------------------------------------------------------
-- 13 Items (spec/04 §1, SY-6, SY-7, IQ-1, IQ-2)
--
-- A revision is keyed by its content: (vault, item, rev, blob_hash) with blob_hash = SHA-256 of the stored bytes (the
-- client's blob_hash, 04 §1), computed by the database, so no caller can name a hash for bytes it did not send. A
-- writer that lost the head race (SY-3) after its blob was stored thus does not block the revision for everybody else:
-- several blobs may share (item, rev); none is ever changed or replaced. rev n needs a blob at rev n - 1 (any of them).
-- Readers fetch by the full triple from a head or from prev, so a blob that no head references is never served to an
-- honest client; it stays until the item is purged.
--
-- Every stored revision counts against its vault and its author, with its length and 1 KiB for the rows around it
-- (index, audit), so that tiny blobs are not free. Two counter tables hold the sums, so no write sums up a vault.
-- app.put_item_blobs is the only way to store revisions: it takes the two counter rows, vault before account, compares
-- them with the limits of the server's configuration and stores the blobs. Writes to one vault, or by one account, thus
-- wait for each other for the length of one insert. Further revisions of at most 8 KiB may use a reserve of 1/16 above
-- each limit: deleting an item writes a small revision first (04 TR-4), and a full vault must stay cleanable.
----------------------------------------------------------------------------------------------------------------------

create table app.item_blobs (
  vault_id       uuid   not null references app.vaults,
  item_id        uuid   not null,
  rev            bigint not null check (rev >= 0),
  blob           bytea  not null check (octet_length(blob) between 1 and 1114112),
  author_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  blob_hash      bytea  generated always as (sha256(blob)) stored,
  primary key (vault_id, item_id, rev, blob_hash)
);
comment on column app.item_blobs.blob
  is 'sensitive: ciphertext, read only through app.fetch_item_blobs (audited per blob)';
comment on column app.item_blobs.blob_hash
  is 'SHA-256 of blob, generated: part of the key, so race losers do not block a revision (spec/04 SY-6)';
create trigger item_blobs_audit after insert or update or delete on app.item_blobs
  for each row execute function app.audit('vault_id', 'item_id', 'rev');
alter table app.item_blobs enable row level security, force row level security;
create policy owner_all on app.item_blobs to app_owner using (true) with check (true);

create policy app_rw_read on app.item_blobs for select to app_rw
  using (app.vault_role(vault_id) is not null and app.may('vault.read'));
grant select (vault_id, item_id, rev, author_account, created_at) on app.item_blobs to app_rw;

create table app.item_usage_vaults (
  vault_id uuid   primary key references app.vaults on delete cascade,
  bytes    bigint not null check (bytes >= 0)
);
alter table app.item_usage_vaults enable row level security, force row level security;
create policy owner_all on app.item_usage_vaults to app_owner using (true) with check (true);

create table app.item_usage_accounts (
  account_id uuid   primary key references app.accounts,
  bytes      bigint not null check (bytes >= 0)
);
alter table app.item_usage_accounts enable row level security, force row level security;
create policy owner_all on app.item_usage_accounts to app_owner using (true) with check (true);

create function app.check_item_rev() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.can_write_vault(new.vault_id) then
    return new;
  end if;
  if new.rev > 0 and not exists (
       select 1 from app.item_blobs p
        where p.vault_id = new.vault_id and p.item_id = new.item_id and p.rev = new.rev - 1) then
    raise exception using errcode = 'SY001', message = 'revision does not continue the item';
  end if;
  return new;
end
$$;

create trigger item_blobs_rev before insert on app.item_blobs
  for each row execute function app.check_item_rev();
-- What a blob of p_length bytes counts.
create function app.item_charge(p_length integer) returns bigint
language sql immutable set search_path = app, pg_temp
as $$ select p_length::bigint + 1024 $$;

-- Keeps the counters: adds what an insert stores and takes off what a purge or an erasure deletes. Locks the vaults'
-- rows before the accounts' rows and each kind by id, like app.put_item_blobs.
create function app.count_item_blobs() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if tg_op = 'INSERT' then
    insert into app.item_usage_vaults as u (vault_id, bytes)
    select c.vault_id, sum(app.item_charge(octet_length(c.blob))) from changed c group by c.vault_id order by c.vault_id
    on conflict (vault_id) do update set bytes = u.bytes + excluded.bytes;
    insert into app.item_usage_accounts as u (account_id, bytes)
    select c.author_account, sum(app.item_charge(octet_length(c.blob))) from changed c
     group by c.author_account order by c.author_account
    on conflict (account_id) do update set bytes = u.bytes + excluded.bytes;
    return null;
  end if;
  perform 1 from app.item_usage_vaults u where u.vault_id in (select c.vault_id from changed c)
    order by u.vault_id for update;
  update app.item_usage_vaults u set bytes = greatest(u.bytes - d.bytes, 0)
    from (select c.vault_id, sum(app.item_charge(octet_length(c.blob))) as bytes from changed c group by c.vault_id) d
   where u.vault_id = d.vault_id;
  perform 1 from app.item_usage_accounts u where u.account_id in (select c.author_account from changed c)
    order by u.account_id for update;
  update app.item_usage_accounts u set bytes = greatest(u.bytes - d.bytes, 0)
    from (select c.author_account, sum(app.item_charge(octet_length(c.blob))) as bytes
            from changed c group by c.author_account) d
   where u.account_id = d.author_account;
  return null;
end
$$;

create trigger item_blobs_count_insert after insert on app.item_blobs
  referencing new table as changed for each statement execute function app.count_item_blobs();
create trigger item_blobs_count_delete after delete on app.item_blobs
  referencing old table as changed for each statement execute function app.count_item_blobs();
-- Stores revisions as the current account, all or none, in the order given: p_items[i] at p_revs[i] with p_blobs[i] (04
-- SY-6, IQ-1). Errors: 42501 no write access; 23505 the bytes of one are stored already (also when the quota is full: a
-- repeated upload has succeeded); SY001 a revision does not continue its item; SY013 the vault's and SY014 the account's
-- quota is full. The account row is locked first, as the erasure does.
create function app.put_item_blobs(p_vault uuid, p_items uuid[], p_revs bigint[], p_blobs bytea[], p_vault_quota bigint,
                                   p_account_quota bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_charge bigint;
  v_reserve integer;
  v_vault bigint;
  v_account bigint;
begin
  if v_me is null or app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform 1 from app.accounts a where a.id = v_me and a.deleted_at is null for key share;
  if not found then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  if exists (select 1 from unnest(p_items, p_revs, p_blobs) as r (item, rev, blob)
               join app.item_blobs b on b.vault_id = p_vault and b.item_id = r.item and b.rev = r.rev
                                    and b.blob_hash = sha256(r.blob)) then
    raise exception using errcode = '23505', message = 'revision already stored';
  end if;
  select sum(app.item_charge(octet_length(r.blob))),
         case when max(octet_length(r.blob)) <= 8192 and min(r.rev) > 0 then 16 end
    into v_charge, v_reserve from unnest(p_revs, p_blobs) as r (rev, blob);
  insert into app.item_usage_vaults (vault_id, bytes) values (p_vault, 0) on conflict do nothing;
  select u.bytes into v_vault from app.item_usage_vaults u where u.vault_id = p_vault for update;
  insert into app.item_usage_accounts (account_id, bytes) values (v_me, 0) on conflict do nothing;
  select u.bytes into v_account from app.item_usage_accounts u where u.account_id = v_me for update;
  if v_vault + v_charge - coalesce(p_vault_quota / v_reserve, 0) > p_vault_quota then
    raise exception using errcode = 'SY013', message = 'item quota of the vault exceeded';
  end if;
  if v_account + v_charge - coalesce(p_account_quota / v_reserve, 0) > p_account_quota then
    raise exception using errcode = 'SY014', message = 'item quota of the account exceeded';
  end if;
  insert into app.item_blobs (vault_id, item_id, rev, blob, author_account)
  select p_vault, r.item, r.rev, r.blob, v_me
    from unnest(p_items, p_revs, p_blobs) with ordinality as r (item, rev, blob, n) order by r.n;
end
$$;

-- Item blobs for vault members (vault.read) and for machines granted the vault (machine.read), audited per blob: those
-- of the requested ones that fit into 512 KiB, at least one: a slow line must take a response within the timeout.
create function app.fetch_item_blobs(p_vault uuid, p_items uuid[], p_revs bigint[], p_hashes bytea[])
returns table (item_id uuid, rev bigint, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_member boolean := app.vault_role(p_vault) is not null and app.may('vault.read');
  v_machine boolean := app.machine_vault(p_vault) and app.may('machine.read');
begin
  if not (v_member or v_machine) then
    return;
  end if;
  return query
    with found as (
      select b.item_id, b.rev, b.blob, row_number() over w as n, sum(octet_length(b.blob)) over w as bytes
        from app.item_blobs b
        join unnest(p_items, p_revs, p_hashes) as r (r_item, r_rev, r_hash)
          on b.item_id = r.r_item and b.rev = r.r_rev and b.blob_hash = r.r_hash
       where b.vault_id = p_vault
      window w as (order by b.item_id, b.rev, b.blob_hash rows unbounded preceding)),
    hit as (select f.item_id, f.rev, f.blob from found f where f.n = 1 or f.bytes <= 524288),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select app.current_account_id(), 'item_blobs', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'item_id', h.item_id, 'rev', h.rev),
             case when v_machine and not v_member then jsonb_build_object('machine', app.current_machine()) end
        from hit h)
    select h.item_id, h.rev, h.blob from hit h order by h.item_id, h.rev;
end
$$;

grant execute on function app.put_item_blobs(uuid, uuid[], bigint[], bytea[], bigint, bigint),
  app.fetch_item_blobs(uuid, uuid[], bigint[], bytea[]) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 14 Attachments and purge (spec/04 §4.1 AT-6…AT-9, §5 TR-5)
--
-- An attachment is a list of chunk ciphertexts the server cannot read. Every chunk is 2^k + 73 bytes (12 <= k <= 20:
-- the padded classes of AT-2 plus the CAEAD overhead), so the server learns only padded totals. Index 0 creates the
-- attachment for its uploader, index n needs index n - 1, one write per index, at most 4096 chunks; only the uploader
-- adds chunks, only until the commit, which requires every chunk but the last to be full. Uncommitted attachments
-- are deleted after 24 hours. Each chunk counts against a vault quota and the uploader's account quota, both passed
-- by the server from its configuration. Readers fetch chunks of committed attachments only, one audit row per chunk.
--
-- PurgeItem (TR-5) deletes the revisions of an item below a revision that must be the newest, and the attachments
-- uploaded for the item, in one transaction. The server cannot check that the newest revision is a tombstone.
--
-- Chunks live in Postgres (AT-9): RLS + FORCE, role checks and the audit trigger as for item blobs, no file paths,
-- deletion in the purge transaction, one backup path. app_rw has no grants on either table; the definer functions
-- below are the only way in.
----------------------------------------------------------------------------------------------------------------------

create table app.attachments (
  vault_id       uuid    not null references app.vaults,
  id             uuid    not null,
  -- The item the uploader named: a hint for the purge (TR-5), unchecked.
  item_id        uuid    not null,
  author_account uuid    not null references app.accounts,
  chunks         integer not null default 0 check (chunks between 0 and 4096),
  size           bigint  not null default 0 check (size between 0 and 4295262208), -- at most 4096 full chunks
  created_at     timestamptz not null default now(),
  committed_at   timestamptz,
  primary key (vault_id, id),
  constraint attachments_committed check (committed_at is null or chunks >= 1)
);
create index attachments_item_idx on app.attachments (vault_id, item_id);
create index attachments_author_idx on app.attachments (author_account);
create index attachments_open_idx on app.attachments (created_at) where committed_at is null;
create trigger attachments_audit after insert or update or delete on app.attachments
  for each row execute function app.audit('vault_id', 'id', 'item_id');
alter table app.attachments enable row level security, force row level security;
create policy owner_all on app.attachments to app_owner using (true) with check (true);

-- No audit trigger: every chunk upload updates its attachment row (audited with the changed columns), chunks are
-- deleted only with their attachment (audited), and every read is audited by app.fetch_attachment_chunk. A row trigger
-- would convert each 1 MiB chunk to jsonb only to drop it.
create table app.attachment_chunks (
  vault_id      uuid    not null,
  attachment_id uuid    not null,
  idx           integer not null check (idx between 0 and 4095),
  chunk         bytea   not null check (octet_length(chunk) in (4169, 8265, 16457, 32841, 65609, 131145, 262217,
                                                                524361, 1048649)),
  primary key (vault_id, attachment_id, idx),
  foreign key (vault_id, attachment_id) references app.attachments on delete cascade
);
comment on column app.attachment_chunks.chunk
  is 'sensitive: ciphertext, read only through app.fetch_attachment_chunk (audited per chunk)';
alter table app.attachment_chunks enable row level security, force row level security;
create policy owner_all on app.attachment_chunks to app_owner using (true) with check (true);

-- Deletes at most 100 attachments that were not committed within 24 hours (AT-7). Called by every chunk upload and hourly
-- by the server.
create function app.purge_attachments() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.attachments
   where (vault_id, id) in (select a.vault_id, a.id from app.attachments a
                             where a.committed_at is null and a.created_at < now() - interval '24 hours'
                             order by a.created_at limit 100);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;

-- Stores chunk p_idx of attachment p_att (AT-7, AT-8). Errors: 42501 no write right or not the uploader; 23505
-- index already written or attachment exists; SY001 index does not continue the upload or attachment missing;
-- SY002 committed attachment or another item; SY013 the vault's and SY014 the account's quota exceeded.
create function app.put_attachment_chunk(p_vault uuid, p_item uuid, p_att uuid, p_idx integer, p_chunk bytea,
                                         p_vault_quota bigint, p_account_quota bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  r app.attachments%rowtype;
  v_len bigint := octet_length(p_chunk);
begin
  if v_me is null or app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform app.purge_attachments();
  -- Vault first, then account: every upload takes the locks in this order.
  perform pg_advisory_xact_lock(hashtextextended('attachments-vault:' || p_vault::text, 0));
  perform pg_advisory_xact_lock(hashtextextended('attachments-account:' || v_me::text, 0));
  if p_idx = 0 then
    insert into app.attachments (vault_id, id, item_id, author_account) values (p_vault, p_att, p_item, v_me);
  end if;
  select * into r from app.attachments a where a.vault_id = p_vault and a.id = p_att for update;
  if not found then
    raise exception using errcode = 'SY001', message = 'no such upload';
  end if;
  if r.author_account <> v_me then
    raise exception using errcode = '42501', message = 'not the uploader';
  end if;
  if r.committed_at is not null or r.item_id <> p_item then
    raise exception using errcode = 'SY002', message = 'attachment is committed or belongs to another item';
  end if;
  if p_idx < r.chunks then
    raise exception using errcode = '23505', message = 'chunk already written';
  end if;
  if p_idx > r.chunks then
    raise exception using errcode = 'SY001', message = 'chunk does not continue the upload';
  end if;
  if (select coalesce(sum(a.size), 0) from app.attachments a where a.vault_id = p_vault) + v_len > p_vault_quota then
    raise exception using errcode = 'SY013', message = 'attachment quota of the vault exceeded';
  end if;
  if (select coalesce(sum(a.size), 0) from app.attachments a where a.author_account = v_me) + v_len > p_account_quota then
    raise exception using errcode = 'SY014', message = 'attachment quota of the account exceeded';
  end if;
  insert into app.attachment_chunks (vault_id, attachment_id, idx, chunk) values (p_vault, p_att, p_idx, p_chunk);
  update app.attachments a set chunks = a.chunks + 1, size = a.size + v_len
   where a.vault_id = p_vault and a.id = p_att;
end
$$;

-- Commits an upload of the current account (AT-7). Errors: SY005 no such upload of the caller; SY001 the upload has
-- another number of chunks; SY002 a chunk before the last is not full (2^20 + 73 bytes); 23505 committed with another
-- count.
create function app.commit_attachment(p_vault uuid, p_att uuid, p_chunks integer) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.attachments%rowtype;
begin
  if app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  select * into r from app.attachments a
   where a.vault_id = p_vault and a.id = p_att and a.author_account = app.current_account_id() for update;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such upload';
  end if;
  if r.committed_at is not null then
    if r.chunks = p_chunks then
      return;
    end if;
    raise exception using errcode = '23505', message = 'committed with another chunk count';
  end if;
  if r.chunks <> p_chunks then
    raise exception using errcode = 'SY001', message = 'upload incomplete';
  end if;
  if exists (select 1 from app.attachment_chunks c
              where c.vault_id = p_vault and c.attachment_id = p_att and c.idx < p_chunks - 1
                and octet_length(c.chunk) <> 1048649) then
    raise exception using errcode = 'SY002', message = 'only the last chunk may be short';
  end if;
  update app.attachments a set committed_at = now() where a.vault_id = p_vault and a.id = p_att;
end
$$;

-- Chunk p_idx of a committed attachment of a vault the caller reads, with one audit row; no row if it does not
-- exist, is not committed or the caller has no access.
create function app.fetch_attachment_chunk(p_vault uuid, p_att uuid, p_idx integer)
returns table (chunk bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
begin
  if app.vault_role(p_vault) is null or app.may('vault.read') is not true then
    return;
  end if;
  return query
    with hit as (
      select c.chunk from app.attachment_chunks c
        join app.attachments a on a.vault_id = c.vault_id and a.id = c.attachment_id
       where c.vault_id = p_vault and c.attachment_id = p_att and c.idx = p_idx and a.committed_at is not null),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key)
      select app.current_account_id(), 'attachment_chunks', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'attachment_id', p_att, 'idx', p_idx)
        from hit h)
    select h.chunk from hit h;
end
$$;

-- Purge of an item (TR-5): p_rev must be the item's newest stored revision (>= 1). Deletes the revisions below it
-- and the attachments uploaded for the item. Errors: 42501 no write access; SY005 no such item; SY001 p_rev is not
-- the newest revision.
create function app.purge_item(p_vault uuid, p_item uuid, p_rev bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_newest bigint;
begin
  if app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('attachments-vault:' || p_vault::text, 0));
  select max(b.rev) into v_newest from app.item_blobs b where b.vault_id = p_vault and b.item_id = p_item;
  if v_newest is null then
    raise exception using errcode = 'SY005', message = 'no such item';
  end if;
  if p_rev < 1 or v_newest <> p_rev then
    raise exception using errcode = 'SY001', message = 'not the newest revision';
  end if;
  delete from app.item_blobs b where b.vault_id = p_vault and b.item_id = p_item and b.rev < p_rev;
  delete from app.attachments a where a.vault_id = p_vault and a.item_id = p_item;
end
$$;

grant execute on function app.purge_attachments(),
  app.put_attachment_chunk(uuid, uuid, uuid, integer, bytea, bigint, bigint),
  app.commit_attachment(uuid, uuid, integer), app.fetch_attachment_chunk(uuid, uuid, integer),
  app.purge_item(uuid, uuid, bigint) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 15 Access log: audit per fetch (spec/05 §15.3 AU-1…AU-5)
--
-- Every FETCH row the audited fetch functions write into app.audit_log is diverted by a trigger into app.access_log,
-- with the session's authority (app.authority_id) and the account the record belongs to. Both logs are append-only
-- except for records past their retention (app.retention, set by symbolon-admin only) and, in the access log, the
-- records of an account that is being erased. Vault admins read the records of their vault through app.vault_audit.
----------------------------------------------------------------------------------------------------------------------

-- Retention of the access log (AU-3) and of the audit log (AU-7) in days. One row; only the owner role changes it (symbolon-admin).
create table app.retention (
  singleton       boolean primary key default true check (singleton),
  access_log_days bigint  not null default 90 check (access_log_days between 1 and 3650),
  audit_log_days  bigint  not null default 365 check (audit_log_days between 1 and 3650),
  version         bigint  not null default 1
);
insert into app.retention default values;
create trigger retention_audit after insert or update or delete on app.retention
  for each row execute function app.audit('singleton');
alter table app.retention enable row level security, force row level security;
create policy owner_all on app.retention to app_owner using (true) with check (true);

create trigger retention_version before update on app.retention
  for each row execute function app.bump_version();
-- Access records (AU-1). No ciphertext, no addresses. account_id is the fetching account (null for recovery and
-- machine fetches), owner_account the account the record belongs to (the fetcher, the owner of a fetched account
-- envelope or the owner of the fetching machine).
create table app.access_log (
  id            bigint generated always as identity primary key,
  at            timestamptz not null default now(),
  account_id    uuid,
  authority_id  uuid,
  machine_id    uuid,
  owner_account uuid,
  vault_id      uuid,
  kind          text not null,
  object_id     uuid,
  number        bigint,
  via           text
);
create index access_log_vault_idx on app.access_log (vault_id, id) where vault_id is not null;
create index access_log_owner_idx on app.access_log (owner_account, id);
create index access_log_at_idx on app.access_log (at);
alter table app.access_log enable row level security, force row level security;
create policy owner_all on app.access_log to app_owner using (true) with check (true);

-- Diverts the FETCH rows of the audited fetch functions into app.access_log (AU-2); every other audit row passes.
create function app.divert_fetch() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_machine uuid;
begin
  if new.op is distinct from 'FETCH' then
    return new;
  end if;
  v_machine := coalesce((new.detail ->> 'machine')::uuid,
                        case when new.table_name = 'machine_envelopes' then (new.row_key ->> 'machine_id')::uuid end);
  insert into app.access_log (account_id, authority_id, machine_id, owner_account, vault_id, kind, object_id, number, via)
  values (new.actor,
          case when new.actor is not null then nullif(current_setting('app.authority_id', true), '')::uuid end,
          v_machine,
          coalesce(new.actor, (new.row_key ->> 'account_id')::uuid,
                   (select m.account_id from app.machines m where m.id = v_machine)),
          (new.row_key ->> 'vault_id')::uuid,
          case new.table_name
            when 'item_blobs' then 'item'
            when 'envelopes' then 'account-envelope'
            when 'vault_envelopes' then 'vault-envelope'
            when 'machine_envelopes' then 'machine-envelope'
            when 'attachment_chunks' then 'attachment-chunk'
            else new.table_name end,
          coalesce((new.row_key ->> 'item_id')::uuid, (new.row_key ->> 'attachment_id')::uuid,
                   (new.row_key ->> 'id')::uuid),
          coalesce((new.row_key ->> 'rev')::bigint, (new.row_key ->> 'idx')::bigint),
          new.detail ->> 'via');
  return null;
end
$$;

create trigger audit_log_divert_fetch before insert on app.audit_log
  for each row execute function app.divert_fetch();
-- The access log is append-only (AU-2): a record may be deleted only after the retention or while its account is
-- erased (app.erasing, set transaction-locally by app.erase_account); updates and truncation are refused.
create function app.guard_access_log() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  if tg_op = 'DELETE' then
    if old.at < now() - make_interval(days => (select r.access_log_days::integer from app.retention r)) then
      return old;
    end if;
    if current_setting('app.erasing', true) = 'on' then
      return old;
    end if;
  end if;
  raise exception 'access_log is append-only';
end
$$;

create trigger access_log_append_only before update or delete on app.access_log
  for each row execute function app.guard_access_log();
create trigger access_log_no_truncate before truncate on app.access_log
  for each statement execute function app.guard_access_log();

-- The audit log is append-only (AU-7): a row may be deleted only after the retention; updates and truncation are
-- refused.
create function app.guard_audit_log() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  if tg_op = 'DELETE' then
    if old.at < now() - make_interval(days => (select r.audit_log_days::integer from app.retention r)) then
      return old;
    end if;
  end if;
  raise exception 'audit_log is append-only';
end
$$;

create trigger audit_log_append_only before update or delete on app.audit_log
  for each row execute function app.guard_audit_log();
create trigger audit_log_no_truncate before truncate on app.audit_log
  for each statement execute function app.guard_audit_log();

-- Every deletion from the audit log, by whomever, leaves a row that says how much went and up to where (AU-7).
create function app.record_audit_purge() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.audit_log (table_name, op, row_key, detail)
  select 'audit_log', 'PURGE', jsonb_build_object('id', max(g.id)),
         jsonb_build_object('rows', count(*), 'until', max(g.at))
    from gone g having count(*) > 0;
  return null;
end
$$;

create trigger audit_log_purge after delete on app.audit_log
  referencing old table as gone for each statement execute function app.record_audit_purge();

-- Deletes at most 10 000 rows each of the two logs past their retention (AU-3, AU-7) and of the sessions that expired
-- more than 30 days ago (SV-5), and returns the largest of the counts. Called hourly by the server. The audit log and the
-- sessions lose whole days only, so the audit log gains a PURGE row of each once a day and not every hour.
create function app.purge_logs() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
  v_audit integer;
  v_sessions integer;
begin
  delete from app.access_log
   where id in (select l.id from app.access_log l
                 where l.at < now() - make_interval(days => (select r.access_log_days::integer from app.retention r))
                 order by l.at limit 10000);
  get diagnostics v_n = row_count;
  delete from app.audit_log
   where id in (select l.id from app.audit_log l
                 where l.at < date_trunc('day', now())
                              - make_interval(days => (select r.audit_log_days::integer from app.retention r))
                 order by l.at limit 10000);
  get diagnostics v_audit = row_count;
  delete from app.sessions
   where token_hash in (select s.token_hash from app.sessions s
                         where s.expires_at < date_trunc('day', now()) - interval '30 days'
                         order by s.expires_at limit 10000);
  get diagnostics v_sessions = row_count;
  if v_sessions > 0 then
    insert into app.audit_log (table_name, op, detail)
    values ('sessions', 'PURGE', jsonb_build_object('rows', v_sessions));
  end if;
  return greatest(v_n, v_audit, v_sessions);
end
$$;

-- The access records of a vault for its admins (AU-4), newest first, before a cursor (0: the newest); at most
-- p_limit + 1 rows, so the caller can tell whether more follow.
create function app.vault_audit(p_vault uuid, p_before bigint, p_limit integer)
returns table (id bigint, at timestamptz, account_id uuid, authority_id uuid, machine_id uuid, kind text,
               object_id uuid, number bigint)
language plpgsql stable security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
begin
  if app.vault_role(p_vault) is distinct from 'admin' or app.may('vault.read') is not true then
    raise exception using errcode = '42501', message = 'not a vault admin';
  end if;
  return query
    select l.id, l.at, l.account_id, l.authority_id, l.machine_id, l.kind, l.object_id, l.number
      from app.access_log l
     where l.vault_id = p_vault and (p_before <= 0 or l.id < p_before)
     order by l.id desc
     limit least(greatest(p_limit, 1), 256) + 1;
end
$$;

grant execute on function app.purge_logs(), app.vault_audit(uuid, bigint, integer) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 16 Emergency access (spec/12-emergency-access.md)
--
-- The owner stores a setup for its emergency authority (kind 'emergency' in app.authorities): k, the waiting period and
-- one signcrypted share envelope per trustee. Trustees store activation requests (opaque signed bytes) and release
-- envelopes addressed to the requester. The server never sees the emergency secret or a share.
--
-- Everything here is defence in depth for an honest server (EA-27): a release is accepted only from a listed trustee
-- other than the requester, only after created_at + wait and only without a veto; the emergency authority signs in
-- and fetches its recovery envelope only while one of its requests passed the waiting period without veto. Clients
-- count the waiting period on their own clocks and trust none of it (EA-14, EA-15).
--
-- A request is open from its creation until the waiting period plus the release window (30 days) has passed (EA-31);
-- after that the server lists it no more, accepts no release for it and does not count it for the sign-in gate. Each
-- trustee has at most 2 open, not vetoed requests per setup (one more for a new request after a rotation, EA-30), and
-- there is no cap per setup beyond that (at most 16 trustees): with a common cap one malicious trustee could lock every
-- other one out.
--
-- One setup per account: the log knows one active emergency authority (03 AL-13). A setup lets owner and trustees read
-- each other's account logs (EA-28), so a trustee must be an account whose current log the owner can read in full
-- already; honest clients need that log before the setup anyway (EA-5).
----------------------------------------------------------------------------------------------------------------------

create table app.emergency_setups (
  account_id   uuid    not null references app.accounts,
  authority_id uuid    not null,
  threshold    integer not null check (threshold between 2 and 16),
  wait_seconds bigint  not null check (wait_seconds between 259200 and 7776000),
  created_at   timestamptz not null default now(),
  primary key (account_id, authority_id)
);
create trigger emergency_setups_audit after insert or update or delete on app.emergency_setups
  for each row execute function app.audit('account_id', 'authority_id');
alter table app.emergency_setups enable row level security, force row level security;
create policy owner_all on app.emergency_setups to app_owner using (true) with check (true);

create table app.emergency_shares (
  account_id   uuid    not null,
  authority_id uuid    not null,
  trustee_id   uuid    not null references app.accounts,
  idx          integer not null check (idx between 1 and 16),
  envelope     bytea   not null check (octet_length(envelope) between 1 and 16384),
  primary key (account_id, authority_id, trustee_id),
  constraint emergency_shares_idx_key unique (account_id, authority_id, idx),
  foreign key (account_id, authority_id) references app.emergency_setups on delete cascade
);
create index emergency_shares_trustee_idx on app.emergency_shares (trustee_id);
comment on column app.emergency_shares.envelope
  is 'sensitive: SC envelope of a Shamir share, read only by its trustee';
create trigger emergency_shares_audit after insert or update or delete on app.emergency_shares
  for each row execute function app.audit('account_id', 'authority_id', 'trustee_id');
alter table app.emergency_shares enable row level security, force row level security;
create policy owner_all on app.emergency_shares to app_owner using (true) with check (true);

create table app.emergency_requests (
  id           uuid   primary key,
  account_id   uuid   not null,
  authority_id uuid   not null,
  requester_id uuid   not null references app.accounts,
  request      bytea  not null check (octet_length(request) between 1 and 8192), -- emergency.MaxRequestSize
  created_at   timestamptz not null default now(),
  vetoed_at    timestamptz,
  foreign key (account_id, authority_id) references app.emergency_setups on delete cascade
);
create index emergency_requests_setup_idx on app.emergency_requests (account_id, authority_id);
create trigger emergency_requests_audit after insert or update or delete on app.emergency_requests
  for each row execute function app.audit('account_id', 'id');
alter table app.emergency_requests enable row level security, force row level security;
create policy owner_all on app.emergency_requests to app_owner using (true) with check (true);

create table app.emergency_releases (
  request_id uuid    not null references app.emergency_requests on delete cascade,
  trustee_id uuid    not null references app.accounts,
  idx        integer not null check (idx between 1 and 16),
  envelope   bytea   not null check (octet_length(envelope) between 1 and 16384),
  created_at timestamptz not null default now(),
  primary key (request_id, trustee_id)
);
comment on column app.emergency_releases.envelope
  is 'sensitive: SC envelope of a released share, read only by the requester';
create trigger emergency_releases_audit after insert or update or delete on app.emergency_releases
  for each row execute function app.audit('request_id', 'trustee_id');
alter table app.emergency_releases enable row level security, force row level security;
create policy owner_all on app.emergency_releases to app_owner using (true) with check (true);

-- Whether a request created at p_created of a setup with waiting period p_wait is still open (EA-31).
create function app.emergency_live(p_created timestamptz, p_wait bigint) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select now() < p_created + make_interval(secs => p_wait + 2592000)
$$;

-- Whether a request of the setup passed the waiting period without veto and is not expired (EA-27, EA-31).
create function app.emergency_open(p_account uuid, p_authority uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.emergency_requests r
                   join app.emergency_setups s on s.account_id = r.account_id and s.authority_id = r.authority_id
                  where r.account_id = p_account and r.authority_id = p_authority and r.vetoed_at is null
                    and r.created_at + make_interval(secs => s.wait_seconds) <= now()
                    and app.emergency_live(r.created_at, s.wait_seconds))
$$;

-- Bundle of an active authority of an active account, for sign-in; an emergency authority's only while a request passed
-- the waiting period without veto (EA-27).
create function app.signin_authority(p_account uuid, p_authority uuid)
returns table (kind text, bundle bytea)
language sql stable security definer set search_path = app, pg_temp
as $$
  select x.kind, x.bundle from app.authorities x join app.accounts a on a.id = x.account_id
   where x.account_id = p_account and x.id = p_authority and x.removed_at is null and a.disabled_at is null
     and (x.kind <> 'emergency' or app.emergency_open(p_account, p_authority))
$$;

-- Whether the current account and p_account are linked by a setup: owner and trustee, or two trustees of the same
-- setup (EA-28; they validate each other's records, requests and releases).
create function app.emergency_linked(p_account uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  with me as (select app.current_account_id() as id)
  select exists (select 1 from me, app.emergency_shares s
                  where me.id is not null
                    and ((s.account_id = p_account and s.trustee_id = me.id)
                      or (s.account_id = me.id and s.trustee_id = p_account)
                      or (s.trustee_id = me.id and exists (
                            select 1 from app.emergency_shares o
                             where o.account_id = s.account_id and o.authority_id = s.authority_id
                               and o.trustee_id = p_account))))
$$;

-- Whether the current account can read the whole current account log of another account: by a common vault or org
-- (05 SH-2), by a live setup (EA-28) or as a former co-member while nothing was added since (SH-2a, SH-2b).
create function app.account_log_readable(p_account uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select app.may_read_account(p_account) or app.emergency_linked(p_account)
      or coalesce((select max(e.seq) from app.log_entries e where e.log_kind = 'account' and e.log_id = p_account)
                  < app.former_peer_upto(p_account), false)
$$;

-- How much of another account's log the current session may read: its entries below the result, all of them for the
-- largest bigint, none for null. All: the own log, SH-2 and a live setup (EA-28); otherwise the prefix of SH-2a and SH-2b.
create function app.peer_log_upto(p_account uuid) returns bigint
language sql stable security definer set search_path = app, pg_temp
as $$
  select case when p_account = app.current_account_id() or app.may_read_account(p_account)
                   or app.emergency_linked(p_account) then 9223372036854775807
              else app.former_peer_upto(p_account) end
   where app.may('account.read')
$$;

-- A page of another account's log, as far as the current session may read it: one check, not one per entry.
create function app.fetch_peer_log(p_account uuid, p_from bigint, p_limit integer)
returns table (seq bigint, prev_hash bytea, entry_hash bytea, entry bytea)
language sql stable security definer set search_path = app, pg_temp
as $$
  select e.seq, e.prev_hash, e.entry_hash, e.entry from app.log_entries e
   where e.log_kind = 'account' and e.log_id = p_account and e.seq >= p_from
     and e.seq < (select app.peer_log_upto(p_account))
   order by e.seq limit p_limit
$$;

-- Stores a setup of the current account (EA-7) for a registered, active emergency authority of it. Clears the setups of
-- revoked authorities (a deletion that never arrived) and is refused while another one is in force. Unknown, deleted
-- and unconnected trustees get the same answer.
create function app.create_emergency_setup(p_authority uuid, p_threshold integer, p_wait bigint,
                                                      p_trustees uuid[], p_idx integer[], p_envelopes bytea[])
returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('emergency-setup:' || v_me::text, 0));
  if not exists (select 1 from app.authorities x
                  where x.account_id = v_me and x.id = p_authority and x.kind = 'emergency' and x.removed_at is null) then
    raise exception using errcode = 'SY002', message = 'no such emergency authority';
  end if;
  if cardinality(p_trustees) < p_threshold or v_me = any(p_trustees)
     or exists (select 1 from unnest(p_trustees) as t(id)
                 where not exists (select 1 from app.accounts a where a.id = t.id and a.deleted_at is null)
                    or not app.account_log_readable(t.id)) then
    raise exception using errcode = 'SY002', message = 'invalid trustees';
  end if;
  delete from app.emergency_setups s
   where s.account_id = v_me
     and not exists (select 1 from app.authorities x
                      where x.account_id = v_me and x.id = s.authority_id and x.removed_at is null);
  if exists (select 1 from app.emergency_setups s where s.account_id = v_me) then
    raise exception using errcode = '23505', message = 'the account has an emergency setup';
  end if;
  insert into app.emergency_setups (account_id, authority_id, threshold, wait_seconds)
  values (v_me, p_authority, p_threshold, p_wait);
  insert into app.emergency_shares (account_id, authority_id, trustee_id, idx, envelope)
  select v_me, p_authority, t.trustee, t.idx, t.envelope
    from unnest(p_trustees, p_idx, p_envelopes) as t(trustee, idx, envelope);
end
$$;

-- Deletes a setup of the current account with its shares, requests and releases (EA-23).
create function app.delete_emergency_setup(p_authority uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  delete from app.emergency_setups where account_id = app.current_account_id() and authority_id = p_authority;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such setup';
  end if;
end
$$;

-- The share envelopes addressed to the current account as a trustee, all or those of one owner, after a cursor (EA-32).
create function app.list_emergency_shares(p_owner uuid, p_after_owner uuid, p_after_authority uuid, p_limit integer)
returns table (account_id uuid, authority_id uuid, idx integer, envelope bytea, threshold integer, wait_seconds bigint)
language sql stable security definer set search_path = app, pg_temp
as $$
  select s.account_id, s.authority_id, s.idx, s.envelope, u.threshold, u.wait_seconds
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.trustee_id = app.current_account_id() and app.may('account.read')
     and (p_owner is null or s.account_id = p_owner)
     and (p_after_owner is null or (s.account_id, s.authority_id) > (p_after_owner, p_after_authority))
   order by s.account_id, s.authority_id
   limit p_limit
$$;

-- Stores a request of the current account, a trustee of the setup (EA-11). At most 2 open requests per requester
-- and setup that are not vetoed (EA-31). Returns the server time of the request.
create function app.create_emergency_request(p_id uuid, p_account uuid, p_authority uuid, p_request bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_wait bigint;
  v_at timestamptz;
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select u.wait_seconds into v_wait
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.account_id = p_account and s.authority_id = p_authority and s.trustee_id = v_me;
  if v_wait is null then
    raise exception using errcode = 'SY005', message = 'no such setup';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('emergency:' || p_authority::text, 0));
  if (select count(*) from app.emergency_requests r
       where r.account_id = p_account and r.authority_id = p_authority and r.requester_id = v_me
         and r.vetoed_at is null and app.emergency_live(r.created_at, v_wait)) >= 2 then
    raise exception using errcode = 'SY010', message = 'too many open requests';
  end if;
  insert into app.emergency_requests (id, account_id, authority_id, requester_id, request)
  values (p_id, p_account, p_authority, v_me, p_request)
  returning created_at into v_at;
  return v_at;
end
$$;

-- Open requests (EA-31) against the current account's setups (scope 'own') and against setups it holds a share of
-- ('trustee') by id after a cursor; 'all' lists both, the own ones first, then newest first (EA-20, EA-22). Two scopes,
-- because anyone can name an account as a trustee: requests of strangers must not push a request against the own
-- account out of the owner's sight (EA-32).
create function app.list_emergency_requests(p_scope text, p_after uuid, p_limit integer)
returns table (id uuid, account_id uuid, authority_id uuid, requester_id uuid, request bytea, created_at timestamptz,
               vetoed boolean, wait_seconds bigint)
language sql stable security definer set search_path = app, pg_temp
as $$
  select r.id, r.account_id, r.authority_id, r.requester_id, r.request, r.created_at, r.vetoed_at is not null,
         u.wait_seconds
    from app.emergency_requests r
    join app.emergency_setups u on u.account_id = r.account_id and u.authority_id = r.authority_id
   where app.may('account.read')
     and app.emergency_live(r.created_at, u.wait_seconds)
     and ((p_scope = 'own' and r.account_id = app.current_account_id())
          or (p_scope = 'trustee' and exists (
                select 1 from app.emergency_shares s
                 where s.account_id = r.account_id and s.authority_id = r.authority_id
                   and s.trustee_id = app.current_account_id())))
     and (p_after is null or r.id > p_after)
   order by r.id
   limit p_limit
$$;

-- The owner marks a request against its setup as vetoed and deletes its releases (EA-21). When no request keeps the
-- emergency authority's sign-in open (EA-27), its sessions end.
create function app.veto_emergency_request(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_authority uuid;
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.emergency_requests set vetoed_at = coalesce(vetoed_at, now())
   where id = p_id and account_id = v_me
  returning authority_id into v_authority;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  delete from app.emergency_releases where request_id = p_id;
  if not app.emergency_open(v_me, v_authority) then
    update app.sessions set revoked_at = now()
     where account_id = v_me and authority_id = v_authority and revoked_at is null;
  end if;
end
$$;

-- Stores the current account's release for a request (EA-19, EA-27, EA-31): a listed trustee other than the
-- requester, not vetoed, after the waiting period on the server's clock and before the request expired; once per
-- trustee and request.
create function app.put_emergency_release(p_request uuid, p_envelope bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  r app.emergency_requests%rowtype;
  v_idx integer;
  v_wait bigint;
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select * into r from app.emergency_requests q where q.id = p_request;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  select s.idx, u.wait_seconds into v_idx, v_wait
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.account_id = r.account_id and s.authority_id = r.authority_id and s.trustee_id = v_me;
  if v_idx is null or r.requester_id = v_me then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  if r.vetoed_at is not null or r.created_at + make_interval(secs => v_wait) > now()
     or not app.emergency_live(r.created_at, v_wait) then
    raise exception using errcode = 'SY002', message = 'vetoed, waiting or expired';
  end if;
  insert into app.emergency_releases (request_id, trustee_id, idx, envelope) values (p_request, v_me, v_idx, p_envelope);
end
$$;

-- The releases of one of the current account's own requests (EA-24).
create function app.list_emergency_releases(p_request uuid)
returns table (trustee_id uuid, idx integer, envelope bytea)
language plpgsql stable security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.read') or not exists (select 1 from app.emergency_requests r
                                                  where r.id = p_request and r.requester_id = app.current_account_id()) then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  return query select x.trustee_id, x.idx, x.envelope from app.emergency_releases x
                where x.request_id = p_request order by x.idx;
end
$$;

-- A deleted account's setups, shares, requests and releases go with it (05 §15.1).
create function app.emergency_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.emergency_setups where account_id = new.id;
  delete from app.emergency_releases where trustee_id = new.id;
  delete from app.emergency_requests where requester_id = new.id;
  delete from app.emergency_shares where trustee_id = new.id;
  return new;
end
$$;

create trigger accounts_emergency_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null) execute function app.emergency_forget();

grant execute on function app.emergency_open(uuid, uuid), app.signin_authority(uuid, uuid),
  app.peer_log_upto(uuid), app.fetch_peer_log(uuid, bigint, integer),
  app.create_emergency_setup(uuid, integer, bigint, uuid[], integer[], bytea[]),
  app.delete_emergency_setup(uuid), app.list_emergency_shares(uuid, uuid, uuid, integer),
  app.create_emergency_request(uuid, uuid, uuid, bytea), app.list_emergency_requests(text, uuid, integer),
  app.veto_emergency_request(uuid), app.put_emergency_release(uuid, bytea),
  app.list_emergency_releases(uuid) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 17 Proposal relay of orgs (spec/03 QU-5, spec/13 §2 QR-2)
--
-- Quorum changes of an org with a threshold above 1 are proposals that further owners and admins approve in their
-- apps before one of them appends the entry to the org log. The server stores the proposals and approvals outside the
-- log as opaque bytes and verifies nothing: clients decode them strictly and check every approval against their
-- validated org log (QR-4). Only the org's owners and admins (server-side mirror roles) store, list, approve and
-- delete. Limits: at most 32 live proposals per org (1 MiB each, like a log entry), one approval per account and
-- proposal (16 KiB, replaced by a new upload of the same account). A proposal lives until it is deleted or one day
-- after the expiry its proposer named (capped at 30 days from now); expired rows are deleted when a proposal is
-- stored. When an account stops being a member of the org (removal, account deletion), its proposals and approvals
-- in that org go: a former admin's approval does not count anyway (QU-2), and nothing of it stays on the server.
----------------------------------------------------------------------------------------------------------------------

create table app.org_proposals (
  org_id      uuid        not null references app.orgs on delete cascade,
  id          uuid        not null,
  payload     bytea       not null check (octet_length(payload) between 1 and 1048576),
  created_by  uuid        not null,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  primary key (org_id, id)
);
create index org_proposals_expiry_idx on app.org_proposals (expires_at);
create trigger org_proposals_audit after insert or update or delete on app.org_proposals
  for each row execute function app.audit('org_id', 'id', 'created_by');
alter table app.org_proposals enable row level security, force row level security;
create policy owner_all on app.org_proposals to app_owner using (true) with check (true);

create table app.org_approvals (
  org_id      uuid        not null,
  proposal_id uuid        not null,
  account_id  uuid        not null,
  payload     bytea       not null check (octet_length(payload) between 1 and 16384),
  created_at  timestamptz not null default now(),
  primary key (org_id, proposal_id, account_id),
  foreign key (org_id, proposal_id) references app.org_proposals (org_id, id) on delete cascade
);
create trigger org_approvals_audit after insert or update or delete on app.org_approvals
  for each row execute function app.audit('org_id', 'proposal_id', 'account_id');
alter table app.org_approvals enable row level security, force row level security;
create policy owner_all on app.org_approvals to app_owner using (true) with check (true);

-- Whether the current account owns or administers the org (may use the relay).
create function app.org_relay_admin(p_org uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(app.org_role(p_org), '') in ('owner', 'admin')
$$;

-- Deletes at most 100 proposals of an org that are more than a day past their expiry.
create function app.purge_org_proposals(p_org uuid) returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.org_proposals
   where (org_id, id) in (select p.org_id, p.id from app.org_proposals p
                           where p.org_id = p_org and p.expires_at + interval '1 day' <= now()
                           order by p.expires_at limit 100);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;

-- Stores a proposal of an org the current account owns or administers (QR-2). A taken id is a unique violation.
create function app.put_org_proposal(p_org uuid, p_id uuid, p_payload bytea, p_expires timestamptz) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or not app.org_relay_admin(p_org) then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('org-relay:' || p_org::text, 0));
  perform app.purge_org_proposals(p_org);
  if (select count(*) from app.org_proposals where org_id = p_org) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open proposals';
  end if;
  insert into app.org_proposals (org_id, id, payload, created_by, expires_at)
  values (p_org, p_id, p_payload, app.current_account_id(), least(p_expires, now() + interval '30 days'));
end
$$;

-- Stores (or replaces) the current account's approval of a live proposal.
create function app.put_org_approval(p_org uuid, p_id uuid, p_payload bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or not app.org_relay_admin(p_org) then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  if not exists (select 1 from app.org_proposals
                  where org_id = p_org and id = p_id and expires_at + interval '1 day' > now()) then
    raise exception using errcode = 'SY005', message = 'no such proposal';
  end if;
  insert into app.org_approvals (org_id, proposal_id, account_id, payload)
  values (p_org, p_id, app.current_account_id(), p_payload)
  on conflict (org_id, proposal_id, account_id) do update set payload = excluded.payload, created_at = now();
end
$$;

-- Deletes a proposal with its approvals.
create function app.delete_org_proposal(p_org uuid, p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or not app.org_relay_admin(p_org) then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  delete from app.org_proposals where org_id = p_org and id = p_id;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such proposal';
  end if;
end
$$;

-- An account that leaves an org leaves no proposals or approvals there.
create function app.org_member_left_relay() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.org_approvals where org_id = old.org_id and account_id = old.account_id;
  delete from app.org_proposals where org_id = old.org_id and created_by = old.account_id;
  return null;
end
$$;

create trigger org_members_relay after delete on app.org_members
  for each row execute function app.org_member_left_relay();
create policy app_rw_read on app.org_proposals for select to app_rw
  using (app.org_relay_admin(org_id) and app.may('vault.read') and expires_at + interval '1 day' > now());
create policy app_rw_read on app.org_approvals for select to app_rw
  using (app.org_relay_admin(org_id) and app.may('vault.read'));
grant select on app.org_proposals, app.org_approvals to app_rw;
grant execute on function app.org_relay_admin(uuid), app.put_org_proposal(uuid, uuid, bytea, timestamptz),
  app.put_org_approval(uuid, uuid, bytea), app.delete_org_proposal(uuid, uuid) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 18 Access requests and break-glass requests (spec/15 §2–§4 AR-8)
--
-- A member asks the admins of an org-owned vault for access; a break-glass responder files a request that the
-- vault admins' clients release after a waiting period on their own clocks. The server stores the signed request
-- wires as opaque bytes and verifies nothing: clients check every request against their validated vault, org and
-- account logs (AR-3), and an approval is an ordinary grant in the vault log. Limits: only an account that shares an
-- org with an admin of the vault (server-side mirror) stores a request for it; at most 8 live requests per requester
-- and 32 per vault, 16 KiB each. A request lives until it is deleted or one day after the expiry its requester named
-- (capped at 8 days from storing); expired rows are deleted when a request is stored. The vault's mirror admins
-- list and delete the requests of the vault, the requester lists and deletes its own. A deleted account's requests
-- go with it, a deleted vault's with the vault. Setups and vetoes of break-glass are vault-log entries.
--
-- The requester is no vault member, so app.vault_role does not ask the IdP gate for it: app.vault_idp_gated does, for a
-- vault linked to an org whose gate refuses the session (IP-14).
----------------------------------------------------------------------------------------------------------------------

create table app.access_requests (
  vault_id      uuid        not null references app.vaults on delete cascade,
  id            uuid        not null,
  requester_id  uuid        not null references app.accounts,
  payload       bytea       not null check (octet_length(payload) between 1 and 16384),
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  primary key (vault_id, id)
);
create index access_requests_requester_idx on app.access_requests (requester_id);
create index access_requests_expiry_idx on app.access_requests (expires_at);
create trigger access_requests_audit after insert or update or delete on app.access_requests
  for each row execute function app.audit('vault_id', 'id', 'requester_id');
alter table app.access_requests enable row level security, force row level security;
create policy owner_all on app.access_requests to app_owner using (true) with check (true);

-- Whether the current account administers the vault (server-side mirror).
create function app.access_admin(p_vault uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(app.vault_role(p_vault), '') = 'admin'
$$;

-- Refuses (42501) a caller that may not list the requests of a vault: vault.read and mirror admin of the vault.
create function app.access_list_check(p_vault uuid) returns void
language plpgsql stable set search_path = app, pg_temp
as $$
begin
  if not (app.may('vault.read') and app.access_admin(p_vault)) then
    raise exception using errcode = '42501', message = 'vault admins only';
  end if;
end
$$;

-- Deletes at most 100 requests that are more than a day past their expiry.
create function app.purge_access_requests() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.access_requests
   where (vault_id, id) in (select r.vault_id, r.id from app.access_requests r
                             where r.expires_at + interval '1 day' <= now()
                             order by r.expires_at limit 100);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;

-- Stores a request of the current account for a vault: the caller shares an org with an admin of the vault through the
-- gate, and the gate of the org the vault is linked to admits it. A taken id is a unique violation; too many live
-- requests SY010.
create function app.put_access_request(p_vault uuid, p_id uuid, p_payload bytea, p_expires timestamptz)
returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('vault.write') or app.vault_idp_gated(p_vault) then
    raise exception using errcode = '42501', message = 'not allowed';
  end if;
  if not exists (select 1 from app.vault_members m
                  where m.vault_id = p_vault and m.role = 'admin' and app.shares_open_org(m.account_id)) then
    raise exception using errcode = '42501', message = 'the caller shares no org with an admin of the vault';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('access-requests:' || p_vault::text, 0));
  perform pg_advisory_xact_lock(hashtextextended('access-requester:' || v_me::text, 0));
  perform app.purge_access_requests();
  if (select count(*) from app.access_requests
       where requester_id = v_me and expires_at + interval '1 day' > now()) >= 8 then
    raise exception using errcode = 'SY010', message = 'too many open requests of the caller';
  end if;
  if (select count(*) from app.access_requests
       where vault_id = p_vault and expires_at + interval '1 day' > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open requests for the vault';
  end if;
  insert into app.access_requests (vault_id, id, requester_id, payload, expires_at)
  values (p_vault, p_id, v_me, p_payload, least(p_expires, now() + interval '8 days'));
end
$$;

-- Deletes a request: the vault's admins, or its requester while the gate admits it.
create function app.delete_access_request(p_vault uuid, p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('vault.write') then
    raise exception using errcode = '42501', message = 'not allowed';
  end if;
  delete from app.access_requests
   where vault_id = p_vault and id = p_id
     and ((requester_id = v_me and not app.vault_idp_gated(p_vault)) or app.access_admin(p_vault));
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
end
$$;

-- A deleted account's requests go with it (05 §15.1).
create function app.access_requests_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.access_requests where requester_id = new.id;
  return new;
end
$$;

create trigger accounts_access_requests_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null)
  execute function app.access_requests_forget();
create policy app_rw_read on app.access_requests for select to app_rw
  using (app.may('vault.read') and expires_at + interval '1 day' > now()
         and ((requester_id = app.current_account_id() and not app.vault_idp_gated(vault_id))
              or app.access_admin(vault_id)));
grant select on app.access_requests to app_rw;
grant execute on function app.access_admin(uuid), app.access_list_check(uuid),
  app.put_access_request(uuid, uuid, bytea, timestamptz), app.delete_access_request(uuid, uuid) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 19 External share links (spec/08-share-links.md)
--
-- The server stores the meta (the AD of the ciphertext), the ciphertext and the verifier V = H(LABEL("share-access")
-- ‖ A) of each share. It never sees the link key, the content key or the password; the access secret A arrives
-- only with an open request and is compared through its hash. Expiry, view limit and revocation are enforced here
-- only (SL-3): a share is served at most max_views times, never at or after expires_at, never after revocation or
-- after 10 wrong access secrets, and its ciphertext is deleted in the same transaction as the last view (SL-11).
--
-- While the operator keeps an account disabled (spec/05 SV-5), its share and request links are "gone" to everyone
-- without a session (SL-20, RL-21), before the access secret is compared: the same result as for an unknown, revoked or
-- expired link, and no view, submission, code or failed attempt is counted. Nothing is deleted: enabling the account
-- makes the links work again until their own expiry, which keeps running.
--
-- Concurrency: the calls lock the link row first and read app.accounts afterwards, in a new snapshot. Disabling locks
-- the account's open links after it set the mark (app.settle_links). So a call that found the account enabled ends
-- before the disable commits, and a call that comes later sees the mark: once `account disable` has returned, nothing
-- is served or stored any more. The order (account, then links) is that of the erasure, and the public calls never lock
-- the account, so the two cannot deadlock. A deleted account's links are gone already (AD-3); its erasure does not run
-- the trigger.
----------------------------------------------------------------------------------------------------------------------

create table app.share_links (
  id              uuid    primary key,
  owner_account   uuid    not null references app.accounts,
  -- 32-bit prefix of the id for the audit trail: enough to correlate with the owner's list, too short to address
  -- a share (SL-16).
  log_ref         text    generated always as (substr(id::text, 1, 8)) stored,
  meta            bytea   not null check (octet_length(meta) between 1 and 256),
  blob            bytea   check (octet_length(blob) between 61 and 65597),
  verifier        bytea   check (octet_length(verifier) = 32),
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  max_views       bigint  not null check (max_views between 1 and 100),
  viewed_at       timestamptz[] not null default '{}',
  failed_attempts bigint  not null default 0 check (failed_attempts between 0 and 10),
  revoked_at      timestamptz,
  -- When the ciphertext was deleted (last view, revocation, lock or expiry); null while it can be opened.
  ended_at        timestamptz,
  -- Email confirmation (section 21).
  mail            bytea   check (octet_length(mail) = 317),
  email           boolean not null default false,
  code_hash       bytea   check (octet_length(code_hash) = 32),
  code_issued     timestamptz,
  code_until      timestamptz,
  codes_sent      bigint  not null default 0 check (codes_sent between 0 and 10),
  code_failures   bigint  not null default 0 check (code_failures between 0 and 5),
  constraint share_links_content check ((blob is null) = (verifier is null)),
  constraint share_links_ended check ((blob is null) = (ended_at is not null)),
  constraint share_links_views check (cardinality(viewed_at) <= max_views)
);
create index share_links_owner_idx on app.share_links (owner_account, id);
create index share_links_expiry_idx on app.share_links (expires_at) where blob is not null;
create index share_links_ended_idx on app.share_links (ended_at) where ended_at is not null;
comment on column app.share_links.blob is 'sensitive: ciphertext, read only through app.open_share_link (audited)';
comment on column app.share_links.verifier is 'sensitive: compared only inside app.open_share_link';
comment on column app.share_links.mail is 'sensitive: sealed address (MC-4), handed only to the mail queue';
comment on column app.share_links.code_hash
  is 'sensitive: H(LABEL("mail-code") || id || code), compared inside the open';
create trigger share_links_audit after insert or update or delete on app.share_links
  for each row execute function app.audit('owner_account', 'log_ref');
alter table app.share_links enable row level security, force row level security;
create policy owner_all on app.share_links to app_owner using (true) with check (true);

create policy app_rw_read on app.share_links for select to app_rw
  using (owner_account = app.current_account_id() and app.may('account.read'));
grant select (id, owner_account, log_ref, created_at, expires_at, max_views, viewed_at, failed_attempts, revoked_at,
              ended_at, email, codes_sent, code_failures) on app.share_links to app_rw;

-- Deletes the ciphertext, sealed address and code of at most 100 expired shares and at most 100 rows that ended more
-- than
-- 30 days ago (SL-13). Called by create, list and open, and periodically by the server. Returns the number of rows
-- changed.
create function app.purge_share_links() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ended integer;
  v_deleted integer;
begin
  update app.share_links set blob = null, verifier = null, mail = null, code_hash = null, ended_at = expires_at
   where id in (select s.id from app.share_links s where s.blob is not null and s.expires_at <= now()
                 order by s.expires_at limit 100);
  get diagnostics v_ended = row_count;
  delete from app.share_links
   where id in (select s.id from app.share_links s where s.ended_at < now() - interval '30 days'
                 order by s.ended_at limit 100);
  get diagnostics v_deleted = row_count;
  return v_ended + v_deleted;
end
$$;

-- Stores a share of the current account (SL-10), with the optional sealed address (MC-4; the server takes it only when
-- email confirmation is on). The server has parsed the meta and passes its expiry and view limit; the expiry must lie
-- in the future and at most 30 days (plus one hour for clock skew) ahead. At most 256 shares that can still be opened
-- per account.
create function app.create_share_link(p_id uuid, p_meta bytea, p_blob bytea, p_verifier bytea,
                                      p_expires timestamptz, p_max_views integer, p_mail bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  if p_expires <= now() or p_expires > now() + interval '30 days 1 hour' then
    raise exception using errcode = 'SY002', message = 'expiry out of range';
  end if;
  perform app.purge_share_links();
  perform pg_advisory_xact_lock(hashtextextended('share-links:' || v_me::text, 0));
  if (select count(*) from app.share_links
       where owner_account = v_me and blob is not null and expires_at > now()) >= 256 then
    raise exception using errcode = 'SY010', message = 'too many open share links';
  end if;
  insert into app.share_links (id, owner_account, meta, blob, verifier, expires_at, max_views, mail, email)
  values (p_id, v_me, p_meta, p_blob, p_verifier, p_expires, p_max_views, p_mail, p_mail is not null);
end
$$;

-- Ends a share of the current account now (SL-14): ciphertext, verifier, sealed address and code are deleted.
create function app.revoke_share_link(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.share_links
     set revoked_at = coalesce(revoked_at, now()), blob = null, verifier = null, mail = null, code_hash = null,
         ended_at = coalesce(ended_at, now())
   where id = p_id and owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such share link';
  end if;
end
$$;

-- The access check of SL-11, SL-12, SL-20 on the locked row r, shared by the open and the code request: 'gone' (also
-- while the owner's account is disabled), 'denied' (counted; at 10 the share locks) or 'ok'. p_access_hash is
-- H(LABEL("share-access") ‖ A). The comparison runs on SHA-256 of both sides, so its timing reveals nothing usable
-- about the verifier.
create function app.share_access(r app.share_links, p_found boolean, p_access_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not p_found or r.blob is null or r.expires_at <= now() then
    return 'gone';
  end if;
  if not exists (select 1 from app.accounts a where a.id = r.owner_account and a.disabled_at is null) then
    return 'gone';
  end if;
  if sha256(p_access_hash) is distinct from sha256(r.verifier) then
    update app.share_links s
       set failed_attempts = s.failed_attempts + 1,
           blob = case when s.failed_attempts + 1 >= 10 then null else s.blob end,
           verifier = case when s.failed_attempts + 1 >= 10 then null else s.verifier end,
           mail = case when s.failed_attempts + 1 >= 10 then null else s.mail end,
           code_hash = case when s.failed_attempts + 1 >= 10 then null else s.code_hash end,
           ended_at = case when s.failed_attempts + 1 >= 10 then now() end
     where s.id = r.id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'share_links', 'DENIED', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
    return 'denied';
  end if;
  return 'ok';
end
$$;

-- The recipient's open (SL-11, SL-12), for requests without a session, with the code check of MC-6 for a share with
-- email. p_code_hash is H(LABEL("mail-code") ‖ id ‖ code) or null. Result: 'ok' with meta and ciphertext (one view
-- counted, the code used; the ciphertext is deleted with the last view, in this transaction), 'denied', 'gone',
-- 'nocode' (none given or none current; not counted), 'wrong' (counted; the fifth wrong code locks the share) or
-- 'invalid' (a code for a share without email).
create function app.open_share_link(p_id uuid, p_access_hash bytea, p_code_hash bytea)
returns table (result text, meta bytea, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.share_links%rowtype;
  v_result text;
  v_last boolean;
begin
  perform app.purge_share_links();
  select * into r from app.share_links s where s.id = p_id for update;
  v_result := app.share_access(r, found, p_access_hash);
  if v_result <> 'ok' then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  v_result := app.mail_code_verdict(r.email, r.code_hash, r.code_until, p_code_hash);
  if v_result = 'wrong' then
    update app.share_links s
       set code_failures = s.code_failures + 1,
           blob = case when s.code_failures + 1 >= 5 then null else s.blob end,
           verifier = case when s.code_failures + 1 >= 5 then null else s.verifier end,
           mail = case when s.code_failures + 1 >= 5 then null else s.mail end,
           code_hash = case when s.code_failures + 1 >= 5 then null else s.code_hash end,
           ended_at = case when s.code_failures + 1 >= 5 then now() end
     where s.id = p_id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'share_links', 'WRONG_CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  end if;
  if v_result not in ('none', 'match') then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  v_last := cardinality(r.viewed_at) + 1 >= r.max_views;
  update app.share_links s
     set viewed_at = s.viewed_at || now(),
         blob = case when v_last then null else s.blob end,
         verifier = case when v_last then null else s.verifier end,
         mail = case when v_last then null else s.mail end,
         code_hash = null,
         ended_at = case when v_last then now() end
   where s.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'share_links', 'OPEN', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query select 'ok'::text, r.meta, r.blob;
end
$$;

-- Waits for the public calls that hold an open link of a newly disabled account (see above). Expired links are left
-- out: they are never served, and the purge locks them in its own order. symbolon-admin runs it as the owner.
create function app.settle_links() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform 1 from app.share_links l
   where l.owner_account = new.id and l.blob is not null and l.expires_at > now() order by l.id for update;
  perform 1 from app.request_links l
   where l.owner_account = new.id and l.blob is not null and l.expires_at > now() order by l.id for update;
  return null;
end
$$;

create trigger accounts_settle_links after update of disabled_at on app.accounts
  for each row when (new.disabled_at is not null and old.disabled_at is null and new.deleted_at is null)
  execute function app.settle_links();
grant execute on function app.purge_share_links(),
  app.create_share_link(uuid, bytea, bytea, bytea, timestamptz, integer, bytea), app.revoke_share_link(uuid),
  app.open_share_link(uuid, bytea, bytea) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 20 Request links (spec/18-request-links.md)
--
-- The server stores, per request, the clear terms (the AD of the sealed form, parsed by the server for expiry and
-- submission limit), the sealed form, the verifier V = H(LABEL("request-access") ‖ A), the requester's wrapped state
-- and the submissions (HPKE enc and ciphertext). It never sees the link key, the form key, the password, the request's
-- keys or the target vault; A arrives only with a fetch or a submission and is compared through its hash. Expiry, the
-- submission limit, revocation and the lock after 10 wrong access secrets are enforced here only (RL-12): the last
-- allowed submission ends the request in the same transaction. Pending submissions stay readable by the owner until
-- deleted or purged 30 days after the request ended (RL-13). Links of a disabled account: section 19.
----------------------------------------------------------------------------------------------------------------------

create table app.request_links (
  id              uuid    primary key,
  owner_account   uuid    not null references app.accounts,
  -- 32-bit prefix of the id for the audit trail (RL-16, as share links).
  log_ref         text    generated always as (substr(id::text, 1, 8)) stored,
  terms           bytea   not null check (octet_length(terms) between 1 and 256),
  blob            bytea   check (octet_length(blob) between 61 and 4157),
  verifier        bytea   check (octet_length(verifier) = 32),
  state           bytea   not null check (octet_length(state) between 1 and 8192),
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  max_submissions bigint  not null check (max_submissions between 1 and 10),
  submissions     bigint  not null default 0 check (submissions >= 0),
  failed_attempts bigint  not null default 0 check (failed_attempts between 0 and 10),
  revoked_at      timestamptz,
  -- When the sealed form was deleted (last submission, revocation, lock or expiry); null while the request is open.
  ended_at        timestamptz,
  -- Email confirmation (section 21).
  mail            bytea   check (octet_length(mail) = 317),
  email           boolean not null default false,
  code_hash       bytea   check (octet_length(code_hash) = 32),
  code_issued     timestamptz,
  code_until      timestamptz,
  codes_sent      bigint  not null default 0 check (codes_sent between 0 and 10),
  code_failures   bigint  not null default 0 check (code_failures between 0 and 5),
  constraint request_links_open check ((blob is null) = (verifier is null)),
  constraint request_links_ended check ((blob is null) = (ended_at is not null)),
  constraint request_links_count check (submissions <= max_submissions)
);
create index request_links_owner_idx on app.request_links (owner_account, id);
create index request_links_expiry_idx on app.request_links (expires_at) where blob is not null;
create index request_links_ended_idx on app.request_links (ended_at) where ended_at is not null;
comment on column app.request_links.blob
  is 'sensitive: sealed form, read only through app.open_request_link (audited)';
comment on column app.request_links.verifier
  is 'sensitive: compared only inside app.open_request_link and app.submit_request_link';
comment on column app.request_links.state
  is 'sensitive: wrapped key of the requester, read only through app.request_inbox (audited)';
comment on column app.request_links.mail is 'sensitive: sealed address (MC-4), handed only to the mail queue';
comment on column app.request_links.code_hash
  is 'sensitive: H(LABEL("mail-code") || id || code), compared inside open and submit';
create trigger request_links_audit after insert or update or delete on app.request_links
  for each row execute function app.audit('owner_account', 'log_ref');
alter table app.request_links enable row level security, force row level security;
create policy owner_all on app.request_links to app_owner using (true) with check (true);

create policy app_rw_read on app.request_links for select to app_rw
  using (owner_account = app.current_account_id() and app.may('account.read'));
grant select (id, owner_account, log_ref, created_at, expires_at, max_submissions, submissions, failed_attempts,
              revoked_at, ended_at, email, codes_sent, code_failures) on app.request_links to app_rw;

create table app.request_submissions (
  request_id  uuid        not null references app.request_links on delete cascade,
  -- 32-bit prefix of the request id for the audit trail (RL-16).
  log_ref     text        generated always as (substr(request_id::text, 1, 8)) stored,
  seq         bigint      not null check (seq between 1 and 10),
  received_at timestamptz not null default now(),
  enc         bytea       not null check (octet_length(enc) = 32),
  ct          bytea       not null check (octet_length(ct) between 272 and 16400),
  primary key (request_id, seq)
);
comment on column app.request_submissions.ct
  is 'sensitive: ciphertext, read only through app.request_inbox (audited)';
create trigger request_submissions_audit after insert or update or delete on app.request_submissions
  for each row execute function app.audit('log_ref', 'seq');
alter table app.request_submissions enable row level security, force row level security;
create policy owner_all on app.request_submissions to app_owner using (true) with check (true);

create policy app_rw_read on app.request_submissions for select to app_rw
  using (app.may('account.read') and exists (select 1 from app.request_links l
                                              where l.id = request_id and l.owner_account = app.current_account_id()));
grant select (request_id, log_ref, seq, received_at) on app.request_submissions to app_rw;

-- Deletes the sealed form, sealed address and code of at most 100 expired requests and at most 100 rows (with their
-- submissions) that ended more than 30 days ago (RL-13). Called by create, list and the public calls, and periodically
-- by the server.
create function app.purge_request_links() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ended integer;
  v_deleted integer;
begin
  update app.request_links set blob = null, verifier = null, mail = null, code_hash = null, ended_at = expires_at
   where id in (select r.id from app.request_links r where r.blob is not null and r.expires_at <= now()
                 order by r.expires_at limit 100);
  get diagnostics v_ended = row_count;
  delete from app.request_links
   where id in (select r.id from app.request_links r where r.ended_at < now() - interval '30 days'
                 order by r.ended_at limit 100);
  get diagnostics v_deleted = row_count;
  return v_ended + v_deleted;
end
$$;

-- Stores a request of the current account (RL-10), with the optional sealed address (MC-4). The server has parsed the
-- terms and passes expiry and limit; the expiry must lie in the future and at most 30 days (plus one hour for clock
-- skew) ahead. At most 32 open requests and 128 rows per account.
create function app.create_request_link(p_id uuid, p_terms bytea, p_blob bytea, p_verifier bytea, p_state bytea,
                                        p_expires timestamptz, p_max integer, p_mail bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  if p_expires <= now() or p_expires > now() + interval '30 days 1 hour' then
    raise exception using errcode = 'SY002', message = 'expiry out of range';
  end if;
  perform app.purge_request_links();
  perform pg_advisory_xact_lock(hashtextextended('request-links:' || v_me::text, 0));
  if (select count(*) from app.request_links
       where owner_account = v_me and blob is not null and expires_at > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open request links';
  end if;
  if (select count(*) from app.request_links where owner_account = v_me) >= 128 then
    raise exception using errcode = 'SY010', message = 'too many request links';
  end if;
  insert into app.request_links (id, owner_account, terms, blob, verifier, state, expires_at, max_submissions, mail,
                                 email)
  values (p_id, v_me, p_terms, p_blob, p_verifier, p_state, p_expires, p_max, p_mail, p_mail is not null);
end
$$;

-- Ends a request of the current account now (RL-14): sealed form, verifier, sealed address and code are deleted;
-- pending submissions stay.
create function app.revoke_request_link(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.request_links
     set revoked_at = coalesce(revoked_at, now()), blob = null, verifier = null, mail = null, code_hash = null,
         ended_at = coalesce(ended_at, now())
   where id = p_id and owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request link';
  end if;
end
$$;

-- The access check of RL-12, RL-21 on the locked row r, shared by open, submit and the code request (as
-- app.share_access). p_access_hash is H(LABEL("request-access") ‖ A).
create function app.request_access(r app.request_links, p_found boolean, p_access_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not p_found or r.blob is null or r.expires_at <= now() then
    return 'gone';
  end if;
  if not exists (select 1 from app.accounts a where a.id = r.owner_account and a.disabled_at is null) then
    return 'gone';
  end if;
  if sha256(p_access_hash) is distinct from sha256(r.verifier) then
    update app.request_links q
       set failed_attempts = q.failed_attempts + 1,
           blob = case when q.failed_attempts + 1 >= 10 then null else q.blob end,
           verifier = case when q.failed_attempts + 1 >= 10 then null else q.verifier end,
           mail = case when q.failed_attempts + 1 >= 10 then null else q.mail end,
           code_hash = case when q.failed_attempts + 1 >= 10 then null else q.code_hash end,
           ended_at = case when q.failed_attempts + 1 >= 10 then now() end
     where q.id = r.id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'request_links', 'DENIED', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
    return 'denied';
  end if;
  return 'ok';
end
$$;

-- MC-6 for request links on the locked row r after the access check: the verdict of app.mail_code_verdict; a wrong
-- code is counted (the fifth locks the request).
create function app.request_code(r app.request_links, p_code_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_result text := app.mail_code_verdict(r.email, r.code_hash, r.code_until, p_code_hash);
begin
  if v_result = 'wrong' then
    update app.request_links q
       set code_failures = q.code_failures + 1,
           blob = case when q.code_failures + 1 >= 5 then null else q.blob end,
           verifier = case when q.code_failures + 1 >= 5 then null else q.verifier end,
           mail = case when q.code_failures + 1 >= 5 then null else q.mail end,
           code_hash = case when q.code_failures + 1 >= 5 then null else q.code_hash end,
           ended_at = case when q.code_failures + 1 >= 5 then now() end
     where q.id = r.id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'request_links', 'WRONG_CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  end if;
  return v_result;
end
$$;

-- The submitter page's fetch (RL-12, MC-6, MC-7): with the right code a request with email extends the code to 60
-- minutes after its issue (time to fill in the form) without using it. Results as app.open_share_link.
create function app.open_request_link(p_id uuid, p_access_hash bytea, p_code_hash bytea)
returns table (result text, terms bytea, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
  v_result text;
begin
  perform app.purge_request_links();
  select * into r from app.request_links q where q.id = p_id for update;
  v_result := app.request_access(r, found, p_access_hash);
  if v_result = 'ok' then
    v_result := app.request_code(r, p_code_hash);
  end if;
  if v_result not in ('none', 'match') then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  if v_result = 'match' then
    update app.request_links q set code_until = q.code_issued + interval '60 minutes' where q.id = p_id;
  end if;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'OPEN', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query select 'ok'::text, r.terms, r.blob;
end
$$;

-- A submission (RL-12, MC-6, MC-7): stores enc and ct under the next seq and the server's time; the last allowed one
-- deletes the sealed form and the verifier in the same transaction. A request with email needs the current code and
-- uses it. Results as app.open_share_link.
create function app.submit_request_link(p_id uuid, p_access_hash bytea, p_code_hash bytea, p_enc bytea, p_ct bytea)
returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
  v_result text;
  v_last boolean;
begin
  perform app.purge_request_links();
  select * into r from app.request_links q where q.id = p_id for update;
  v_result := app.request_access(r, found, p_access_hash);
  if v_result = 'ok' then
    v_result := app.request_code(r, p_code_hash);
  end if;
  if v_result not in ('none', 'match') then
    return v_result;
  end if;
  v_last := r.submissions + 1 >= r.max_submissions;
  insert into app.request_submissions (request_id, seq, enc, ct) values (p_id, r.submissions + 1, p_enc, p_ct);
  update app.request_links q
     set submissions = q.submissions + 1,
         blob = case when v_last then null else q.blob end,
         verifier = case when v_last then null else q.verifier end,
         mail = case when v_last then null else q.mail end,
         code_hash = null,
         ended_at = case when v_last then now() end
   where q.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'SUBMIT', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;

-- The owner's inbox (18 §7): the stored state and every pending submission of a request of the current account,
-- one row per submission (seq null when there is none). The only way to the state and the ciphertexts; audited.
create function app.request_inbox(p_id uuid)
returns table (state bytea, seq bigint, received_at timestamptz, enc bytea, ct bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
begin
  if not app.may('account.read') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select * into r from app.request_links q where q.id = p_id and q.owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request link';
  end if;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (app.current_account_id(), 'request_links', 'INBOX',
          jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query
    select r.state, s.seq, s.received_at, s.enc, s.ct
      from (select 1) one left join app.request_submissions s on s.request_id = p_id
     order by s.seq;
end
$$;

-- Removes one pending submission of a request of the current account (after import or discard).
create function app.delete_request_submission(p_id uuid, p_seq bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ref text;
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select r.log_ref into v_ref from app.request_links r
   where r.id = p_id and r.owner_account = app.current_account_id();
  delete from app.request_submissions s where s.request_id = p_id and s.seq = p_seq and v_ref is not null;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such submission';
  end if;
end
$$;

-- A deleted account's requests and their submissions go with it (05 §15.1).
create function app.request_links_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.request_links where owner_account = new.id;
  return new;
end
$$;

create trigger accounts_request_links_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null) execute function app.request_links_forget();
grant execute on function app.purge_request_links(),
  app.create_request_link(uuid, bytea, bytea, bytea, bytea, timestamptz, integer, bytea),
  app.revoke_request_link(uuid), app.open_request_link(uuid, bytea, bytea),
  app.submit_request_link(uuid, bytea, bytea, bytea, bytea), app.request_inbox(uuid),
  app.delete_request_submission(uuid, bigint) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 21 Email confirmation of share and request links (spec/18-request-links.md §10, MC-1…MC-16)
--
-- A link with email carries the sealed address E (317 bytes, CAEAD-GCM under K_mail, a key from the link). The API
-- server never opens it. A code request brings K_mail; the server then stores the hash of a fresh 6-digit code with
-- the link and queues one job (owner, kind, link, E, K_mail, code) for the separate mailer, which connects as its
-- own role app_mailer and can only claim jobs and report their outcome (app.claim_mail, app.mail_result). E, K_mail
-- and the code leave the queue row when the mailer reports or when the job expires (10 minutes); the row itself
-- stays 24 hours for the per-owner limit and is then deleted. No hash of an address is ever stored.
--
-- The gate is server-enforced only (MC-6, like expiry): an open or submission of a link with email needs the current
-- code; a wrong one is counted and the fifth locks the link. Limits against mail-bombing (MC-8, MC-12): one code per
-- link and 60 s, 10 per link, 20 per owner and 24 hours, 200 queued jobs in total.
----------------------------------------------------------------------------------------------------------------------

create table app.mail_jobs (
  id            bigint      generated always as identity primary key,
  owner_account uuid        not null,
  kind          bigint      not null check (kind in (1, 2)),  -- 1 share link, 2 request link (MC-4)
  link_id       uuid        not null,
  -- 32-bit prefix of the link id for the audit trail (as share and request links).
  log_ref       text        generated always as (substr(link_id::text, 1, 8)) stored,
  sealed        bytea       check (octet_length(sealed) = 317),
  mail_key      bytea       check (octet_length(mail_key) = 32),
  code          text        check (code ~ '^[0-9]{6}$'),
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  claimed_at    timestamptz,
  done_at       timestamptz,
  outcome       text        check (outcome in ('sent', 'failed', 'limited', 'invalid', 'expired')),
  constraint mail_jobs_secrets check ((sealed is null) = (mail_key is null) and (sealed is null) = (code is null)),
  constraint mail_jobs_done check ((done_at is null) = (outcome is null) and (outcome is null) = (sealed is not null))
);
create index mail_jobs_owner_idx on app.mail_jobs (owner_account, created_at);
create index mail_jobs_pending_idx on app.mail_jobs (id) where claimed_at is null and sealed is not null;
create index mail_jobs_created_idx on app.mail_jobs (created_at);
comment on column app.mail_jobs.sealed is 'sensitive: sealed address, read only by app.claim_mail';
comment on column app.mail_jobs.mail_key is 'sensitive: address key K_mail, read only by app.claim_mail';
comment on column app.mail_jobs.code is 'sensitive: one-time code, read only by app.claim_mail';
create trigger mail_jobs_audit after insert or update or delete on app.mail_jobs
  for each row execute function app.audit('owner_account', 'log_ref', 'outcome');
alter table app.mail_jobs enable row level security, force row level security;
create policy owner_all on app.mail_jobs to app_owner using (true) with check (true);

-- Wipes the secrets of at most 100 jobs that expired unreported and deletes at most 100 rows older than 24 hours.
create function app.purge_mail_jobs() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expired integer;
  v_deleted integer;
begin
  update app.mail_jobs set sealed = null, mail_key = null, code = null, done_at = now(), outcome = 'expired'
   where id in (select j.id from app.mail_jobs j where j.sealed is not null and j.expires_at <= now()
                 order by j.id limit 100);
  get diagnostics v_expired = row_count;
  delete from app.mail_jobs
   where id in (select j.id from app.mail_jobs j where j.created_at < now() - interval '24 hours'
                 order by j.id limit 100);
  get diagnostics v_deleted = row_count;
  return v_expired + v_deleted;
end
$$;

-- Queues one code mail (MC-5) unless the owner sent 20 in the last 24 hours or 200 jobs wait (MC-12). Internal:
-- only the code requests below call it. Serialised by one advisory lock, so that the caps hold under concurrency.
create function app.queue_mail(p_owner uuid, p_kind bigint, p_link uuid, p_sealed bytea, p_mail_key bytea,
                               p_code text) returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('mail-queue', 0));
  if (select count(*) from app.mail_jobs
       where owner_account = p_owner and created_at > now() - interval '24 hours') >= 20 then
    return false;
  end if;
  if (select count(*) from app.mail_jobs
       where claimed_at is null and sealed is not null and expires_at > now()) >= 200 then
    return false;
  end if;
  insert into app.mail_jobs (owner_account, kind, link_id, sealed, mail_key, code, expires_at)
  values (p_owner, p_kind, p_link, p_sealed, p_mail_key, p_code, now() + interval '10 minutes');
  return true;
end
$$;

-- The code check of MC-6 on the values of a locked link row: 'none' (a link without email and no code given),
-- 'invalid' (a code for a link without email), 'nocode' (email, but no code given or no current code), 'wrong' or
-- 'match'. The hashes are compared as SHA-256 of both sides (as the verifiers).
create function app.mail_code_verdict(p_email boolean, p_stored bytea, p_until timestamptz, p_given bytea)
returns text
language plpgsql set search_path = app, pg_temp
as $$
begin
  if not p_email then
    return case when p_given is null then 'none' else 'invalid' end;
  end if;
  if p_given is null or p_stored is null or p_until <= now() then
    return 'nocode';
  end if;
  if sha256(p_given) is distinct from sha256(p_stored) then
    return 'wrong';
  end if;
  return 'match';
end
$$;

-- A code request for a share with email (MC-5). p_code and p_code_hash come from the server's CSPRNG. Result: 'ok'
-- (code stored, job queued), 'gone', 'denied', 'nomail' or 'limited' (MC-8, MC-12).
create function app.send_share_link_code(p_id uuid, p_access_hash bytea, p_mail_key bytea, p_code text,
                                         p_code_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.share_links%rowtype;
  v_result text;
begin
  perform app.purge_share_links();
  perform app.purge_mail_jobs();
  select * into r from app.share_links s where s.id = p_id for update;
  v_result := app.share_access(r, found, p_access_hash);
  if v_result <> 'ok' then
    return v_result;
  end if;
  if r.mail is null then
    return 'nomail';
  end if;
  if r.code_issued > now() - interval '60 seconds' or r.codes_sent >= 10 then
    return 'limited';
  end if;
  if not app.queue_mail(r.owner_account, 1::bigint, p_id, r.mail, p_mail_key, p_code) then
    return 'limited';
  end if;
  update app.share_links s
     set code_hash = p_code_hash, code_issued = now(), code_until = now() + interval '10 minutes',
         codes_sent = s.codes_sent + 1
   where s.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'share_links', 'CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;

-- A code request for a request with email (MC-5). Results as app.send_share_link_code.
create function app.send_request_link_code(p_id uuid, p_access_hash bytea, p_mail_key bytea, p_code text,
                                           p_code_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
  v_result text;
begin
  perform app.purge_request_links();
  perform app.purge_mail_jobs();
  select * into r from app.request_links q where q.id = p_id for update;
  v_result := app.request_access(r, found, p_access_hash);
  if v_result <> 'ok' then
    return v_result;
  end if;
  if r.mail is null then
    return 'nomail';
  end if;
  if r.code_issued > now() - interval '60 seconds' or r.codes_sent >= 10 then
    return 'limited';
  end if;
  if not app.queue_mail(r.owner_account, 2::bigint, p_id, r.mail, p_mail_key, p_code) then
    return 'limited';
  end if;
  update app.request_links q
     set code_hash = p_code_hash, code_issued = now(), code_until = now() + interval '10 minutes',
         codes_sent = q.codes_sent + 1
   where q.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;

-- The mailer (MC-10): claim and report, only without an account or machine identity (as the push notifier).

-- Claims at most 32 jobs (p_limit, clamped) that are neither claimed nor expired and whose owner is not disabled
-- (SL-20, RL-21), and returns them with their secrets. A claimed job is never handed out again; jobs of a disabled
-- account go out if it is enabled before their 10 minutes have passed.
create function app.claim_mail(p_limit integer)
returns table (id bigint, kind bigint, link_id uuid, sealed bytea, mail_key bytea, code text,
               expires_at timestamptz)
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'mailer only';
  end if;
  perform app.purge_mail_jobs();
  return query
  with c as (
    select j.id from app.mail_jobs j
     where j.claimed_at is null and j.sealed is not null and j.expires_at > now()
       and exists (select 1 from app.accounts a where a.id = j.owner_account and a.disabled_at is null)
     order by j.id
     limit least(greatest(p_limit, 0), 32)
       for update skip locked
  )
  update app.mail_jobs j set claimed_at = now()
    from c where j.id = c.id
  returning j.id, j.kind, j.link_id, j.sealed, j.mail_key, j.code, j.expires_at;
end
$$;

-- Records the outcome of a claimed job and wipes its secrets: 'sent', 'failed', 'limited' (MC-13) or 'invalid' (the
-- sealed address did not open or failed MC-3).
create function app.mail_result(p_id bigint, p_outcome text) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'mailer only';
  end if;
  if p_outcome not in ('sent', 'failed', 'limited', 'invalid') then
    raise exception using errcode = 'SY002', message = 'unknown outcome';
  end if;
  update app.mail_jobs
     set sealed = null, mail_key = null, code = null, done_at = now(), outcome = p_outcome
   where id = p_id and claimed_at is not null and done_at is null;
end
$$;

-- A deleted account's queued mails go with it (05 §15.1).
create function app.mail_jobs_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.mail_jobs where owner_account = new.id;
  return new;
end
$$;

create trigger accounts_mail_jobs_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null) execute function app.mail_jobs_forget();
grant execute on function app.purge_mail_jobs(), app.send_share_link_code(uuid, bytea, bytea, text, bytea),
  app.send_request_link_code(uuid, bytea, bytea, text, bytea) to app_rw;

-- The mailer is optional and off by default, its role created by the operator, never by a migration. An operator who
-- installs it later runs these two grants as app_owner (docs/betrieb.md).
do $$
begin
  if exists (select from pg_roles where rolname = 'app_mailer') then
    grant usage on schema app to app_mailer;
    grant execute on function app.claim_mail(integer), app.mail_result(bigint, text) to app_mailer;
  end if;
end
$$;

----------------------------------------------------------------------------------------------------------------------
-- 22 AI agents: approval per use (spec/23-ai-agents.md §3.1)
--
-- An agent is a machine of the account (AG-1). Its session may store requests (privilege agent.request): an opaque SC
-- envelope to the account identity, kept for at most 10 minutes, at most 4 open per machine and 32 per account. The
-- account's devices list the open requests and store one decision per request (an opaque SC envelope to the agent's
-- bundle); the requesting machine fetches it. Nothing here is a security decision: the devices and the agent check
-- everything against their validated logs and the agent record (AG-9, AG-12).
----------------------------------------------------------------------------------------------------------------------

create table app.agent_requests (
  id          uuid  primary key,
  account_id  uuid  not null references app.accounts,
  machine_id  uuid  not null references app.machines on delete cascade,
  envelope    bytea not null check (octet_length(envelope) between 1 and 16384),
  hint        bytea check (octet_length(hint) = 1097), -- for the push pings (spec/23 AG-29); null: none
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  decision    bytea check (octet_length(decision) between 1 and 131072),
  decided_at  timestamptz,
  constraint agent_requests_decided check ((decision is null) = (decided_at is null))
);
create index agent_requests_account_idx on app.agent_requests (account_id, created_at);
create index agent_requests_machine_idx on app.agent_requests (machine_id);
create index agent_requests_expiry_idx on app.agent_requests (expires_at);
comment on column app.agent_requests.envelope is 'sensitive: ciphertext, read only through app.list_agent_requests';
comment on column app.agent_requests.hint is 'sensitive: ciphertext, read only by app.claim_push';
comment on column app.agent_requests.decision is 'sensitive: ciphertext, read only through app.get_agent_decision';
create trigger agent_requests_audit after insert or update or delete on app.agent_requests
  for each row execute function app.audit('account_id', 'machine_id');
alter table app.agent_requests enable row level security, force row level security;
create policy owner_all on app.agent_requests to app_owner using (true) with check (true);

-- Deletes at most 100 expired requests, decided or not (spec/23 §3.1). Called by every new request and hourly by the
-- server.
create function app.purge_agent_requests() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_deleted integer;
begin
  delete from app.agent_requests
   where id in (select r.id from app.agent_requests r where r.expires_at <= now() order by r.expires_at limit 100);
  get diagnostics v_deleted = row_count;
  return v_deleted;
end
$$;

-- Stores an open request of the current machine (AG-8): at most 4 open per machine, 32 per account.
create function app.create_agent_request(p_id uuid, p_envelope bytea, p_hint bytea) returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_machine uuid := app.current_machine();
  v_account uuid := app.machine_account();
  v_expires timestamptz := now() + interval '10 minutes';
begin
  if v_machine is null or not app.may('agent.request') then
    raise exception using errcode = '42501', message = 'machine sign-in required';
  end if;
  perform app.purge_agent_requests();
  perform pg_advisory_xact_lock(hashtextextended('agent-requests:' || v_account::text, 0));
  if (select count(*) from app.agent_requests where machine_id = v_machine and expires_at > now()) >= 4 then
    raise exception using errcode = 'SY010', message = 'too many open agent requests of this machine';
  end if;
  if (select count(*) from app.agent_requests where account_id = v_account and expires_at > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open agent requests of this account';
  end if;
  insert into app.agent_requests (id, account_id, machine_id, envelope, hint, expires_at)
  values (p_id, v_account, v_machine, p_envelope, p_hint, v_expires);
  return v_expires;
end
$$;

-- The decision of one of the current machine's unexpired requests (null while undecided); SY005 for any other id.
create function app.get_agent_decision(p_id uuid) returns table (decided boolean, decision bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if app.current_machine() is null or not app.may('agent.request') then
    raise exception using errcode = '42501', message = 'machine sign-in required';
  end if;
  return query select r.decision is not null, r.decision from app.agent_requests r
                where r.id = p_id and r.machine_id = app.current_machine() and r.expires_at > now();
  if not found then
    raise exception using errcode = 'SY005', message = 'unknown agent request';
  end if;
end
$$;

-- The open, undecided requests of the current account from active machines, oldest first (at most 32).
create function app.list_agent_requests()
returns table (id uuid, machine_id uuid, envelope bytea, created_at timestamptz)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.read') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  return query select r.id, r.machine_id, r.envelope, r.created_at
                 from app.agent_requests r join app.machines m on m.id = r.machine_id
                where r.account_id = v_me and r.decision is null and r.expires_at > now() and m.revoked_at is null
                order by r.created_at, r.id limit 32;
end
$$;

-- Stores the decision of an open, undecided request of the current account, once; SY005 for any other request.
create function app.put_agent_decision(p_id uuid, p_decision bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.agent_requests set decision = p_decision, decided_at = now()
   where id = p_id and account_id = v_me and decision is null and expires_at > now();
  if not found then
    raise exception using errcode = 'SY005', message = 'no open agent request';
  end if;
end
$$;

-- A revoked machine's requests go with the revocation (spec/23 AG-2).
create function app.agent_requests_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.agent_requests where machine_id = new.id;
  return null;
end
$$;

create trigger machines_agent_requests_forget after update of revoked_at on app.machines
  for each row when (new.revoked_at is not null and old.revoked_at is null)
  execute function app.agent_requests_forget();
grant execute on function app.purge_agent_requests(), app.create_agent_request(uuid, bytea, bytea),
  app.get_agent_decision(uuid), app.list_agent_requests(), app.put_agent_decision(uuid, bytea) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 23 Transparency log of account logs (spec/20-transparency.md)
--
-- One leaf per account-log entry, appended by a trigger in the transaction that stores the entry (TL-1, TL-11):
--   leaf       = CBOR {v: 1, seq, entry: entry_hash, account: tag}   (canonical key order: v, seq, entry, account)
--   tag        = SHA-256("symbolon/v1/tlog-account" || account id)
--   leaf_input = "symbolon/v1/tlog-leaf" || leaf;  leaf_hash = SHA-256(0x00 || leaf_input)   (RFC 9162 §2.1.1)
-- The tree's compact range (frontier: the roots of its perfect subtrees, largest first) is kept in one row and
-- extended under one lock for the whole tree, so that leaf indexes have no gaps and follow commit order. The tree
-- head is computed from the frontier (server/internal/store, core/tlog).
--
-- What the runtime role sees: the tree head, the leaf hashes (for proofs) and the stored records of co-signers through
-- definer functions, also without a session (the witness API, TL-12, serves no leaves); the leaves themselves only
-- with an account session (TL-13). Nothing here is sensitive: the leaves hold a hash of a random id, a position and a
-- hash. The leaves and the tree are derivations of the audited account-log entries and not audited themselves; the
-- records are.
--
-- A record (C2SP, TL-14) is one signed note: a checkpoint with the line of the log key and every line of one co-signer.
-- It is replaced only as a whole, by a newer one (a larger size, or the same size and a later time) or by one of
-- another origin: a new generation (CL-1) may start with a smaller tree. The API server checks a record before it
-- stores it.
----------------------------------------------------------------------------------------------------------------------

create table app.tlog_leaves (
  idx         bigint      primary key check (idx >= 0),
  account_tag bytea       not null check (octet_length(account_tag) = 32),
  seq         bigint      not null check (seq >= 0),
  entry_hash  bytea       not null check (octet_length(entry_hash) = 32),
  leaf        bytea       not null check (octet_length(leaf) between 1 and 128),
  leaf_hash   bytea       not null check (octet_length(leaf_hash) = 32),
  created_at  timestamptz not null default now()
);
comment on table app.tlog_leaves is 'transparency log: one leaf per account-log entry (spec/20 TL-1); not sensitive';
alter table app.tlog_leaves enable row level security, force row level security;
create policy owner_all on app.tlog_leaves to app_owner using (true) with check (true);

create table app.tlog_tree (
  id       boolean primary key default true check (id),
  size     bigint  not null default 0 check (size >= 0),
  frontier bytea[] not null default '{}'
);
insert into app.tlog_tree default values;
alter table app.tlog_tree enable row level security, force row level security;
create policy owner_all on app.tlog_tree to app_owner using (true) with check (true);

create table app.tlog_records (
  cosigner    text        primary key check (octet_length(cosigner) between 1 and 255),
  origin      text        not null check (octet_length(origin) between 1 and 255),
  size        bigint      not null check (size >= 1),
  cosigned_at bigint      not null check (cosigned_at >= 0),
  note        bytea       not null check (octet_length(note) between 1 and 65536),
  updated_at  timestamptz not null default now()
);
comment on table app.tlog_records
  is 'transparency log: the newest record of each co-signer (spec/20 TL-14); not sensitive';
create trigger tlog_records_audit after insert or update or delete on app.tlog_records
  for each row execute function app.audit('cosigner');
alter table app.tlog_records enable row level security, force row level security;
create policy owner_all on app.tlog_records to app_owner using (true) with check (true);

-- The operator's one-time confirmation that the log key may sign although its consistency lock is missing (LK-3b,
-- symbolon-admin tlog resume): the size and root the operator looked at. The signer takes the row, and one older than
-- an hour does not count, so that a restored database confirms nothing.
create table app.tlog_resume (
  id         boolean     primary key default true check (id),
  size       bigint      not null check (size >= 0),
  root       bytea       not null check (octet_length(root) = 32),
  created_at timestamptz not null default now()
);
comment on table app.tlog_resume
  is 'operator confirmation for a missing consistency lock (spec/20 LK-3b), taken by the signer';
create trigger tlog_resume_audit after insert or update or delete on app.tlog_resume
  for each row execute function app.audit('size');
alter table app.tlog_resume enable row level security, force row level security;
create policy owner_all on app.tlog_resume to app_owner using (true) with check (true);

-- Canonical CBOR head of an unsigned integer (major type 0).
create function app.tlog_uint(p bigint) returns bytea
language sql immutable set search_path = app, pg_temp
as $$
  select case
    when p < 24 then set_byte('\x00'::bytea, 0, p::integer)
    when p < 256 then '\x18'::bytea || set_byte('\x00'::bytea, 0, p::integer)
    when p < 65536 then '\x19'::bytea || substring(int8send(p) from 7 for 2)
    when p < 4294967296 then '\x1a'::bytea || substring(int8send(p) from 5 for 4)
    else '\x1b'::bytea || int8send(p)
  end
$$;

-- Appends the leaf of an account-log entry and extends the frontier (TL-11). Callers hold the tree lock.
create function app.tlog_add(p_account uuid, p_seq bigint, p_entry bytea) returns void
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_tag   bytea;
  v_leaf  bytea;
  v_hash  bytea;
  v_size  bigint;
  v_front bytea[];
  v_node  bytea;
  v_s     bigint;
  v_n     integer;
begin
  v_tag := sha256(convert_to('symbolon/v1/tlog-account', 'UTF8') || uuid_send(p_account));
  v_leaf := '\xa4617601'::bytea || '\x63736571'::bytea || app.tlog_uint(p_seq)
         || '\x65656e7472795820'::bytea || p_entry
         || '\x676163636f756e745820'::bytea || v_tag;
  v_hash := sha256('\x00'::bytea || convert_to('symbolon/v1/tlog-leaf', 'UTF8') || v_leaf);
  select t.size, t.frontier into v_size, v_front from app.tlog_tree t where t.id for update;
  insert into app.tlog_leaves (idx, account_tag, seq, entry_hash, leaf, leaf_hash)
  values (v_size, v_tag, p_seq, p_entry, v_leaf, v_hash);
  v_node := v_hash;
  v_s := v_size;
  while v_s % 2 = 1 loop
    v_n := cardinality(v_front);
    v_node := sha256('\x01'::bytea || v_front[v_n] || v_node);
    v_front := v_front[1:v_n - 1];
    v_s := v_s / 2;
  end loop;
  update app.tlog_tree set size = v_size + 1, frontier = v_front || v_node where id;
end
$$;

-- Trigger of the account-log insert: one leaf per entry, under one lock for the whole tree, so that indexes follow
-- commit order. Definer: the runtime role cannot write the tree. A failure here fails the entry's insert.
create function app.tlog_append() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('tlog', 0));
  perform app.tlog_add(new.log_id, new.seq, new.entry_hash);
  return null;
end
$$;

create trigger log_entries_tlog after insert on app.log_entries
  for each row when (new.log_kind = 'account') execute function app.tlog_append();
-- The tree head: the number of leaves and the frontier (TL-12, public).
create function app.tlog_head(out p_size bigint, out p_frontier bytea[])
language sql stable security definer set search_path = app, pg_temp
as $$ select t.size, t.frontier from app.tlog_tree t where t.id $$;

-- The leaf hashes with p_from <= index < p_upto in order, for consistency proofs and roots at a size (public).
create function app.tlog_leaf_hashes(p_from bigint, p_upto bigint) returns setof bytea
language sql stable security definer set search_path = app, pg_temp
as $$ select l.leaf_hash from app.tlog_leaves l where l.idx >= p_from and l.idx < p_upto order by l.idx $$;

-- The stored records of an origin (public).
create function app.tlog_records_of(p_origin text, out p_cosigner text, out p_size bigint, out p_time bigint, out p_note bytea)
returns setof record
language sql stable security definer set search_path = app, pg_temp
as $$
  select r.cosigner, r.size, r.cosigned_at, r.note from app.tlog_records r where r.origin = p_origin order by r.cosigner
$$;

-- Stores a record the API server checked (TL-14). Returns whether it was stored.
create function app.tlog_put_record(p_origin text, p_cosigner text, p_size bigint, p_time bigint, p_note bytea)
returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  if p_size > (select t.size from app.tlog_tree t where t.id) then
    return false;
  end if;
  insert into app.tlog_records as r (cosigner, origin, size, cosigned_at, note)
  values (p_cosigner, p_origin, p_size, p_time, p_note)
  on conflict (cosigner) do update
    set origin = excluded.origin, size = excluded.size, cosigned_at = excluded.cosigned_at, note = excluded.note,
        updated_at = now()
    where excluded.origin <> r.origin or excluded.size > r.size
       or (excluded.size = r.size and excluded.cosigned_at > r.cosigned_at);
  get diagnostics v_n = row_count;
  return v_n = 1;
end
$$;

-- Takes the operator's confirmation: no row if there is none or it is older than an hour.
create function app.tlog_take_resume(out p_size bigint, out p_root bytea) returns setof record
language sql security definer set search_path = app, pg_temp
as $$
  with taken as (delete from app.tlog_resume returning size, root, created_at)
  select t.size, t.root from taken t where t.created_at > now() - interval '1 hour'
$$;

create policy app_rw_read on app.tlog_leaves for select to app_rw
  using (app.current_account_id() is not null and app.may('account.read'));
grant select (idx, leaf) on app.tlog_leaves to app_rw;
grant execute on function app.tlog_head(), app.tlog_leaf_hashes(bigint, bigint), app.tlog_records_of(text),
  app.tlog_put_record(text, text, bigint, bigint, bytea), app.tlog_take_resume() to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 24 Notifications without content (spec/17-notifications.md)
--
-- A device authority that opted in stores one push subscription (endpoint, p256dh, auth of RFC 8291). Writes that
-- create an object an account can read (NT-1) mark the subscriptions of that account's devices pending, in the same
-- transaction, except the subscription of the writing device (NT-3). The server's notifier claims pending
-- subscriptions without an account identity, sends one constant, encrypted ping per subscription and reports the
-- outcome (NT-15). A pending mark is a flag, so any number of writes before the ping is sent makes one ping.
--
-- Endpoint and keys are sensitive (they let anyone wake the device): the runtime role reads them only through the
-- claim. The delivery bookkeeping lives in its own table that the runtime role cannot touch at all; it changes on
-- every write and every ping and carries no content, so it is not audited (the subscription itself is).
----------------------------------------------------------------------------------------------------------------------

create table app.push_subscriptions (
  id           uuid        primary key default gen_random_uuid(),
  account_id   uuid        not null,
  authority_id uuid        not null,
  endpoint     text        not null check (octet_length(endpoint) between 1 and 1000),
  p256dh       bytea       not null check (octet_length(p256dh) = 65),
  auth         bytea       not null check (octet_length(auth) = 16),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  constraint push_subscriptions_device_key unique (account_id, authority_id),
  constraint push_subscriptions_authority_fkey foreign key (account_id, authority_id)
    references app.authorities (account_id, id) on delete cascade
);
comment on column app.push_subscriptions.endpoint is 'sensitive: push resource URL, read only by app.claim_push';
comment on column app.push_subscriptions.p256dh is 'sensitive: subscription key, read only by app.claim_push';
comment on column app.push_subscriptions.auth is 'sensitive: subscription secret, read only by app.claim_push';
create trigger push_subscriptions_audit after insert or update or delete on app.push_subscriptions
  for each row execute function app.audit('account_id', 'authority_id');
alter table app.push_subscriptions enable row level security, force row level security;
create policy owner_all on app.push_subscriptions to app_owner using (true) with check (true);

create policy app_rw_read on app.push_subscriptions for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
grant select (id, account_id, authority_id, created_at, updated_at) on app.push_subscriptions to app_rw;
create table app.push_delivery (
  subscription_id uuid        primary key references app.push_subscriptions on delete cascade,
  queued_at       timestamptz, -- pending since (null: nothing pending)
  sent_at         timestamptz, -- last ping sent
  not_before      timestamptz, -- deferred by a 429 of the push service
  failures        integer     not null default 0 check (failures >= 0)
);
create index push_delivery_queued_idx on app.push_delivery (queued_at) where queued_at is not null;
alter table app.push_delivery enable row level security, force row level security;
create policy owner_all on app.push_delivery to app_owner using (true) with check (true);

-- Marks the subscriptions of the given accounts pending, except the writing device's (NT-1, NT-3). Internal: only the
-- triggers below call it.
create function app.push_queue_accounts(p_accounts uuid[]) returns void
language sql security definer set search_path = app, pg_temp
as $$
  update app.push_delivery d set queued_at = now()
    from app.push_subscriptions s
   where d.subscription_id = s.id and d.queued_at is null and s.account_id = any (p_accounts)
     and s.authority_id is distinct from app.current_authority_id()
$$;

-- One trigger function for every write of NT-1 (and the removal of an authority's subscription, NT-11). Which
-- accounts can read the new object follows the server-side mirror (memberships, emergency setups).
create function app.push_on_write() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_accounts uuid[];
begin
  case tg_table_name
    when 'log_entries' then
      if new.log_kind = 'account' then
        v_accounts := array[new.log_id];
      elsif new.log_kind = 'vault' then
        select array_agg(m.account_id) into v_accounts from app.vault_members m where m.vault_id = new.log_id;
      else
        select array_agg(m.account_id) into v_accounts from app.org_members m where m.org_id = new.log_id;
      end if;
    when 'vault_heads' then
      select array_agg(m.account_id) into v_accounts from app.vault_members m where m.vault_id = new.vault_id;
    when 'vault_members', 'org_members', 'envelopes', 'vault_envelopes', 'pairing_sessions' then
      v_accounts := array[new.account_id];
    when 'emergency_shares' then
      v_accounts := array[new.trustee_id];
    when 'emergency_requests' then
      select array_agg(s.trustee_id) || new.account_id || new.requester_id into v_accounts
        from app.emergency_shares s where s.account_id = new.account_id and s.authority_id = new.authority_id;
    when 'emergency_releases' then
      select array[r.requester_id] into v_accounts from app.emergency_requests r where r.id = new.request_id;
    when 'access_requests' then
      select array_agg(m.account_id) into v_accounts from app.vault_members m
       where m.vault_id = new.vault_id and m.role = 'admin';
    when 'org_proposals', 'org_approvals' then
      select array_agg(m.account_id) into v_accounts from app.org_members m
       where m.org_id = new.org_id and m.role in ('owner', 'admin');
    when 'authorities' then
      delete from app.push_subscriptions where account_id = new.account_id and authority_id = new.id;
      return null;
  end case;
  perform app.push_queue_accounts(v_accounts);
  return null;
end
$$;

create trigger log_entries_push after insert on app.log_entries
  for each row execute function app.push_on_write();
create trigger vault_heads_push after insert on app.vault_heads
  for each row execute function app.push_on_write();
create trigger vault_members_push after insert on app.vault_members
  for each row execute function app.push_on_write();
create trigger org_members_push after insert on app.org_members
  for each row execute function app.push_on_write();
create trigger envelopes_push after insert on app.envelopes
  for each row execute function app.push_on_write();
create trigger vault_envelopes_push after insert on app.vault_envelopes
  for each row execute function app.push_on_write();
-- Only confirmation requests: pairing rendezvous are created without a session (NT-2).
create trigger pairing_sessions_push after insert on app.pairing_sessions
  for each row when (new.kind = 'confirm') execute function app.push_on_write();
create trigger emergency_shares_push after insert on app.emergency_shares
  for each row execute function app.push_on_write();
create trigger emergency_requests_push after insert on app.emergency_requests
  for each row execute function app.push_on_write();
create trigger emergency_requests_veto_push after update of vetoed_at on app.emergency_requests
  for each row when (old.vetoed_at is null and new.vetoed_at is not null) execute function app.push_on_write();
create trigger emergency_releases_push after insert on app.emergency_releases
  for each row execute function app.push_on_write();
create trigger access_requests_push after insert on app.access_requests
  for each row execute function app.push_on_write();
create trigger org_proposals_push after insert on app.org_proposals
  for each row execute function app.push_on_write();
create trigger org_approvals_push after insert or update on app.org_approvals
  for each row execute function app.push_on_write();
create trigger authorities_push after update of removed_at on app.authorities
  for each row when (new.removed_at is not null) execute function app.push_on_write();

-- A submission pings the devices of the request's owner (spec/17 NT-1, OI-180): content-free, like every ping.
create function app.request_submission_push() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform app.push_queue_accounts(array(select l.owner_account from app.request_links l where l.id = new.request_id));
  return null;
end
$$;

create trigger request_submissions_push after insert on app.request_submissions
  for each row execute function app.request_submission_push();
-- A new request pings the account's devices (spec/17 NT-1); content-free, like every ping.
create function app.agent_request_push() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform app.push_queue_accounts(array[new.account_id]);
  return null;
end
$$;

create trigger agent_requests_push after insert on app.agent_requests
  for each row execute function app.agent_request_push();
-- Stores or replaces the subscription of the session's device authority (NT-7). An unchanged subscription changes
-- nothing (the app re-registers after every unlock, NT-10); a changed one starts with a clean delivery state.
create function app.register_push(p_endpoint text, p_p256dh bytea, p_auth bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_account   uuid := app.current_account_id();
  v_authority uuid := app.current_authority_id();
  v_id        uuid;
begin
  if not app.may('account.write') or v_account is null then
    raise exception using errcode = '42501', message = 'device session required';
  end if;
  if not exists (select 1 from app.authorities a where a.account_id = v_account and a.id = v_authority
                    and a.kind = 'device' and a.removed_at is null) then
    raise exception using errcode = '42501', message = 'device session required';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('push:' || v_account::text, 0));
  select s.id into v_id from app.push_subscriptions s where s.account_id = v_account and s.authority_id = v_authority;
  if v_id is null then
    if (select count(*) from app.push_subscriptions where account_id = v_account) >= 32 then
      raise exception using errcode = 'SY010', message = 'too many push subscriptions';
    end if;
    insert into app.push_subscriptions (account_id, authority_id, endpoint, p256dh, auth)
    values (v_account, v_authority, p_endpoint, p_p256dh, p_auth) returning id into v_id;
    insert into app.push_delivery (subscription_id) values (v_id);
    return;
  end if;
  update app.push_subscriptions
     set endpoint = p_endpoint, p256dh = p_p256dh, auth = p_auth, updated_at = now()
   where id = v_id and (endpoint, p256dh, auth) is distinct from (p_endpoint, p_p256dh, p_auth);
  if found then
    update app.push_delivery set queued_at = null, sent_at = null, not_before = null, failures = 0
     where subscription_id = v_id;
  end if;
end
$$;

-- Deletes the subscription of the session's device authority, if any (NT-6).
create function app.unregister_push() returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') or app.current_account_id() is null then
    raise exception using errcode = '42501', message = 'device session required';
  end if;
  delete from app.push_subscriptions
   where account_id = app.current_account_id() and authority_id = app.current_authority_id();
end
$$;

-- The notifier's claim (NT-15, NT-16): at most p_limit subscriptions whose mark is at least p_delay old, whose last
-- ping is at least p_interval old and that are not deferred; their marks are cleared and sent_at set. The marks of a
-- disabled account stay, so a ping goes out after it is enabled. slot is the machine id and the hint of the account's
-- newest open agent request (NT-4), null without one or without its hint. Only in a transaction without an account or machine
-- identity (the server's background task, never a request).
create function app.claim_push(p_delay interval, p_interval interval, p_limit integer)
returns table (id uuid, endpoint text, p256dh bytea, auth bytea, slot bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'notifier only';
  end if;
  return query
  with c as (
    select d.subscription_id from app.push_delivery d
      join app.push_subscriptions s on s.id = d.subscription_id
      join app.accounts a on a.id = s.account_id
     where d.queued_at <= now() - p_delay
       and (d.sent_at is null or d.sent_at <= now() - p_interval)
       and (d.not_before is null or d.not_before <= now())
       and a.disabled_at is null
     order by d.queued_at
     limit least(greatest(p_limit, 0), 256)
       for update of d skip locked
  ), u as (
    update app.push_delivery d set queued_at = null, sent_at = now(), not_before = null
      from c where d.subscription_id = c.subscription_id
    returning d.subscription_id
  )
  select s.id, s.endpoint, s.p256dh, s.auth,
         (select uuid_send(r.machine_id) || r.hint from app.agent_requests r
           where r.account_id = s.account_id and r.decision is null and r.expires_at > now()
           order by r.created_at desc, r.id limit 1)
    from app.push_subscriptions s join u on u.subscription_id = s.id;
end
$$;

-- Records the outcome of a ping (NT-15): 'ok' resets the failure count, 'gone' deletes the subscription, 'deferred'
-- defers the next ping by p_seconds (at most one hour), 'failed' counts a failure and deletes the subscription at 16
-- consecutive failures. Notifier only, like app.claim_push.
create function app.push_result(p_id uuid, p_outcome text, p_seconds integer) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'notifier only';
  end if;
  case p_outcome
    when 'ok' then
      update app.push_delivery set failures = 0 where subscription_id = p_id;
    when 'gone' then
      delete from app.push_subscriptions where id = p_id;
    when 'deferred' then
      update app.push_delivery
         set not_before = now() + make_interval(secs => least(greatest(p_seconds, 1), 3600))
       where subscription_id = p_id;
    when 'failed' then
      update app.push_delivery set failures = failures + 1 where subscription_id = p_id;
      delete from app.push_subscriptions s
       using app.push_delivery d where d.subscription_id = s.id and s.id = p_id and d.failures >= 16;
    else
      raise exception using errcode = 'SY002', message = 'unknown outcome';
  end case;
end
$$;

grant execute on function app.register_push(text, bytea, bytea), app.unregister_push(),
  app.claim_push(interval, interval, integer), app.push_result(uuid, text, integer) to app_rw;

----------------------------------------------------------------------------------------------------------------------
-- 25 Account lifecycle: disable, delete, export (spec/05 SV-5, §15)
--
-- Disabling (symbolon-admin account disable) ends every session at once; sign-in, ResolveAccount, the recovery fetch,
-- rendezvous responses, links and pings ask for the mark themselves.
--
-- Deletion (AD-1…AD-7): app.erase_account deletes everything personal of an account in one transaction and
-- keeps a tombstone (id, deleted_at; no handle) plus what other members still need: log entries, heads, item
-- revisions and sent TK envelopes in retained vaults and orgs, and the account log if a retained vault or org log can
-- name the account. The server cannot parse logs, so it keeps a history of memberships (app.past_members, filled by
-- triggers): a vault log names every account that was ever granted (VL-3 needs its account log to validate the grant,
-- even after a revoke), an org log every account that was ever added. Members of those vaults and orgs keep reading the
-- deleted account's log (app.may_read_account). The deletion is refused while the account is the only admin of a vault
-- with other members or the only owner of an org with other admitted members (SY006). The runtime role reaches it only
-- through app.delete_own_account() after the server verified a fresh authority signature (AD-1); symbolon-admin calls
-- app.erase_account as the owner (AD-7).
----------------------------------------------------------------------------------------------------------------------

-- Every vault and org an account has ever been a member of (server mirror, any role). Rows go only with their vault
-- or org.
create table app.past_members (
  account_id uuid not null references app.accounts,
  vault_id   uuid references app.vaults,
  org_id     uuid references app.orgs,
  created_at timestamptz not null default now(),
  constraint past_members_one check ((vault_id is null) <> (org_id is null))
);
create unique index past_members_vault_key on app.past_members (account_id, vault_id) where vault_id is not null;
create unique index past_members_org_key on app.past_members (account_id, org_id) where org_id is not null;
create index past_members_vault_idx on app.past_members (vault_id) where vault_id is not null;
create index past_members_org_idx on app.past_members (org_id) where org_id is not null;
create trigger past_members_audit after insert or update or delete on app.past_members
  for each row execute function app.audit('account_id', 'vault_id', 'org_id');
alter table app.past_members enable row level security, force row level security;
create policy owner_all on app.past_members to app_owner using (true) with check (true);

-- Records a new vault membership in app.past_members.
create function app.remember_vault_member() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.past_members (account_id, vault_id) values (new.account_id, new.vault_id)
  on conflict (account_id, vault_id) where vault_id is not null do nothing;
  return null;
end
$$;

create trigger vault_members_remember after insert on app.vault_members
  for each row execute function app.remember_vault_member();
-- Records a new org membership in app.past_members.
create function app.remember_org_member() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.past_members (account_id, org_id) values (new.account_id, new.org_id)
  on conflict (account_id, org_id) where org_id is not null do nothing;
  return null;
end
$$;

create trigger org_members_remember after insert on app.org_members
  for each row execute function app.remember_org_member();

-- Sets (p_disabled) or clears the disabled mark of an account that is not deleted, and records the operator action in
-- app.audit_log next to the row of the audit trigger. Disabling ends every session of the account (machine sessions
-- included: they carry the owner's account); enabling clears the mark only: the ended sessions stay ended, and a
-- deleted account never comes back (its tombstone keeps disabled_at, AD-5). Returns whether the mark changed and how
-- many sessions ended. Raises SY004 for an unknown or deleted account. Runs with the caller's rights; app_rw cannot
-- execute it.
create function app.operator_set_account_disabled(p_account uuid, p_disabled boolean)
returns table (changed boolean, ended bigint)
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_disabled boolean;
  v_ended bigint := 0;
begin
  select a.disabled_at is not null into v_disabled from app.accounts a
   where a.id = p_account and a.deleted_at is null for update;
  if not found then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  if p_disabled then
    update app.sessions set revoked_at = now() where account_id = p_account and revoked_at is null;
    get diagnostics v_ended = row_count;
  end if;
  if v_disabled = p_disabled then
    return query select false, v_ended;
    return;
  end if;
  update app.accounts set disabled_at = case when p_disabled then now() end where id = p_account;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'accounts', case when p_disabled then 'DISABLE' else 'ENABLE' end, jsonb_build_object('id', p_account));
  return query select true, v_ended;
end
$$;

-- What blocks the deletion of an account (AD-4): vaults where it is the only admin and other members exist, orgs
-- where it is the only owner and other admitted members exist. Internal: called by the functions below.
create function app.deletion_blockers(p_account uuid)
returns table (kind text, id uuid, members bigint)
language sql stable set search_path = app, pg_temp
as $$
  select 'vault', m.vault_id,
         (select count(*) from app.vault_members o where o.vault_id = m.vault_id and o.account_id <> p_account)
    from app.vault_members m
   where m.account_id = p_account and m.role = 'admin'
     and exists (select 1 from app.vault_members o where o.vault_id = m.vault_id and o.account_id <> p_account)
     and not exists (select 1 from app.vault_members o
                      where o.vault_id = m.vault_id and o.account_id <> p_account and o.role = 'admin')
  union all
  select 'org', m.org_id,
         (select count(*) from app.org_members o
           where o.org_id = m.org_id and o.account_id <> p_account and o.role <> 'invited')
    from app.org_members m
   where m.account_id = p_account and m.role = 'owner'
     and exists (select 1 from app.org_members o
                  where o.org_id = m.org_id and o.account_id <> p_account and o.role <> 'invited')
     and not exists (select 1 from app.org_members o
                      where o.org_id = m.org_id and o.account_id <> p_account and o.role = 'owner')
  order by 1, 2
$$;

-- The deletion blockers of the caller's account (at most 64).
create function app.my_deletion_blockers()
returns table (kind text, id uuid, members bigint)
language plpgsql stable security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or app.may('account.write') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  return query select * from app.deletion_blockers(v_me) limit 64;
end
$$;

-- Erases an account (AD-3, AD-5). Owner only (symbolon-admin) and app.delete_own_account. Raises SY004 for an
-- unknown or already deleted account and SY006 while blockers exist.
create function app.erase_account(p_account uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_vaults uuid[];     -- vaults of which the account is the only member: deleted
  v_orgs   uuid[];     -- orgs of which it is the only admitted member: deleted
  v_id     uuid;
begin
  perform 1 from app.accounts where id = p_account and deleted_at is null for update;
  if not found then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  -- The same locks as the membership mirror (set_vault_member, set_org_member), in a fixed order.
  for v_id in select m.vault_id from app.vault_members m where m.account_id = p_account order by m.vault_id loop
    perform pg_advisory_xact_lock(hashtextextended('vault-members:' || v_id::text, 0));
  end loop;
  for v_id in select m.org_id from app.org_members m where m.account_id = p_account order by m.org_id loop
    perform pg_advisory_xact_lock(hashtextextended('org-members:' || v_id::text, 0));
  end loop;
  if exists (select 1 from app.deletion_blockers(p_account)) then
    raise exception using errcode = 'SY006', message = 'the account is the only admin or owner of a shared vault or org';
  end if;
  perform set_config('app.erasing', 'on', true);

  select coalesce(array_agg(m.vault_id), '{}') into v_vaults from app.vault_members m
   where m.account_id = p_account
     and not exists (select 1 from app.vault_members o where o.vault_id = m.vault_id and o.account_id <> p_account);
  select coalesce(array_agg(m.org_id), '{}') into v_orgs from app.org_members m
   where m.account_id = p_account
     and not exists (select 1 from app.org_members o
                      where o.org_id = m.org_id and o.account_id <> p_account and o.role <> 'invited');

  -- Credentials, sessions, rendezvous, envelopes and machines of the account.
  delete from app.sessions where account_id = p_account;
  delete from app.auth_challenges where account_id = p_account;
  delete from app.pairing_sessions where account_id = p_account;
  delete from app.recovery_fetches where account_id = p_account;
  delete from app.gossip where account_id = p_account;
  delete from app.webauthn_credentials where account_id = p_account;
  delete from app.authorities where account_id = p_account;
  delete from app.envelopes where account_id = p_account;
  delete from app.machine_envelopes e using app.machines m where m.id = e.machine_id and m.account_id = p_account;
  delete from app.machine_grants g using app.machines m where m.id = g.machine_id and m.account_id = p_account;
  delete from app.machines where account_id = p_account;
  delete from app.share_links where owner_account = p_account;
  delete from app.invites where account_id = p_account;

  -- Vaults of which it is the only member, with everything in them.
  delete from app.past_members where vault_id = any (v_vaults);
  delete from app.access_log where vault_id = any (v_vaults);
  delete from app.machine_envelopes where vault_id = any (v_vaults);
  delete from app.machine_grants where vault_id = any (v_vaults);
  delete from app.vault_envelopes where vault_id = any (v_vaults);
  delete from app.item_blobs where vault_id = any (v_vaults);
  delete from app.vault_heads where vault_id = any (v_vaults);
  delete from app.log_entries where log_kind = 'vault' and log_id = any (v_vaults);
  delete from app.attachments where vault_id = any (v_vaults);
  delete from app.vault_members where vault_id = any (v_vaults);
  delete from app.vaults where id = any (v_vaults);

  -- Orgs of which it is the only admitted member.
  delete from app.past_members where org_id = any (v_orgs);
  delete from app.org_invites where org_id = any (v_orgs);
  delete from app.org_members where org_id = any (v_orgs);
  delete from app.log_entries where log_kind = 'org' and log_id = any (v_orgs);
  delete from app.orgs where id = any (v_orgs);

  -- Memberships in retained vaults and orgs go (app.past_members keeps them); envelopes addressed to it go.
  delete from app.vault_envelopes where account_id = p_account;
  delete from app.vault_members where account_id = p_account;
  delete from app.org_invites where redeemed_by = p_account or (created_by = p_account and redeemed_at is null);
  delete from app.org_members where account_id = p_account;

  -- Its own access records outside retained vaults.
  delete from app.access_log where owner_account = p_account and vault_id is null;

  -- The account log stays only if a retained log can name the account or a retained object is its (AD-5).
  if not (exists (select 1 from app.past_members t where t.account_id = p_account)
          or exists (select 1 from app.log_entries e where e.author_account = p_account and e.log_kind <> 'account')
          or exists (select 1 from app.vault_heads h where h.author_account = p_account)
          or exists (select 1 from app.item_blobs b where b.author_account = p_account)
          or exists (select 1 from app.vault_envelopes e where e.sender_account = p_account)) then
    delete from app.log_entries where log_kind = 'account' and log_id = p_account;
  end if;

  update app.accounts
     set handle = 'deleted.' || replace(gen_random_uuid()::text, '-', ''), deleted_at = now(),
         disabled_at = coalesce(disabled_at, now())
   where id = p_account;
  perform set_config('app.erasing', '', true);
end
$$;

-- The runtime role's way to app.erase_account: the caller's own account, after the server checked the signature of the
-- authority over the deletion request, and only for an authority that may delete it now (AD-1).
create function app.delete_own_account(p_authority uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me   uuid := app.current_account_id();
  v_from timestamptz;
begin
  if v_me is null or app.may('account.write') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  perform 1 from app.accounts where id = v_me for update;
  perform 1 from app.authorities where account_id = v_me and id = p_authority for share;
  v_from := app.deletion_allowed_from(p_authority);
  if v_from is null then
    raise exception using errcode = '42501', message = 'not a device or passkey authority of the account';
  end if;
  if v_from > now() then
    raise exception using errcode = 'SY012', message = 'the authority was registered less than 7 days ago';
  end if;
  perform app.erase_account(v_me);
end
$$;

-- The caller's server-side metadata as one JSON document (EX-1): what the account created or holds, never a secret: no
-- terms, forms, verifiers, states, envelopes, payloads, request bytes, addresses, codes, endpoints or keys.
create function app.export_account() returns jsonb
language plpgsql stable security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_doc jsonb;
begin
  if v_me is null or app.may('account.read') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select jsonb_build_object(
    'format', 'symbolon-server-export',
    'version', 1,
    'generated_at', now(),
    'account', (select jsonb_build_object('id', a.id, 'handle', a.handle, 'created_at', a.created_at)
                  from app.accounts a where a.id = v_me),
    'authorities', (select coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'kind', x.kind,
                                     'kid', encode(x.kid, 'hex'), 'created_at', x.created_at,
                                     'removed_at', x.removed_at) order by x.created_at, x.id), '[]')
                      from app.authorities x where x.account_id = v_me),
    'credentials', (select coalesce(jsonb_agg(jsonb_build_object('id', encode(c.credential_id, 'hex'),
                                     'authority_id', c.authority_id, 'created_at', c.created_at,
                                     'last_used_at', c.last_used_at, 'removed_at', c.removed_at)
                                     order by c.created_at, c.credential_id), '[]')
                      from app.webauthn_credentials c where c.account_id = v_me),
    'sessions', (select coalesce(jsonb_agg(jsonb_build_object('method', s.method, 'authority_id', s.authority_id,
                                  'machine_id', s.machine_id, 'created_at', s.created_at,
                                  'expires_at', s.expires_at, 'revoked_at', s.revoked_at)
                                  order by s.created_at), '[]')
                   from app.sessions s where s.account_id = v_me),
    'machines', (select coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'kid', encode(m.kid, 'hex'),
                                  'created_at', m.created_at, 'revoked_at', m.revoked_at)
                                  order by m.created_at, m.id), '[]')
                   from app.machines m where m.account_id = v_me),
    'vault_memberships', (select coalesce(jsonb_agg(jsonb_build_object('vault_id', m.vault_id, 'role', m.role,
                                           'created_at', m.created_at) order by m.vault_id), '[]')
                            from app.vault_members m where m.account_id = v_me),
    'org_memberships', (select coalesce(jsonb_agg(jsonb_build_object('org_id', m.org_id, 'role', m.role,
                                         'created_at', m.created_at) order by m.org_id), '[]')
                          from app.org_members m where m.account_id = v_me),
    'org_invites', (select coalesce(jsonb_agg(jsonb_build_object('id', i.id, 'org_id', i.org_id,
                                     'created_at', i.created_at, 'expires_at', i.expires_at,
                                     'redeemed', i.redeemed_at is not null) order by i.created_at, i.id), '[]')
                      from app.org_invites i where i.created_by = v_me),
    'share_links', (select coalesce(jsonb_agg(jsonb_build_object('log_ref', l.log_ref, 'created_at', l.created_at,
                                     'expires_at', l.expires_at, 'max_views', l.max_views,
                                     'views', cardinality(l.viewed_at), 'failed_attempts', l.failed_attempts,
                                     'revoked_at', l.revoked_at, 'ended_at', l.ended_at, 'email', l.email,
                                     'codes_sent', l.codes_sent, 'code_failures', l.code_failures)
                                     order by l.created_at, l.id), '[]')
                      from app.share_links l where l.owner_account = v_me),
    'gossip', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', g.authority_id,
                                'updated_at', g.updated_at) order by g.authority_id), '[]')
                 from app.gossip g where g.account_id = v_me),
    'request_links', (select coalesce(jsonb_agg(jsonb_build_object('log_ref', l.log_ref,
                                       'created_at', l.created_at, 'expires_at', l.expires_at,
                                       'max_submissions', l.max_submissions, 'submissions', l.submissions,
                                       'pending', (select count(*) from app.request_submissions s
                                                    where s.request_id = l.id),
                                       'failed_attempts', l.failed_attempts,
                                       'state', case when l.revoked_at is not null then 'revoked'
                                                     when l.failed_attempts >= 10 or l.code_failures >= 5 then 'locked'
                                                     when l.submissions >= l.max_submissions then 'used'
                                                     when l.expires_at <= now() then 'expired'
                                                     else 'active' end,
                                       'revoked_at', l.revoked_at, 'ended_at', l.ended_at, 'email', l.email,
                                       'codes_sent', l.codes_sent, 'code_failures', l.code_failures)
                                       order by l.created_at, l.id), '[]')
                        from app.request_links l where l.owner_account = v_me),
    -- Email confirmation: the code mails of the last 24 hours.
    'mail_codes', (select coalesce(jsonb_agg(jsonb_build_object('kind', case j.kind when 1 then 'share' else 'request' end,
                                    'log_ref', j.log_ref, 'created_at', j.created_at, 'outcome', j.outcome)
                                    order by j.created_at, j.id), '[]')
                     from app.mail_jobs j where j.owner_account = v_me),
    'emergency', jsonb_build_object(
       -- Setups of the account with their trustees (the owner chose them, EA-28).
       'setups', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', s.authority_id,
                                   'threshold', s.threshold, 'wait_seconds', s.wait_seconds,
                                   'created_at', s.created_at,
                                   'trustees', (select coalesce(jsonb_agg(jsonb_build_object('trustee_id', h.trustee_id,
                                                                  'index', h.idx) order by h.idx), '[]')
                                                  from app.emergency_shares h
                                                 where h.account_id = s.account_id
                                                   and h.authority_id = s.authority_id))
                                   order by s.created_at, s.authority_id), '[]')
                    from app.emergency_setups s where s.account_id = v_me),
       -- Shares the account holds as a trustee (owner and index, not the envelope).
       'shares', (select coalesce(jsonb_agg(jsonb_build_object('account_id', h.account_id,
                                   'authority_id', h.authority_id, 'index', h.idx)
                                   order by h.account_id, h.authority_id), '[]')
                    from app.emergency_shares h where h.trustee_id = v_me),
       -- Requests the account made and requests against its setups (not the signed request).
       'requests', (select coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'account_id', r.account_id,
                                     'authority_id', r.authority_id, 'requester_id', r.requester_id,
                                     'created_at', r.created_at, 'vetoed_at', r.vetoed_at)
                                     order by r.created_at, r.id), '[]')
                      from app.emergency_requests r where r.requester_id = v_me or r.account_id = v_me),
       -- Releases the account gave as a trustee (not the envelope).
       'releases', (select coalesce(jsonb_agg(jsonb_build_object('request_id', x.request_id, 'index', x.idx,
                                     'created_at', x.created_at) order by x.created_at, x.request_id), '[]')
                      from app.emergency_releases x where x.trustee_id = v_me)),
    'org_proposals', (select coalesce(jsonb_agg(jsonb_build_object('org_id', p.org_id, 'id', p.id,
                                       'created_at', p.created_at, 'expires_at', p.expires_at)
                                       order by p.created_at, p.id), '[]')
                        from app.org_proposals p where p.created_by = v_me),
    'org_approvals', (select coalesce(jsonb_agg(jsonb_build_object('org_id', x.org_id,
                                       'proposal_id', x.proposal_id, 'created_at', x.created_at)
                                       order by x.created_at, x.proposal_id), '[]')
                        from app.org_approvals x where x.account_id = v_me),
    'access_requests', (select coalesce(jsonb_agg(jsonb_build_object('vault_id', q.vault_id, 'id', q.id,
                                         'created_at', q.created_at, 'expires_at', q.expires_at)
                                         order by q.created_at, q.id), '[]')
                          from app.access_requests q where q.requester_id = v_me),
    -- Push subscriptions without endpoint and keys (spec/17 NT-18).
    'push_subscriptions', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', s.authority_id,
                                            'created_at', s.created_at, 'updated_at', s.updated_at)
                                            order by s.created_at, s.id), '[]')
                             from app.push_subscriptions s where s.account_id = v_me),
    -- IdP logins and subject bindings (spec/24 IP-11, IP-12): expiry per device authority and org, the subject
    -- only as its hash.
    'idp_logins', (select coalesce(jsonb_agg(jsonb_build_object('org_id', l.org_id, 'authority_id', l.authority_id,
                                    'valid_until', l.valid_until) order by l.org_id, l.authority_id), '[]')
                     from app.idp_logins l where l.account_id = v_me),
    'idp_subjects', (select coalesce(jsonb_agg(jsonb_build_object('org_id', s.org_id,
                                      'subject', encode(s.subject, 'hex')) order by s.org_id), '[]')
                       from app.idp_subjects s where s.account_id = v_me),
    'authored', jsonb_build_object(
       'account_log_entries', (select count(*) from app.log_entries e
                                where e.author_account = v_me and e.log_kind = 'account'),
       'vault_log_entries', (select count(*) from app.log_entries e
                              where e.author_account = v_me and e.log_kind = 'vault'),
       'org_log_entries', (select count(*) from app.log_entries e
                            where e.author_account = v_me and e.log_kind = 'org'),
       'vault_heads', (select count(*) from app.vault_heads h where h.author_account = v_me),
       'item_revisions', (select count(*) from app.item_blobs b where b.author_account = v_me),
       'account_envelopes', (select count(*) from app.envelopes e where e.account_id = v_me),
       'vault_envelopes_sent', (select count(*) from app.vault_envelopes e where e.sender_account = v_me)),
    'access', (select jsonb_build_object(
                 'truncated', count(*) > 10000,
                 'records', coalesce(jsonb_agg(jsonb_build_object('at', r.at, 'account_id', r.account_id,
                              'authority_id', r.authority_id, 'machine_id', r.machine_id, 'vault_id', r.vault_id,
                              'kind', r.kind, 'object_id', r.object_id, 'number', r.number, 'via', r.via)
                              order by r.id desc) filter (where r.n <= 10000), '[]'))
                 from (select l.*, row_number() over (order by l.id desc) as n
                         from app.access_log l where l.owner_account = v_me) r),
    'audit', (select jsonb_build_object(
                'truncated', count(*) > 10000,
                'events', coalesce(jsonb_agg(jsonb_build_object('at', r.at, 'table', r.table_name, 'op', r.op)
                            order by r.id desc) filter (where r.n <= 10000), '[]'))
                from (select l.id, l.at, l.table_name, l.op, row_number() over (order by l.id desc) as n
                        from app.audit_log l where l.actor = v_me) r))
  into v_doc;
  return v_doc;
end
$$;

grant execute on function app.my_deletion_blockers(), app.delete_own_account(uuid), app.export_account() to app_rw;

-- +goose StatementEnd
