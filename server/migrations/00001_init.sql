-- Symbolon server schema. Runs as app_owner. The runtime role app_rw owns nothing and reaches data only through
-- RLS policies and the SECURITY DEFINER functions allowlisted in internal/store/invariants_test.go.
--
-- The server is untrusted by its clients: every log entry, head, blob, envelope and pairing message is an opaque
-- byte string. The database enforces sizes, one write per position, sequence continuity and who may read or write
-- which rows. It never interprets content.
--
-- Identity of a transaction (set by internal/store, transaction-local):
--   app.account_id  the session's account (uuid text), empty for anonymous requests
--   app.privileges  the session's privileges, comma separated (second layer behind the RPC interceptor)
-- Identifiers that the spec defines as 16 random bytes are stored as uuid; no version bits are implied.

-- +goose Up
create schema app;

alter default privileges for role app_owner revoke execute on functions from public;

-- Session privileges. Proto methods declare one of them (or "public"/"authenticated"); sessions carry a subset.
create table app.privileges (code text primary key);
insert into app.privileges (code) values ('account.read'), ('account.write'), ('vault.read'), ('vault.write');

create table app.accounts (
  id          uuid primary key,
  handle      text not null constraint accounts_handle_key unique
              constraint accounts_handle_format check (handle ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
  created_at  timestamptz not null default now(),
  disabled_at timestamptz
);

-- Single-use invites for account creation (symbolon-admin invite). Only the token hash is stored.
create table app.invites (
  token_hash bytea primary key check (octet_length(token_hash) = 32),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at    timestamptz,
  account_id uuid references app.accounts
);

-- Authorities the account's clients registered (spec/02 §3). The bundle is public; the server parses it only to
-- verify sign-in signatures. Whether the account log really lists it is checked by clients, not here.
create table app.authorities (
  account_id uuid   not null references app.accounts,
  id         uuid   not null,
  kind       text   not null check (kind in ('device', 'passkey', 'recovery')),
  kid        bytea  not null check (octet_length(kid) = 32),
  bundle     bytea  not null check (octet_length(bundle) between 1 and 4096),
  created_at timestamptz not null default now(),
  removed_at timestamptz,
  version    bigint not null default 1,
  primary key (account_id, id),
  constraint authorities_kid_key unique (account_id, kid)
);

-- WebAuthn credentials (RP ID symbolon.tools): public key and counters as go-webauthn's Credential JSON.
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

-- Device-bound sessions. Only the token hash is stored; bundle is the key every request proof must verify under.
create table app.sessions (
  token_hash    bytea  primary key check (octet_length(token_hash) = 32),
  account_id    uuid   not null references app.accounts,
  method        text   not null check (method in ('account', 'authority', 'webauthn')),
  authority_id  uuid,
  credential_id bytea,
  bundle        bytea  not null check (octet_length(bundle) between 1 and 4096),
  privileges    text[] not null,
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  revoked_at    timestamptz,
  version       bigint not null default 1
);
create index sessions_account_idx on app.sessions (account_id);
create index sessions_expiry_idx on app.sessions (expires_at);

-- Sign-in challenges (authority, WebAuthn login and registration). Short TTL, single use.
create table app.auth_challenges (
  id           uuid  primary key,
  kind         text  not null check (kind in ('authority', 'webauthn-login', 'webauthn-register')),
  account_id   uuid  not null, -- no foreign key: begin must not reveal whether the account exists
  authority_id uuid,
  session_kid  bytea check (octet_length(session_kid) = 32),
  challenge    bytea not null check (octet_length(challenge) = 32),
  data         bytea check (octet_length(data) <= 65536), -- go-webauthn SessionData (JSON)
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null
);
create index auth_challenges_account_idx on app.auth_challenges (account_id, expires_at);

-- Signed logs (spec/03): account, org and vault. One entry per position; continuity is checked by a trigger.
create table app.log_entries (
  log_kind       text   not null check (log_kind in ('account', 'org', 'vault')),
  log_id         uuid   not null,
  seq            bigint not null check (seq >= 0),
  prev_hash      bytea  check (octet_length(prev_hash) = 32),
  entry_hash     bytea  not null check (octet_length(entry_hash) = 32),
  entry          bytea  not null check (octet_length(entry) between 1 and 1048576),
  author_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  primary key (log_kind, log_id, seq),
  constraint log_entries_genesis check ((seq = 0) = (prev_hash is null))
);

create table app.vaults (
  id            uuid primary key,
  owner_account uuid not null references app.accounts,
  created_at    timestamptz not null default now()
);

-- Server-side access list (second layer). Phase 1: the owner as admin; membership RPCs come with sharing.
create table app.vault_members (
  vault_id   uuid not null references app.vaults,
  account_id uuid not null references app.accounts,
  role       text not null check (role in ('read', 'write', 'admin')),
  created_at timestamptz not null default now(),
  primary key (vault_id, account_id)
);
create index vault_members_account_idx on app.vault_members (account_id);

-- Chain of signed vault heads (spec/04 §2). One write per head position (SY-3).
create table app.vault_heads (
  vault_id       uuid   not null references app.vaults,
  seq            bigint not null check (seq >= 0),
  prev_hash      bytea  check (octet_length(prev_hash) = 32),
  head_hash      bytea  not null check (octet_length(head_hash) = 32),
  head           bytea  not null check (octet_length(head) between 1 and 65536),
  author_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  primary key (vault_id, seq),
  constraint vault_heads_first check ((seq = 0) = (prev_hash is null))
);

-- Item revisions (spec/04 §1). One write per revision; rev n needs rev n - 1.
create table app.item_blobs (
  vault_id       uuid   not null references app.vaults,
  item_id        uuid   not null,
  rev            bigint not null check (rev >= 0),
  blob           bytea  not null check (octet_length(blob) between 1 and 1114112),
  author_account uuid   not null references app.accounts,
  created_at     timestamptz not null default now(),
  primary key (vault_id, item_id, rev)
);
comment on column app.item_blobs.blob is 'sensitive: ciphertext, read only through app.fetch_item_blobs (audited per blob)';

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
comment on column app.envelopes.payload is 'sensitive: ciphertext, read only through app.fetch_envelopes and app.fetch_recovery_envelopes (audited per envelope)';

-- Pairing (spec/05 §3) and head confirmation (§3.1) rendezvous. 10 minutes, one request and one response.
create table app.pairing_sessions (
  id              uuid   primary key,
  kind            text   not null check (kind in ('pairing', 'confirm')),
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

-- Unauthenticated recovery fetches (spec/05 §4 step 2): the per-account rate limit counts these rows, and the row
-- of the current transaction opens the account's recovery material to it (app.recovery_account()).
create table app.recovery_fetches (
  id         bigint generated always as identity primary key,
  account_id uuid not null references app.accounts,
  at         timestamptz not null default now(),
  txid       xid8 not null default pg_current_xact_id()
);
create index recovery_fetches_account_idx on app.recovery_fetches (account_id, at);

-- Append-only: rows arrive through the audit trigger and the audited fetch functions. Never ciphertext.
create table app.audit_log (
  id         bigint generated always as identity primary key,
  at         timestamptz not null default now(),
  actor      uuid,  -- account of the session; null = anonymous request or system (symbolon-admin, migration)
  table_name text not null,
  op         text not null,
  row_key    jsonb,
  detail     jsonb
);

-- +goose StatementBegin
create function app.current_account_id() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select a.id from app.accounts a
   where a.id = nullif(current_setting('app.account_id', true), '')::uuid and a.disabled_at is null
$$;
-- +goose StatementEnd

-- Second layer for session privileges (the RPC interceptor is the first).
-- +goose StatementBegin
create function app.may(p_privilege text) returns boolean
language sql stable set search_path = app, pg_temp
as $$ select p_privilege = any (string_to_array(current_setting('app.privileges', true), ',')) $$;
-- +goose StatementEnd

-- Role of the current account in a vault, or null. Definer: the vault_members policy calls it.
-- +goose StatementBegin
create function app.vault_role(p_vault uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.vault_members m where m.vault_id = p_vault and m.account_id = app.current_account_id()
$$;
-- +goose StatementEnd

-- Account whose recovery material this transaction may read (after app.begin_recovery), or null.
-- +goose StatementBegin
create function app.recovery_account() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select f.account_id from app.recovery_fetches f
   where f.txid = pg_current_xact_id_if_assigned() order by f.id desc limit 1
$$;
-- +goose StatementEnd

-- Audit trigger: records the table, the operation, the key columns named in the trigger arguments and, for
-- updates, the names of the changed columns. Never column values beyond the keys, so no ciphertext.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- +goose StatementBegin
create function app.deny_change() returns trigger
language plpgsql set search_path = app, pg_temp
as $$ begin raise exception 'audit_log is append-only'; end $$;
-- +goose StatementEnd

-- +goose StatementBegin
create function app.bump_version() returns trigger
language plpgsql set search_path = app, pg_temp
as $$ begin new.version := old.version + 1; return new; end $$;
-- +goose StatementEnd

-- Write rules shared by the RLS policies and the continuity triggers.
-- +goose StatementBegin
create function app.can_write_log(p_kind text, p_log uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select (p_kind = 'account' and p_log = app.current_account_id() and app.may('account.write'))
      or (p_kind = 'vault' and app.vault_role(p_log) = 'admin' and app.may('vault.write'))
$$;
-- +goose StatementEnd

-- +goose StatementBegin
create function app.can_write_vault(p_vault uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$ select app.vault_role(p_vault) in ('write', 'admin') and app.may('vault.write') $$;
-- +goose StatementEnd

-- Continuity of signed logs: seq n > 0 needs seq n - 1 with entry_hash = prev_hash. With the primary key this is
-- "one write per position, no gaps". Definer, so the check does not depend on read privileges; it runs only for
-- callers that may write the log.
-- +goose StatementBegin
create function app.check_log_chain() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.can_write_log(new.log_kind, new.log_id) then
    return new; -- the RLS policy rejects the row; no hint about existing positions
  end if;
  if new.seq > 0 and not exists (
       select 1 from app.log_entries p
        where p.log_kind = new.log_kind and p.log_id = new.log_id and p.seq = new.seq - 1
          and p.entry_hash = new.prev_hash) then
    raise exception using errcode = 'SY001', message = 'entry does not continue the log';
  end if;
  return new;
end
$$;
-- +goose StatementEnd

-- +goose StatementBegin
create function app.check_head_chain() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.can_write_vault(new.vault_id) then
    return new;
  end if;
  if new.seq > 0 and not exists (
       select 1 from app.vault_heads p
        where p.vault_id = new.vault_id and p.seq = new.seq - 1 and p.head_hash = new.prev_hash) then
    raise exception using errcode = 'SY001', message = 'head does not continue the chain';
  end if;
  return new;
end
$$;
-- +goose StatementEnd

-- +goose StatementBegin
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
-- +goose StatementEnd

-- The creator of a vault becomes its admin.
-- +goose StatementBegin
create function app.vault_add_owner() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.vault_members (vault_id, account_id, role) values (new.id, new.owner_account, 'admin');
  return null;
end
$$;
-- +goose StatementEnd

------------------------------------------------------------------------------------------------------------------
-- Functions for requests without an account identity (sign-in, account creation, recovery, pairing). Each does one
-- narrow thing; app_rw has no direct grants on the tables behind them.
------------------------------------------------------------------------------------------------------------------

-- Consumes an invite and creates the account. The caller then sets app.account_id and adds the first authority
-- and the genesis entry in the same transaction.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- +goose StatementBegin
create function app.resolve_account(p_handle text) returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$ select id from app.accounts where handle = p_handle and disabled_at is null $$;
-- +goose StatementEnd

-- Stores a challenge for at most 5 minutes; at most 32 open challenges per account (begin is unauthenticated).
-- +goose StatementBegin
create function app.create_challenge(p_id uuid, p_kind text, p_account uuid, p_authority uuid, p_session_kid bytea,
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
  insert into app.auth_challenges (id, kind, account_id, authority_id, session_kid, challenge, data, expires_at)
  values (p_id, p_kind, p_account, p_authority, p_session_kid, p_challenge, p_data, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Removes and returns an unexpired challenge (single use).
-- +goose StatementBegin
create function app.take_challenge(p_id uuid, p_kind text)
returns table (account_id uuid, authority_id uuid, session_kid bytea, challenge bytea, data bytea)
language sql security definer set search_path = app, pg_temp
as $$
  delete from app.auth_challenges c
   where c.id = p_id and c.kind = p_kind and c.expires_at > now()
  returning c.account_id, c.authority_id, c.session_kid, c.challenge, c.data
$$;
-- +goose StatementEnd

-- Bundle of an active authority of an active account, for sign-in.
-- +goose StatementBegin
create function app.signin_authority(p_account uuid, p_authority uuid)
returns table (kind text, bundle bytea)
language sql stable security definer set search_path = app, pg_temp
as $$
  select x.kind, x.bundle from app.authorities x join app.accounts a on a.id = x.account_id
   where x.account_id = p_account and x.id = p_authority and x.removed_at is null and a.disabled_at is null
$$;
-- +goose StatementEnd

-- Active WebAuthn credentials of an active account, for login.
-- +goose StatementBegin
create function app.login_credentials(p_account uuid)
returns table (credential_id bytea, authority_id uuid, credential jsonb)
language sql stable security definer set search_path = app, pg_temp
as $$
  select c.credential_id, c.authority_id, c.credential
    from app.webauthn_credentials c join app.accounts a on a.id = c.account_id
   where c.account_id = p_account and c.removed_at is null and a.disabled_at is null
   order by c.created_at, c.credential_id
$$;
-- +goose StatementEnd

-- Stores the updated counters and flags after a successful assertion.
-- +goose StatementBegin
create function app.record_credential_use(p_account uuid, p_credential_id bytea, p_credential jsonb) returns void
language sql security definer set search_path = app, pg_temp
as $$
  update app.webauthn_credentials set credential = p_credential, last_used_at = now()
   where account_id = p_account and credential_id = p_credential_id and removed_at is null
$$;
-- +goose StatementEnd

-- Creates a session after the caller verified the sign-in. Privileges must come from the catalog.
-- +goose StatementBegin
create function app.create_session(p_token_hash bytea, p_account uuid, p_method text, p_authority uuid,
                                   p_credential bytea, p_bundle bytea, p_privileges text[], p_ttl interval)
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
  insert into app.sessions (token_hash, account_id, method, authority_id, credential_id, bundle, privileges, expires_at)
  values (p_token_hash, p_account, p_method, p_authority, p_credential, p_bundle, p_privileges, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- The session behind a token hash: unexpired, not revoked, account active, and the authority or credential that
-- created it still active.
-- +goose StatementBegin
create function app.session_by_token(p_token_hash bytea)
returns table (account_id uuid, authority_id uuid, bundle bytea, privileges text[], expires_at timestamptz)
language sql stable security definer set search_path = app, pg_temp
as $$
  select s.account_id, s.authority_id, s.bundle, s.privileges, s.expires_at
    from app.sessions s join app.accounts a on a.id = s.account_id
   where s.token_hash = p_token_hash and s.revoked_at is null and s.expires_at > now() and a.disabled_at is null
     and (s.authority_id is null or exists (
           select 1 from app.authorities x
            where x.account_id = s.account_id and x.id = s.authority_id and x.removed_at is null))
     and (s.credential_id is null or exists (
           select 1 from app.webauthn_credentials c
            where c.credential_id = s.credential_id and c.removed_at is null))
$$;
-- +goose StatementEnd

-- Opens the recovery material of an account to this transaction: at most 10 fetches per account and hour.
-- Returns null for an unknown or disabled handle.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Stores a pairing request from a device without a session. At most 8 open pairings per account.
-- +goose StatementBegin
create function app.create_pairing(p_id uuid, p_account uuid, p_request bytea, p_poll_hash bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + interval '10 minutes';
begin
  delete from app.pairing_sessions where expires_at <= now();
  if not exists (select 1 from app.accounts where id = p_account and disabled_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('pairing:' || p_account::text, 0));
  if (select count(*) from app.pairing_sessions where account_id = p_account and kind = 'pairing') >= 8 then
    raise exception using errcode = 'SY010', message = 'too many open pairings';
  end if;
  insert into app.pairing_sessions (id, kind, account_id, request, poll_token_hash, expires_at)
  values (p_id, 'pairing', p_account, p_request, p_poll_hash, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Returns the response once it exists and deletes the session (PR-5). Confirmations additionally require the
-- caller's account.
-- +goose StatementBegin
create function app.take_rendezvous_response(p_kind text, p_id uuid, p_poll_hash bytea)
returns table (ready boolean, response bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_response bytea;
begin
  select s.response into v_response from app.pairing_sessions s
   where s.id = p_id and s.kind = p_kind and s.poll_token_hash = p_poll_hash and s.expires_at > now()
     and (p_kind = 'pairing' or s.account_id = app.current_account_id())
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
-- +goose StatementEnd

------------------------------------------------------------------------------------------------------------------
-- Audited reads of ciphertext. app_rw cannot select the sensitive columns; these functions apply the same access
-- rule as the RLS policies and write one audit row per returned object (spec/05 §15, konzept 12.2).
------------------------------------------------------------------------------------------------------------------

-- +goose StatementBegin
create function app.fetch_item_blobs(p_vault uuid, p_items uuid[], p_revs bigint[])
returns table (item_id uuid, rev bigint, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
begin
  if app.vault_role(p_vault) is null or not app.may('vault.read') then
    return;
  end if;
  return query
    with hit as (
      select b.item_id, b.rev, b.blob from app.item_blobs b
        join unnest(p_items, p_revs) as r (r_item, r_rev) on b.item_id = r.r_item and b.rev = r.r_rev
       where b.vault_id = p_vault),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key)
      select app.current_account_id(), 'item_blobs', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'item_id', h.item_id, 'rev', h.rev)
        from hit h)
    select h.item_id, h.rev, h.blob from hit h order by h.item_id, h.rev;
end
$$;
-- +goose StatementEnd

-- +goose StatementBegin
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
-- +goose StatementEnd

-- Newest envelope per active recovery authority of the account opened by app.begin_recovery in this transaction.
-- +goose StatementBegin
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
       where e.account_id = v_account and x.kind = 'recovery' and x.removed_at is null
       order by e.recipient, e.log_seq desc nulls last, e.seq desc),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select null, 'envelopes', 'FETCH', jsonb_build_object('account_id', v_account, 'id', h.id),
             '{"via": "recovery"}'::jsonb
        from hit h)
    select h.seq, h.id, h.recipient, h.log_seq, h.payload from hit h order by h.seq;
end
$$;
-- +goose StatementEnd

------------------------------------------------------------------------------------------------------------------
-- Triggers
------------------------------------------------------------------------------------------------------------------

create trigger accounts_audit after insert or update or delete on app.accounts
  for each row execute function app.audit('id');
create trigger invites_audit after insert or update or delete on app.invites
  for each row execute function app.audit('account_id', 'expires_at');
create trigger authorities_audit after insert or update or delete on app.authorities
  for each row execute function app.audit('account_id', 'id', 'kind');
create trigger webauthn_credentials_audit after insert or update or delete on app.webauthn_credentials
  for each row execute function app.audit('account_id', 'credential_id', 'authority_id');
create trigger sessions_audit after insert or update or delete on app.sessions
  for each row execute function app.audit('account_id', 'method', 'authority_id');
create trigger log_entries_audit after insert or update or delete on app.log_entries
  for each row execute function app.audit('log_kind', 'log_id', 'seq');
create trigger vaults_audit after insert or update or delete on app.vaults
  for each row execute function app.audit('id', 'owner_account');
create trigger vault_members_audit after insert or update or delete on app.vault_members
  for each row execute function app.audit('vault_id', 'account_id', 'role');
create trigger vault_heads_audit after insert or update or delete on app.vault_heads
  for each row execute function app.audit('vault_id', 'seq');
create trigger item_blobs_audit after insert or update or delete on app.item_blobs
  for each row execute function app.audit('vault_id', 'item_id', 'rev');
create trigger envelopes_audit after insert or update or delete on app.envelopes
  for each row execute function app.audit('account_id', 'id');
create trigger pairing_sessions_audit after insert or update or delete on app.pairing_sessions
  for each row execute function app.audit('account_id', 'kind');

create trigger audit_log_append_only before update or delete on app.audit_log
  for each row execute function app.deny_change();
create trigger audit_log_no_truncate before truncate on app.audit_log
  for each statement execute function app.deny_change();

create trigger authorities_version before update on app.authorities
  for each row execute function app.bump_version();
create trigger webauthn_credentials_version before update on app.webauthn_credentials
  for each row execute function app.bump_version();
create trigger sessions_version before update on app.sessions
  for each row execute function app.bump_version();
create trigger pairing_sessions_version before update on app.pairing_sessions
  for each row execute function app.bump_version();

create trigger log_entries_chain before insert on app.log_entries
  for each row execute function app.check_log_chain();
create trigger vault_heads_chain before insert on app.vault_heads
  for each row execute function app.check_head_chain();
create trigger item_blobs_rev before insert on app.item_blobs
  for each row execute function app.check_item_rev();
create trigger vaults_owner after insert on app.vaults
  for each row execute function app.vault_add_owner();

------------------------------------------------------------------------------------------------------------------
-- Row level security on every table, FORCE so the owner is bound too.
------------------------------------------------------------------------------------------------------------------

alter table app.privileges           enable row level security;
alter table app.privileges           force  row level security;
alter table app.accounts             enable row level security;
alter table app.accounts             force  row level security;
alter table app.invites              enable row level security;
alter table app.invites              force  row level security;
alter table app.authorities          enable row level security;
alter table app.authorities          force  row level security;
alter table app.webauthn_credentials enable row level security;
alter table app.webauthn_credentials force  row level security;
alter table app.sessions             enable row level security;
alter table app.sessions             force  row level security;
alter table app.auth_challenges      enable row level security;
alter table app.auth_challenges      force  row level security;
alter table app.log_entries          enable row level security;
alter table app.log_entries          force  row level security;
alter table app.vaults               enable row level security;
alter table app.vaults               force  row level security;
alter table app.vault_members        enable row level security;
alter table app.vault_members        force  row level security;
alter table app.vault_heads          enable row level security;
alter table app.vault_heads          force  row level security;
alter table app.item_blobs           enable row level security;
alter table app.item_blobs           force  row level security;
alter table app.envelopes            enable row level security;
alter table app.envelopes            force  row level security;
alter table app.pairing_sessions     enable row level security;
alter table app.pairing_sessions     force  row level security;
alter table app.recovery_fetches     enable row level security;
alter table app.recovery_fetches     force  row level security;
alter table app.audit_log            enable row level security;
alter table app.audit_log            force  row level security;

-- The owner (migrations, symbolon-admin, SECURITY DEFINER functions) may change everything except the audit log.
create policy owner_all on app.privileges           to app_owner using (true) with check (true);
create policy owner_all on app.accounts             to app_owner using (true) with check (true);
create policy owner_all on app.invites              to app_owner using (true) with check (true);
create policy owner_all on app.authorities          to app_owner using (true) with check (true);
create policy owner_all on app.webauthn_credentials to app_owner using (true) with check (true);
create policy owner_all on app.sessions             to app_owner using (true) with check (true);
create policy owner_all on app.auth_challenges      to app_owner using (true) with check (true);
create policy owner_all on app.log_entries          to app_owner using (true) with check (true);
create policy owner_all on app.vaults               to app_owner using (true) with check (true);
create policy owner_all on app.vault_members        to app_owner using (true) with check (true);
create policy owner_all on app.vault_heads          to app_owner using (true) with check (true);
create policy owner_all on app.item_blobs           to app_owner using (true) with check (true);
create policy owner_all on app.envelopes            to app_owner using (true) with check (true);
create policy owner_all on app.pairing_sessions     to app_owner using (true) with check (true);
create policy owner_all on app.recovery_fetches     to app_owner using (true) with check (true);
create policy owner_read   on app.audit_log for select to app_owner using (true);
create policy owner_insert on app.audit_log for insert to app_owner with check (true);

-- Runtime role.
create policy app_rw_read on app.privileges for select to app_rw using (true);

create policy app_rw_own on app.accounts for select to app_rw using (id = app.current_account_id());

create policy app_rw_read on app.authorities for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.authorities for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.authorities for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id());

create policy app_rw_read on app.webauthn_credentials for select to app_rw
  using (account_id = app.current_account_id());
create policy app_rw_insert on app.webauthn_credentials for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.webauthn_credentials for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id());

-- Sessions are created and looked up through definer functions; a session may see and end its account's sessions.
create policy app_rw_read on app.sessions for select to app_rw using (account_id = app.current_account_id());
create policy app_rw_update on app.sessions for update to app_rw
  using (account_id = app.current_account_id()) with check (account_id = app.current_account_id());

create policy app_rw_read on app.log_entries for select to app_rw
  using ((log_kind = 'account' and log_id = app.current_account_id() and app.may('account.read'))
         or (log_kind = 'account' and log_id = app.recovery_account())
         or (log_kind = 'vault' and app.vault_role(log_id) is not null and app.may('vault.read')));
create policy app_rw_insert on app.log_entries for insert to app_rw
  with check (author_account = app.current_account_id() and app.can_write_log(log_kind, log_id));

create policy app_rw_read on app.vaults for select to app_rw using (app.vault_role(id) is not null);
create policy app_rw_insert on app.vaults for insert to app_rw
  with check (owner_account = app.current_account_id() and app.may('vault.write'));

create policy app_rw_read on app.vault_members for select to app_rw
  using (account_id = app.current_account_id() or app.vault_role(vault_id) = 'admin');

create policy app_rw_read on app.vault_heads for select to app_rw
  using (app.vault_role(vault_id) is not null and app.may('vault.read'));
create policy app_rw_insert on app.vault_heads for insert to app_rw
  with check (author_account = app.current_account_id() and app.can_write_vault(vault_id));

create policy app_rw_read on app.item_blobs for select to app_rw
  using (app.vault_role(vault_id) is not null and app.may('vault.read'));
create policy app_rw_insert on app.item_blobs for insert to app_rw
  with check (author_account = app.current_account_id() and app.can_write_vault(vault_id));

create policy app_rw_read on app.envelopes for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.envelopes for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));

create policy app_rw_read on app.pairing_sessions for select to app_rw
  using (account_id = app.current_account_id() and expires_at > now() and app.may('account.write'));
create policy app_rw_insert on app.pairing_sessions for insert to app_rw
  with check (account_id = app.current_account_id() and kind = 'confirm' and app.may('account.write'));
create policy app_rw_update on app.pairing_sessions for update to app_rw
  using (account_id = app.current_account_id() and expires_at > now() and app.may('account.write'))
  with check (account_id = app.current_account_id());

grant usage on schema app to app_rw;
grant select on app.privileges, app.accounts, app.vault_members, app.vaults to app_rw;
grant insert on app.vaults to app_rw;
grant select, insert on app.log_entries, app.vault_heads to app_rw;
grant select, insert, update on app.authorities, app.webauthn_credentials to app_rw;
grant select (token_hash, account_id, method, authority_id, credential_id, privileges, created_at, expires_at,
              revoked_at, version),
      update (revoked_at) on app.sessions to app_rw;
grant select (vault_id, item_id, rev, author_account, created_at),
      insert (vault_id, item_id, rev, blob, author_account) on app.item_blobs to app_rw;
grant select (seq, account_id, id, recipient, log_seq, created_at),
      insert (account_id, id, recipient, log_seq, payload) on app.envelopes to app_rw;
grant select (id, kind, account_id, request, created_at, expires_at, completed_at, version),
      insert (id, kind, account_id, request, poll_token_hash, expires_at),
      update (response, completed_at) on app.pairing_sessions to app_rw;

grant execute on function
  app.current_account_id(), app.may(text), app.vault_role(uuid), app.recovery_account(),
  app.can_write_log(text, uuid), app.can_write_vault(uuid),
  app.create_account(bytea, uuid, text), app.resolve_account(text),
  app.create_challenge(uuid, text, uuid, uuid, bytea, bytea, bytea, interval), app.take_challenge(uuid, text),
  app.signin_authority(uuid, uuid), app.login_credentials(uuid), app.record_credential_use(uuid, bytea, jsonb),
  app.create_session(bytea, uuid, text, uuid, bytea, bytea, text[], interval), app.session_by_token(bytea),
  app.begin_recovery(text), app.create_pairing(uuid, uuid, bytea, bytea),
  app.take_rendezvous_response(text, uuid, bytea),
  app.fetch_item_blobs(uuid, uuid[], bigint[]), app.fetch_envelopes(bytea, bigint, integer),
  app.fetch_recovery_envelopes()
to app_rw;

-- +goose Down
drop schema app cascade;
