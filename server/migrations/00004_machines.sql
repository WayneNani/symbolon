-- Machines over the network (spec/05 §10 MA-1…MA-6, §17 SV-9, OI-34).
--
-- A machine is a read-only principal of vault logs. An admin device registers the machine's bundle for its account
-- after comparing the fingerprint; the machine signs in with that bundle and gets a session with the single
-- privilege machine.read. Machine sessions carry no account identity: internal/store sets app.machine_id instead of
-- app.account_id, so every account policy denies them, and the machine policies below admit exactly the owner's
-- account log and the logs, heads, blobs and own TK envelopes of the vaults granted to the machine. The machine's
-- request and the admin's response travel through the rendezvous table (kind 'machine') like a pairing.

-- +goose Up
insert into app.privileges (code) values ('machine.read');

create table app.machines (
  id         uuid   primary key,
  account_id uuid   not null references app.accounts,
  kid        bytea  not null check (octet_length(kid) = 32),
  bundle     bytea  not null check (octet_length(bundle) between 1 and 4096),
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  version    bigint not null default 1,
  constraint machines_kid_key unique (account_id, kid)
);
create index machines_account_idx on app.machines (account_id);

-- Server-side read access of a machine to a vault (second layer; the vault-log grant is what machines check).
create table app.machine_grants (
  vault_id   uuid not null references app.vaults,
  machine_id uuid not null references app.machines,
  created_at timestamptz not null default now(),
  primary key (vault_id, machine_id)
);
create index machine_grants_machine_idx on app.machine_grants (machine_id);

-- TK envelopes for machines (spec/02 §10 op "tk"), written by vault admins, read by the machine.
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
comment on column app.machine_envelopes.payload is 'sensitive: ciphertext, read only through app.fetch_machine_envelopes (audited per envelope)';

alter table app.sessions add column machine_id uuid references app.machines;
alter table app.sessions drop constraint sessions_method_check;
alter table app.sessions add constraint sessions_method_check
  check (method in ('account', 'authority', 'webauthn', 'machine'));
alter table app.auth_challenges drop constraint auth_challenges_kind_check;
alter table app.auth_challenges add constraint auth_challenges_kind_check
  check (kind in ('authority', 'webauthn-login', 'webauthn-register', 'machine'));
alter table app.pairing_sessions drop constraint pairing_sessions_kind_check;
alter table app.pairing_sessions add constraint pairing_sessions_kind_check
  check (kind in ('pairing', 'confirm', 'machine'));

-- The machine of the current transaction (app.machine_id) if it is registered, not revoked and its account active.
-- +goose StatementBegin
create function app.current_machine() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.id from app.machines m join app.accounts a on a.id = m.account_id
   where m.id = nullif(current_setting('app.machine_id', true), '')::uuid
     and m.revoked_at is null and a.disabled_at is null
$$;
-- +goose StatementEnd

-- The account that registered the current machine.
-- +goose StatementBegin
create function app.machine_account() returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$ select m.account_id from app.machines m where m.id = app.current_machine() $$;
-- +goose StatementEnd

-- Whether the current machine is granted the vault and the vault belongs to the machine's account (MA-5, MA-6).
-- +goose StatementBegin
create function app.machine_vault(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.machine_grants g join app.vaults v on v.id = g.vault_id
                  where g.vault_id = p_vault and g.machine_id = app.current_machine()
                    and v.owner_account = app.machine_account())
$$;
-- +goose StatementEnd

-- Bundle of a registered, not revoked machine of an active account, for sign-in (SV-9).
-- +goose StatementBegin
create function app.signin_machine(p_account uuid, p_machine uuid) returns bytea
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.bundle from app.machines m join app.accounts a on a.id = m.account_id
   where m.account_id = p_account and m.id = p_machine and m.revoked_at is null and a.disabled_at is null
$$;
-- +goose StatementEnd

-- Creates a machine session (privilege machine.read only) after the caller verified the sign-in.
-- +goose StatementBegin
create function app.create_machine_session(p_token_hash bytea, p_account uuid, p_machine uuid, p_session_key bytea,
                                           p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '7 days');
begin
  insert into app.sessions (token_hash, account_id, method, machine_id, session_key, privileges, expires_at)
  values (p_token_hash, p_account, 'machine', p_machine, p_session_key, array['machine.read'], v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Stores a machine request from a machine without a session. At most 8 open machine requests per account.
-- +goose StatementBegin
create function app.create_machine_request(p_id uuid, p_account uuid, p_request bytea, p_poll_hash bytea)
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
  perform pg_advisory_xact_lock(hashtextextended('machine:' || p_account::text, 0));
  if (select count(*) from app.pairing_sessions where account_id = p_account and kind = 'machine') >= 8 then
    raise exception using errcode = 'SY010', message = 'too many open machine requests';
  end if;
  insert into app.pairing_sessions (id, kind, account_id, request, poll_token_hash, expires_at)
  values (p_id, 'machine', p_account, p_request, p_poll_hash, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

drop function app.session_by_token(bytea);
drop function app.take_rendezvous_response(text, uuid, bytea);
drop function app.fetch_item_blobs(uuid, uuid[], bigint[]);

-- The session behind a token hash: unexpired, not revoked, account active, and the authority, credential or
-- machine that created it still active.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Returns the response once it exists and deletes the session (PR-5). Confirmations additionally require the
-- caller's account; pairings and machine requests are taken by creators without a session.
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
-- +goose StatementEnd

-- Item blobs for vault members (vault.read) and for machines granted the vault (machine.read), audited per blob.
-- +goose StatementBegin
create function app.fetch_item_blobs(p_vault uuid, p_items uuid[], p_revs bigint[])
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
    with hit as (
      select b.item_id, b.rev, b.blob from app.item_blobs b
        join unnest(p_items, p_revs) as r (r_item, r_rev) on b.item_id = r.r_item and b.rev = r.r_rev
       where b.vault_id = p_vault),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select app.current_account_id(), 'item_blobs', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'item_id', h.item_id, 'rev', h.rev),
             case when v_machine and not v_member then jsonb_build_object('machine', app.current_machine()) end
        from hit h)
    select h.item_id, h.rev, h.blob from hit h order by h.item_id, h.rev;
end
$$;
-- +goose StatementEnd

-- TK envelopes of the current machine for a granted vault after a cursor, audited per envelope.
-- +goose StatementBegin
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
      select null, 'machine_envelopes', 'FETCH', jsonb_build_object('machine_id', v_machine, 'id', h.id),
             jsonb_build_object('machine', v_machine)
        from hit h)
    select h.seq, h.id, h.log_seq, h.payload from hit h order by h.seq;
end
$$;
-- +goose StatementEnd

create trigger machines_audit after insert or update or delete on app.machines
  for each row execute function app.audit('account_id', 'id');
create trigger machine_grants_audit after insert or update or delete on app.machine_grants
  for each row execute function app.audit('vault_id', 'machine_id');
create trigger machine_envelopes_audit after insert or update or delete on app.machine_envelopes
  for each row execute function app.audit('vault_id', 'machine_id', 'id');
create trigger machines_version before update on app.machines
  for each row execute function app.bump_version();

alter table app.machines          enable row level security;
alter table app.machines          force  row level security;
alter table app.machine_grants    enable row level security;
alter table app.machine_grants    force  row level security;
alter table app.machine_envelopes enable row level security;
alter table app.machine_envelopes force  row level security;
create policy owner_all on app.machines          to app_owner using (true) with check (true);
create policy owner_all on app.machine_grants    to app_owner using (true) with check (true);
create policy owner_all on app.machine_envelopes to app_owner using (true) with check (true);

create policy app_rw_read on app.machines for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.machines for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.machines for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id());

create policy app_rw_read on app.machine_grants for select to app_rw
  using ((machine_id = app.current_machine() and app.may('machine.read'))
         or app.vault_role(vault_id) = 'admin');
create policy app_rw_insert on app.machine_grants for insert to app_rw
  with check (app.vault_role(vault_id) = 'admin' and app.may('vault.write')
              and exists (select 1 from app.machines m
                           where m.id = machine_id and m.account_id = app.current_account_id()
                             and m.revoked_at is null));

create policy app_rw_read on app.machine_envelopes for select to app_rw
  using (app.vault_role(vault_id) = 'admin');
create policy app_rw_insert on app.machine_envelopes for insert to app_rw
  with check (app.vault_role(vault_id) = 'admin' and app.may('vault.write'));

-- Machine sessions read the owner's account log and the logs of granted vaults.
drop policy app_rw_read on app.log_entries;
create policy app_rw_read on app.log_entries for select to app_rw
  using ((log_kind = 'account' and log_id = app.current_account_id() and app.may('account.read'))
         or (log_kind = 'account' and log_id = app.recovery_account())
         or (log_kind = 'vault' and app.vault_role(log_id) is not null and app.may('vault.read'))
         or (log_kind = 'account' and log_id = app.machine_account() and app.may('machine.read'))
         or (log_kind = 'vault' and app.machine_vault(log_id) and app.may('machine.read')));
drop policy app_rw_read on app.vault_heads;
create policy app_rw_read on app.vault_heads for select to app_rw
  using ((app.vault_role(vault_id) is not null and app.may('vault.read'))
         or (app.machine_vault(vault_id) and app.may('machine.read')));
-- A machine may see and end its own sessions (SignOut).
create policy app_rw_machine_read on app.sessions for select to app_rw using (machine_id = app.current_machine());
create policy app_rw_machine_update on app.sessions for update to app_rw
  using (machine_id = app.current_machine()) with check (machine_id = app.current_machine());

grant select (id, account_id, kid, bundle, created_at, revoked_at, version),
      insert (id, account_id, kid, bundle),
      update (revoked_at) on app.machines to app_rw;
grant select, insert on app.machine_grants to app_rw;
grant select (seq, vault_id, machine_id, id, log_seq, created_at),
      insert (vault_id, machine_id, id, log_seq, payload) on app.machine_envelopes to app_rw;
grant select (machine_id) on app.sessions to app_rw;

grant execute on function
  app.current_machine(), app.machine_account(), app.machine_vault(uuid), app.signin_machine(uuid, uuid),
  app.create_machine_session(bytea, uuid, uuid, bytea, interval),
  app.create_machine_request(uuid, uuid, bytea, bytea), app.session_by_token(bytea),
  app.take_rendezvous_response(text, uuid, bytea), app.fetch_item_blobs(uuid, uuid[], bigint[]),
  app.fetch_machine_envelopes(uuid, bigint, integer)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
