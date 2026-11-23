-- Account deletion, server-side export and audit per fetch (spec/05 §15, AP 2.9; phase 2).
--
-- Account deletion (AD-1…AD-7): app.erase_account deletes everything personal of an account in one transaction and
-- keeps a tombstone (id, deleted_at; no handle) plus what other members still need: log entries, heads, item
-- revisions and sent TK envelopes in retained vaults and orgs, and the account log if a retained vault or org log can
-- name the account. The server cannot parse logs, so it keeps a history of memberships (app.past_members, filled by
-- triggers and backfilled from the audit trail): a vault log names every account that was ever granted (VL-3 needs
-- its account log to validate the grant, even after a revoke), an org log every account that was ever added. Members
-- of those vaults and orgs keep reading the deleted account's log (SH-2). The deletion is refused while the
-- account is the only admin of a vault with other members or the only owner of an org with other admitted members
-- (SY006). The runtime role reaches it only through app.delete_own_account() after the server verified a fresh
-- authority signature (AD-1); symbolon-admin calls app.erase_account as the owner (AD-7).
--
-- Audit per fetch (AU-1…AU-5): every FETCH row the audited fetch functions write into app.audit_log is diverted by a
-- trigger into app.access_log, with the session's authority (app.authority_id, set by internal/store) and the
-- account the record belongs to. The access log is append-only except for records past the retention
-- (app.retention, set by symbolon-admin only) and the records of an account that is being erased. Vault admins read
-- the records of their vault through app.vault_audit.
--
-- Export (EX-1): app.export_account() returns the caller's server-side metadata as one JSON document.
--
-- Tables of parallel branches that reference vaults (attachments, AP 2.6) are handled with dynamic SQL when they
-- exist, so this migration does not depend on their order.

-- +goose Up
-- A deleted account keeps its row as a tombstone; its handle is replaced by a random placeholder "deleted.<hex>"
-- (handle stays NOT NULL), so the real handle is freed and no longer stored.
alter table app.accounts add column deleted_at timestamptz;

alter table app.auth_challenges drop constraint auth_challenges_kind_check;
alter table app.auth_challenges add constraint auth_challenges_kind_check
  check (kind in ('authority', 'webauthn-login', 'webauthn-register', 'machine', 'account-delete')) not valid;

-- Every vault and org an account has ever been a member of (server mirror, any role). Rows go only with their vault
-- or org. The logs of those vaults and orgs can name the account, so its account log stays when it is deleted, and
-- the members of those vaults and orgs keep reading it (app.may_read_account).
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

-- Backfill: the current memberships and every membership the audit trail recorded for a vault or org that still
-- exists (the audit trail has been append-only since migration 00001).
insert into app.past_members (account_id, vault_id)
select distinct a.id, v.id
  from app.audit_log l
  join app.accounts a on a.id = (l.row_key ->> 'account_id')::uuid
  join app.vaults v on v.id = (l.row_key ->> 'vault_id')::uuid
 where l.table_name = 'vault_members' and l.op = 'INSERT'
union
select m.account_id, m.vault_id from app.vault_members m;
insert into app.past_members (account_id, org_id)
select distinct a.id, o.id
  from app.audit_log l
  join app.accounts a on a.id = (l.row_key ->> 'account_id')::uuid
  join app.orgs o on o.id = (l.row_key ->> 'org_id')::uuid
 where l.table_name = 'org_members' and l.op = 'INSERT'
union
select m.account_id, m.org_id from app.org_members m;

-- Records a new vault membership in app.past_members.
-- +goose StatementBegin
create function app.remember_vault_member() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.past_members (account_id, vault_id) values (new.account_id, new.vault_id)
  on conflict (account_id, vault_id) where vault_id is not null do nothing;
  return null;
end
$$;
-- +goose StatementEnd

-- Records a new org membership in app.past_members.
-- +goose StatementBegin
create function app.remember_org_member() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.past_members (account_id, org_id) values (new.account_id, new.org_id)
  on conflict (account_id, org_id) where org_id is not null do nothing;
  return null;
end
$$;
-- +goose StatementEnd

-- Retention of the access log in days (AU-3). One row; only the owner role changes it (symbolon-admin).
create table app.retention (
  singleton       boolean primary key default true check (singleton),
  access_log_days bigint  not null default 90 check (access_log_days between 1 and 3650),
  version         bigint  not null default 1
);
insert into app.retention default values;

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

-- Diverts the FETCH rows of the audited fetch functions into app.access_log (AU-2); every other audit row passes.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- The access log is append-only (AU-2): a record may be deleted only after the retention or while its account is
-- erased (app.erasing, set transaction-locally by app.erase_account); updates and truncation are refused.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Deletes at most 10 000 access records older than the retention (AU-3). Called hourly by the server.
-- +goose StatementBegin
create function app.purge_access_log() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.access_log
   where id in (select l.id from app.access_log l
                 where l.at < now() - make_interval(days => (select r.access_log_days::integer from app.retention r))
                 order by l.at limit 10000);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;
-- +goose StatementEnd

-- What blocks the deletion of an account (AD-4): vaults where it is the only admin and other members exist, orgs
-- where it is the only owner and other admitted members exist. Internal: called by the functions below.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- The deletion blockers of the caller's account (at most 64).
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Erases an account (AD-3, AD-5). Owner only (symbolon-admin) and app.delete_own_account. Raises SY004 for an
-- unknown or already deleted account and SY006 while blockers exist.
-- +goose StatementBegin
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
  if to_regclass('app.attachments') is not null then
    execute 'delete from app.attachments where vault_id = any ($1)' using v_vaults;
  end if;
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
-- +goose StatementEnd

-- The runtime role's way to app.erase_account: the caller's own account, after the server checked the authority's
-- signature over the deletion request (AD-1).
-- +goose StatementBegin
create function app.delete_own_account() returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or app.may('account.write') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  perform app.erase_account(v_me);
end
$$;
-- +goose StatementEnd

-- The access records of a vault for its admins (AU-4), newest first, before a cursor (0: the newest); at most
-- p_limit + 1 rows, so the caller can tell whether more follow.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- The caller's server-side metadata as one JSON document (EX-1).
-- +goose StatementBegin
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
                                     'revoked_at', l.revoked_at, 'ended_at', l.ended_at)
                                     order by l.created_at, l.id), '[]')
                      from app.share_links l where l.owner_account = v_me),
    'gossip', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', g.authority_id,
                                'updated_at', g.updated_at) order by g.authority_id), '[]')
                 from app.gossip g where g.account_id = v_me),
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
-- +goose StatementEnd

-- Whether the current account may read the log of another account (00006), plus: the other account is deleted and
-- was once a member of a vault or org the caller belongs to (AD-5: those logs can name it).
-- +goose StatementBegin
create or replace function app.may_read_account(p_account uuid) returns boolean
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
-- +goose StatementEnd

-- Machine envelope fetches name their vault, so that the vault's admins see them (AU-4).
-- +goose StatementBegin
create or replace function app.fetch_machine_envelopes(p_vault uuid, p_after bigint, p_limit integer)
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
-- +goose StatementEnd

create trigger audit_log_divert_fetch before insert on app.audit_log
  for each row execute function app.divert_fetch();
create trigger access_log_append_only before update or delete on app.access_log
  for each row execute function app.guard_access_log();
create trigger access_log_no_truncate before truncate on app.access_log
  for each statement execute function app.guard_access_log();
create trigger past_members_audit after insert or update or delete on app.past_members
  for each row execute function app.audit('account_id', 'vault_id', 'org_id');
create trigger vault_members_remember after insert on app.vault_members
  for each row execute function app.remember_vault_member();
create trigger org_members_remember after insert on app.org_members
  for each row execute function app.remember_org_member();
create trigger retention_audit after insert or update or delete on app.retention
  for each row execute function app.audit('singleton');
create trigger retention_version before update on app.retention
  for each row execute function app.bump_version();

alter table app.past_members       enable row level security;
alter table app.past_members       force  row level security;
alter table app.retention          enable row level security;
alter table app.retention          force  row level security;
alter table app.access_log         enable row level security;
alter table app.access_log         force  row level security;
create policy owner_all on app.past_members       to app_owner using (true) with check (true);
create policy owner_all on app.retention          to app_owner using (true) with check (true);
create policy owner_all on app.access_log         to app_owner using (true) with check (true);

grant execute on function
  app.purge_access_log(), app.my_deletion_blockers(), app.delete_own_account(),
  app.vault_audit(uuid, bigint, integer), app.export_account()
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
