-- Sharing between accounts (spec/05 §8, §9; phase 2, AP 2.5).
--
-- The server cannot verify signatures. Vault and org membership below is a server-side access mirror that clients
-- maintain from the grants, revokes, add-member and remove-member entries they append; it decides only who may read
-- and write which opaque bytes. Clients enforce the real rules from the validated logs (VL-3, VL-4, OL-3, OL-4).
--
-- Linking rule (consent): an account becomes visible to another only through a shared vault or org. Org membership
-- starts only by redeeming an invitation whose secret the inviter handed out of band; a vault admin may add an
-- account to a vault only if it shares an org with the admin (or is a member of that vault already). Another
-- account's log is readable for co-members of a vault or org and for the authors of entries and heads in the
-- caller's vaults and orgs (a removed member's earlier objects stay verifiable).

-- +goose Up
create table app.orgs (
  id            uuid primary key,
  owner_account uuid not null references app.accounts,
  created_at    timestamptz not null default now()
);

-- Server-side role of an account in an org (mirror of the org log).
create table app.org_members (
  org_id     uuid not null references app.orgs,
  account_id uuid not null references app.accounts,
  role       text not null check (role in ('owner', 'admin', 'member')),
  created_at timestamptz not null default now(),
  primary key (org_id, account_id)
);
create index org_members_account_idx on app.org_members (account_id);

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

-- TK envelopes addressed to member accounts of a vault (spec/02 §10 op "tk"), written by vault admins.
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
comment on column app.vault_envelopes.payload is 'sensitive: ciphertext, read only through app.fetch_vault_envelopes (audited per envelope)';

-- Role of the current account in an org, or null. Definer: the org policies call it.
-- +goose StatementBegin
create function app.org_role(p_org uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.org_members m where m.org_id = p_org and m.account_id = app.current_account_id()
$$;
-- +goose StatementEnd

-- Whether two accounts are both members of some org. Called only from definer functions.
-- +goose StatementBegin
create function app.shares_org(p_a uuid, p_b uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.org_members a join app.org_members b on b.org_id = a.org_id
                  where a.account_id = p_a and b.account_id = p_b)
$$;
-- +goose StatementEnd

-- Whether the current account may read the log of another account: co-member of a vault or an org, or the other
-- account authored log entries or heads in one of the caller's vaults or orgs. Definer: the log policy calls it.
-- +goose StatementBegin
create function app.may_read_account(p_account uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  with me as (select app.current_account_id() as id)
  select exists (select 1 from me where me.id is not null and (
           exists (select 1 from app.vault_members a join app.vault_members b on b.vault_id = a.vault_id
                    where a.account_id = me.id and b.account_id = p_account)
        or app.shares_org(me.id, p_account)
        or exists (select 1 from app.vault_members m join app.log_entries e
                     on e.log_kind = 'vault' and e.log_id = m.vault_id
                    where m.account_id = me.id and e.author_account = p_account)
        or exists (select 1 from app.org_members m join app.log_entries e
                     on e.log_kind = 'org' and e.log_id = m.org_id
                    where m.account_id = me.id and e.author_account = p_account)
        or exists (select 1 from app.vault_members m join app.vault_heads h on h.vault_id = m.vault_id
                    where m.account_id = me.id and h.author_account = p_account)))
$$;
-- +goose StatementEnd

-- Org logs are written by the server-side owners and admins of the org (vault.write).
-- +goose StatementBegin
create or replace function app.can_write_log(p_kind text, p_log uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select (p_kind = 'account' and p_log = app.current_account_id() and app.may('account.write'))
      or (p_kind = 'vault' and app.vault_role(p_log) = 'admin' and app.may('vault.write'))
      or (p_kind = 'org' and app.org_role(p_log) in ('owner', 'admin') and app.may('vault.write'))
$$;
-- +goose StatementEnd

-- The creator of an org becomes its owner.
-- +goose StatementBegin
create function app.org_add_owner() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  insert into app.org_members (org_id, account_id, role) values (new.id, new.owner_account, 'owner');
  return null;
end
$$;
-- +goose StatementEnd

-- Sets an account's server-side role in a vault the caller administers; null or '' removes it. A new member must
-- share an org with the caller (consent through the org invitation). At least one admin remains.
-- +goose StatementBegin
create function app.set_vault_member(p_vault uuid, p_account uuid, p_role text) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('vault.write') or app.vault_role(p_vault) is distinct from 'admin' then
    raise exception using errcode = '42501', message = 'not a vault admin';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('vault-members:' || p_vault::text, 0));
  if coalesce(p_role, '') = '' then
    delete from app.vault_members where vault_id = p_vault and account_id = p_account;
  elsif exists (select 1 from app.vault_members where vault_id = p_vault and account_id = p_account) then
    update app.vault_members set role = p_role where vault_id = p_vault and account_id = p_account;
  elsif app.shares_org(v_me, p_account) then
    insert into app.vault_members (vault_id, account_id, role) values (p_vault, p_account, p_role);
  else
    raise exception using errcode = '42501', message = 'the account shares no org with the caller';
  end if;
  if not exists (select 1 from app.vault_members where vault_id = p_vault and role = 'admin') then
    raise exception using errcode = 'SY002', message = 'the vault needs an admin';
  end if;
end
$$;
-- +goose StatementEnd

-- Changes the server-side role of a current member of an org the caller owns or administers; null or '' removes
-- it. New members arrive only through invitations. At least one owner remains.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Stores an invitation of an org the caller owns or administers, valid 7 days; at most 32 open per org.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Redeems an open invitation once: the caller becomes a server-side member of the org (role member). A wrong or
-- used secret, or an expired invitation, is "no such invitation".
-- +goose StatementBegin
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
  insert into app.org_members (org_id, account_id, role) values (p_org, v_me, 'member')
  on conflict (org_id, account_id) do nothing;
end
$$;
-- +goose StatementEnd

-- TK envelopes of the current account in a vault it is a member of, after a cursor, audited per envelope.
-- +goose StatementBegin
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
-- +goose StatementEnd

create trigger orgs_audit after insert or update or delete on app.orgs
  for each row execute function app.audit('id', 'owner_account');
create trigger org_members_audit after insert or update or delete on app.org_members
  for each row execute function app.audit('org_id', 'account_id', 'role');
create trigger org_invites_audit after insert or update or delete on app.org_invites
  for each row execute function app.audit('org_id', 'id', 'redeemed_by');
create trigger vault_envelopes_audit after insert or update or delete on app.vault_envelopes
  for each row execute function app.audit('vault_id', 'account_id', 'id');
create trigger orgs_owner after insert on app.orgs
  for each row execute function app.org_add_owner();

alter table app.orgs            enable row level security;
alter table app.orgs            force  row level security;
alter table app.org_members     enable row level security;
alter table app.org_members     force  row level security;
alter table app.org_invites     enable row level security;
alter table app.org_invites     force  row level security;
alter table app.vault_envelopes enable row level security;
alter table app.vault_envelopes force  row level security;
create policy owner_all on app.orgs            to app_owner using (true) with check (true);
create policy owner_all on app.org_members     to app_owner using (true) with check (true);
create policy owner_all on app.org_invites     to app_owner using (true) with check (true);
create policy owner_all on app.vault_envelopes to app_owner using (true) with check (true);

create policy app_rw_read on app.orgs for select to app_rw using (app.org_role(id) is not null);
create policy app_rw_insert on app.orgs for insert to app_rw
  with check (owner_account = app.current_account_id() and app.may('vault.write'));

create policy app_rw_read on app.org_members for select to app_rw
  using (account_id = app.current_account_id() or app.org_role(org_id) is not null);

create policy app_rw_read on app.org_invites for select to app_rw
  using (coalesce(app.org_role(org_id), '') in ('owner', 'admin'));

create policy app_rw_read on app.vault_envelopes for select to app_rw
  using (account_id = app.current_account_id() or app.vault_role(vault_id) = 'admin');
create policy app_rw_insert on app.vault_envelopes for insert to app_rw
  with check (sender_account = app.current_account_id() and app.vault_role(vault_id) = 'admin'
              and app.may('vault.write')
              and exists (select 1 from app.vault_members m
                           where m.vault_id = vault_envelopes.vault_id and m.account_id = vault_envelopes.account_id));

-- Other accounts' logs for co-members and authors; org logs for members.
drop policy app_rw_read on app.log_entries;
create policy app_rw_read on app.log_entries for select to app_rw
  using ((log_kind = 'account' and log_id = app.current_account_id() and app.may('account.read'))
         or (log_kind = 'account' and log_id = app.recovery_account())
         or (log_kind = 'vault' and app.vault_role(log_id) is not null and app.may('vault.read'))
         or (log_kind = 'account' and log_id = app.machine_account() and app.may('machine.read'))
         or (log_kind = 'vault' and app.machine_vault(log_id) and app.may('machine.read'))
         or (log_kind = 'account' and app.may('account.read') and app.may_read_account(log_id))
         or (log_kind = 'org' and app.org_role(log_id) is not null and app.may('vault.read')));

grant select, insert on app.orgs to app_rw;
grant select on app.org_members to app_rw;
grant select (id, org_id, created_by, created_at, expires_at, redeemed_by, redeemed_at) on app.org_invites to app_rw;
grant select (seq, vault_id, account_id, id, log_seq, sender_account, created_at),
      insert (vault_id, account_id, id, log_seq, payload, sender_account) on app.vault_envelopes to app_rw;

grant execute on function
  app.org_role(uuid), app.shares_org(uuid, uuid), app.may_read_account(uuid),
  app.set_vault_member(uuid, uuid, text), app.set_org_member(uuid, uuid, text),
  app.create_org_invite(uuid, uuid, bytea), app.redeem_org_invite(uuid, bytea),
  app.fetch_vault_envelopes(uuid, bigint, integer)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
