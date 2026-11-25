-- IdP policy (spec/24-idp.md IP-9…IP-16, AP 4.4, phase 4).
--
-- An org whose signed policy has the key idp requires that members' sessions are backed by a recent login at the
-- org's OpenID Connect IdP. The server cannot verify the signed policy, so clients mirror it (like roles, spec/05
-- SH-1): app.org_idp holds issuer, client id, max_age and group per org; app.vault_orgs records which vaults belong
-- to such an org (set once by a vault admin, never moved). internal/api verifies a presented ID token (core/oidc,
-- IP-10) against the operator's key sets and stores only the login's expiry per (account, device authority, org)
-- in app.idp_logins and a hash of the IdP subject per (account, org) in app.idp_subjects (IP-11, IP-12).
--
-- The gate (IP-14) lives in the role functions: app.org_role and app.vault_role return null for a session whose
-- (account, authority) has no unexpired login for a mirrored org (and for the vaults linked to it), so every policy
-- and definer function that asks them treats the account as without a role. An invited account is not gated: it
-- reads only the org log's genesis, which it needs to pin the org before it is admitted (and it cannot log in yet). Machine sessions have no account
-- identity and never reach these functions. A malicious server ignores all of this (IP-3); it is access control
-- against stolen sessions and for offboarding, not part of the confidentiality argument.

-- +goose Up
create table app.org_idp (
  org_id     uuid        primary key references app.orgs on delete cascade,
  issuer     text        not null check (octet_length(issuer) between 1 and 255),
  client_id  text        not null check (octet_length(client_id) between 1 and 255),
  max_age    integer     not null check (max_age between 3600 and 604800),
  grp        text        not null check (octet_length(grp) <= 255),
  policy_seq bigint      not null check (policy_seq >= 0),
  updated_at timestamptz not null default now()
);

create table app.vault_orgs (
  vault_id   uuid        primary key references app.vaults on delete cascade,
  org_id     uuid        not null references app.orgs on delete cascade,
  created_at timestamptz not null default now()
);
create index vault_orgs_org_idx on app.vault_orgs (org_id);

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

create table app.idp_subjects (
  account_id uuid  not null,
  org_id     uuid  not null,
  subject    bytea not null check (octet_length(subject) = 32),
  primary key (account_id, org_id),
  foreign key (org_id, account_id) references app.org_members (org_id, account_id) on delete cascade
);

-- Whether the current session may act in org p_org under its mirror (IP-14): no mirror, or an unexpired login of
-- the session's (account, authority).
-- +goose StatementBegin
create function app.idp_open(p_org uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select not exists (select 1 from app.org_idp i where i.org_id = p_org)
      or exists (select 1 from app.idp_logins l
                  where l.org_id = p_org and l.account_id = app.current_account_id()
                    and l.authority_id = app.current_authority_id() and l.valid_until > now())
$$;
-- +goose StatementEnd

-- Whether the current session may use vault p_vault: not linked to an org, or the org is open (IP-14).
-- +goose StatementBegin
create function app.vault_idp_open(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select coalesce((select app.idp_open(v.org_id) from app.vault_orgs v where v.vault_id = p_vault), true)
$$;
-- +goose StatementEnd

-- Whether the current account is a member of vault p_vault (any role, without the gate): link rows are readable for
-- members.
-- +goose StatementBegin
create function app.vault_idp_member(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.vault_members m where m.vault_id = p_vault and m.account_id = app.current_account_id())
$$;
-- +goose StatementEnd

-- The gate in the role functions (bodies of 00001 and 00005 plus the IdP condition).
-- +goose StatementBegin
create or replace function app.vault_role(p_vault uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.vault_members m
   where m.vault_id = p_vault and m.account_id = app.current_account_id() and app.vault_idp_open(p_vault)
$$;
-- +goose StatementEnd

-- +goose StatementBegin
create or replace function app.org_role(p_org uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.org_members m
   where m.org_id = p_org and m.account_id = app.current_account_id()
     and (m.role = 'invited' or app.idp_open(p_org))
$$;
-- +goose StatementEnd

-- The current account's mirror role in an org without the gate: only for presenting a login and reading the mirror
-- (IP-14 exemptions).
-- +goose StatementBegin
create function app.org_member_role(p_org uuid) returns text
language sql stable security definer set search_path = app, pg_temp
as $$
  select m.role from app.org_members m where m.org_id = p_org and m.account_id = app.current_account_id()
$$;
-- +goose StatementEnd

-- Whether the current session is refused in org p_org by the gate (for the API's explicit error): the account is
-- a member past the invitation, the org has a mirror and the session holds no unexpired login.
-- +goose StatementBegin
create function app.idp_gated(p_org uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(app.org_member_role(p_org), 'invited') <> 'invited' and not app.idp_open(p_org)
$$;
-- +goose StatementEnd

-- The org of a linked vault the current account is a member of (for the API's explicit error), or null.
-- +goose StatementBegin
create function app.vault_idp_org(p_vault uuid) returns uuid
language sql stable security definer set search_path = app, pg_temp
as $$
  select v.org_id from app.vault_orgs v
    join app.vault_members m on m.vault_id = v.vault_id and m.account_id = app.current_account_id()
   where v.vault_id = p_vault
$$;
-- +goose StatementEnd

-- Sets the mirror of an org (IP-15): owners and admins only, through the gate. A change of issuer, client id,
-- max_age or group ends every login of the org; a change of issuer also every subject binding.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Drops the mirror of an org (IP-15) with its logins and subject bindings: owners and admins only, through the gate.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Links an org-owned vault to its org (IP-15): a vault admin that is an admitted member of the org, once; linking
-- it again to the same org is a no-op, to another org a conflict.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Records a login that internal/api verified (IP-9…IP-12): only a device-authority session of an admitted member,
-- for the issuer and client id the mirror names now; the first login binds the subject, another subject is refused
-- (SY011). The expiry is capped at now + max_age. Returns the stored expiry.
-- +goose StatementBegin
create function app.put_idp_login(p_org uuid, p_issuer text, p_client text, p_subject bytea,
                                  p_valid_until timestamptz) returns timestamptz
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
  select * into v_idp from app.org_idp where org_id = p_org;
  if not found or v_idp.issuer <> p_issuer or v_idp.client_id <> p_client then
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
-- +goose StatementEnd

-- Removes the subject binding of a member (IP-12): owners and admins only, through the gate.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Operator escape (symbolon-admin idp-clear, IP-15): drops the mirror of an org without any account identity.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- The org row is visible to its members without the gate (it holds only id, owner and creation time; ListOrgs and
-- the org-log access check read it).
drop policy app_rw_read on app.orgs;
create policy app_rw_read on app.orgs for select to app_rw using (app.org_member_role(id) is not null);

-- Org-log reads are not gated (IP-14): the signed policy names the issuer a member logs in at, and membership is no
-- secret among members. Body of 00006 with app.org_member_role in place of app.org_role for org logs.
drop policy app_rw_read on app.log_entries;
create policy app_rw_read on app.log_entries for select to app_rw
  using ((log_kind = 'account' and log_id = app.current_account_id() and app.may('account.read'))
         or (log_kind = 'account' and log_id = app.recovery_account())
         or (log_kind = 'vault' and app.vault_role(log_id) is not null and app.may('vault.read'))
         or (log_kind = 'account' and log_id = app.machine_account() and app.may('machine.read'))
         or (log_kind = 'vault' and app.machine_vault(log_id) and app.may('machine.read'))
         or (log_kind = 'account' and app.may('account.read') and app.may_read_account(log_id))
         or (log_kind = 'org' and app.org_member_role(log_id) in ('owner', 'admin', 'manager', 'member')
             and app.may('vault.read'))
         or (log_kind = 'org' and app.org_member_role(log_id) = 'invited' and seq = 0 and app.may('vault.read')));

create trigger org_idp_audit after insert or update or delete on app.org_idp
  for each row execute function app.audit('org_id');
create trigger vault_orgs_audit after insert or update or delete on app.vault_orgs
  for each row execute function app.audit('vault_id', 'org_id');
create trigger idp_logins_audit after insert or update or delete on app.idp_logins
  for each row execute function app.audit('account_id', 'authority_id', 'org_id');
create trigger idp_subjects_audit after insert or update or delete on app.idp_subjects
  for each row execute function app.audit('account_id', 'org_id');

alter table app.org_idp      enable row level security;
alter table app.org_idp      force  row level security;
alter table app.vault_orgs   enable row level security;
alter table app.vault_orgs   force  row level security;
alter table app.idp_logins   enable row level security;
alter table app.idp_logins   force  row level security;
alter table app.idp_subjects enable row level security;
alter table app.idp_subjects force  row level security;
create policy owner_all on app.org_idp      to app_owner using (true) with check (true);
create policy owner_all on app.vault_orgs   to app_owner using (true) with check (true);
create policy owner_all on app.idp_logins   to app_owner using (true) with check (true);
create policy owner_all on app.idp_subjects to app_owner using (true) with check (true);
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
grant execute on function
  app.idp_open(uuid), app.vault_idp_open(uuid), app.org_member_role(uuid), app.idp_gated(uuid),
  app.vault_idp_org(uuid), app.vault_idp_member(uuid), app.set_org_idp(uuid, text, text, integer, text, bigint),
  app.clear_org_idp(uuid), app.link_vault_org(uuid, uuid), app.put_idp_login(uuid, text, text, bytea, timestamptz),
  app.reset_idp_subject(uuid, uuid)
to app_rw;

-- The server export (EX-1, body of 00020) lists the IdP logins and subject bindings of the account.
-- +goose StatementBegin
create or replace function app.export_account() returns jsonb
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
    -- Phase 3 (00019): what the account created or holds; never terms, forms, verifiers, states, envelopes,
    -- payloads, request bytes, endpoints or keys.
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
    -- Email confirmation (00020): the code mails of the last 24 hours, never address, key or code.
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
    -- Push subscriptions (spec/17) without endpoint and keys (NT-18); listed by internal/store before 00019.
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
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
