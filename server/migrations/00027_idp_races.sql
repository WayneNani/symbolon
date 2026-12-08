-- IdP gate, third security review (spec/24 IP-10, IP-14, IP-19).
--
-- 1. A login is recorded only under the mirror the token was verified against. internal/api reads the mirror,
--    verifies the token against it and records the login in a second transaction; app.put_idp_login compared only
--    issuer and client id, so an owner adding or changing the group in between (the offboarding step of IP-19) had
--    a token without the group recorded under the new mirror. app.put_idp_login now takes the verified max_age and
--    group as well, locks the mirror's row (FOR SHARE) and refuses (SY005) when any of the four values differ: a
--    concurrent app.set_org_idp either waits for the login's transaction and then ends the login with all others,
--    or the login waits for it and sees the new values. The new signature replaces the old one (one name, one
--    function).
-- 2. A gated session has no role in the org (IP-14) also where a definer function asked whether two accounts share
--    an org: app.shares_org reads app.org_members without the gate. app.shares_open_org(p_account) asks the caller's
--    side through app.org_role. It replaces app.shares_org in app.put_access_request (filing a request) and
--    app.set_vault_member (adding a member). app.shares_org stays for app.may_read_account (account logs of
--    co-members are exempt, IP-14) and app.shares_any (the record of former co-members, SH-2a, not access).
-- 3. Access requests for a vault linked to an org are refused, hidden and kept from deletion for a requester the
--    org's gate refuses (app.vault_idp_gated): the requester is no vault member, so app.vault_role never asked the
--    gate, and the API gate (app.vault_idp_org) looks only at vault members. The server export (EX-1) still lists
--    the account's own requests (its own records, no payload).

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- The old signature goes: one name, one function (internal/store/invariants_test.go), and the old body is the race.
-- A server that still runs the previous release fails new IdP logins until it is restarted (docs/betrieb.md 6c).
-- squawk-ignore ban-drop-function
drop function app.put_idp_login(uuid, text, text, bytea, timestamptz);

-- Records a login that internal/api verified (IP-9…IP-12) against the mirror values p_issuer, p_client, p_max_age
-- and p_group: only a device-authority session of an admitted member, only while the mirror's row (locked until the
-- transaction ends) still has exactly these values; the first login binds the subject, another subject is refused
-- (SY011). The expiry is capped at now + max_age. Returns the stored expiry.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Whether the current session and p_account are both admitted members of an org whose gate admits the session
-- (app.org_role, IP-14). Called only from definer functions.
-- +goose StatementBegin
create function app.shares_open_org(p_account uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.org_members b
                  where b.account_id = p_account and b.role <> 'invited'
                    and coalesce(app.org_role(b.org_id), 'invited') <> 'invited')
$$;
-- +goose StatementEnd

-- Whether the vault is linked to an org whose gate refuses the current session (an admitted member without an
-- unexpired login, IP-14). Definer: the link rows are readable only for vault members.
-- +goose StatementBegin
create function app.vault_idp_gated(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select coalesce((select app.idp_gated(v.org_id) from app.vault_orgs v where v.vault_id = p_vault), false)
$$;
-- +goose StatementEnd

-- Stores a request of the current account for a vault (body of 00015): the caller shares an org with an admin of
-- the vault through the gate, and the gate of the org the vault is linked to admits it.
-- +goose StatementBegin
create or replace function app.put_access_request(p_vault uuid, p_id uuid, p_payload bytea, p_expires timestamptz)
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
-- +goose StatementEnd

-- Deletes a request (body of 00015): the vault's admins, or its requester while the gate admits it.
-- +goose StatementBegin
create or replace function app.delete_access_request(p_vault uuid, p_id uuid) returns void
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
-- +goose StatementEnd

-- Sets an account's server-side role in a vault the caller administers (body of 00005): a new member must share an
-- org with the caller through the gate.
-- +goose StatementBegin
create or replace function app.set_vault_member(p_vault uuid, p_account uuid, p_role text) returns void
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
  elsif app.shares_open_org(p_account) then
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

-- The requester reads its own requests only while the gate of the vault's org admits it (body of 00015).
drop policy app_rw_read on app.access_requests;
create policy app_rw_read on app.access_requests for select to app_rw
  using (app.may('vault.read') and expires_at + interval '1 day' > now()
         and ((requester_id = app.current_account_id() and not app.vault_idp_gated(vault_id))
              or app.access_admin(vault_id)));

grant execute on function
  app.put_idp_login(uuid, text, text, integer, text, bytea, timestamptz), app.vault_idp_gated(uuid)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
