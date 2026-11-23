-- Org roles beyond member and the privacy of account logs between org members (spec/05 §8.1 SH-1, SH-2; OI-43,
-- OI-44).
--
-- Two new server-side org roles mirror the org log:
--   invited  an account that redeemed an invitation but is not a member in the org log yet. It reads only the org
--            log's genesis (to check the OrgRef it pinned and learn the owner) and the owner's account log; it is
--            not linked to the other members: they cannot read its account log (except the org's owners and
--            admins, who compare its safety number before they admit it), it cannot read theirs, and no vault admin
--            can add it to a vault. A leaked invitation therefore no longer reveals the member list or the members'
--            account logs. The admitting client moves it to "member" after appending add-member.
--   manager  a member that manages a group (OL-3): it may append to the org log (a set-group with unchanged
--            managers), but not change the mirror or create invitations.
-- Between admitted members nothing changes: any admitted member may share a vault with any other (consent through
-- the org), and sharing needs the recipient's account log, so narrowing the reads further would not hide it.

-- +goose Up
alter table app.org_members drop constraint org_members_role_check;
alter table app.org_members add constraint org_members_role_check
  check (role in ('owner', 'admin', 'manager', 'member', 'invited')) not valid;

-- Whether two accounts are both admitted members of some org. Called only from definer functions.
-- +goose StatementBegin
create or replace function app.shares_org(p_a uuid, p_b uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.org_members a join app.org_members b on b.org_id = a.org_id
                  where a.account_id = p_a and b.account_id = p_b
                    and a.role <> 'invited' and b.role <> 'invited')
$$;
-- +goose StatementEnd

-- Whether the current account may read the log of another account: co-member of a vault, both admitted to an org,
-- an owner or admin of an org to which the other account is invited, or the other account authored log entries or
-- heads in one of the caller's vaults or orgs (in an org the caller is only invited to: its genesis).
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
                    where m.account_id = me.id and h.author_account = p_account)))
$$;
-- +goose StatementEnd

-- Org logs are written by the server-side owners, admins and group managers of the org (vault.write).
-- +goose StatementBegin
create or replace function app.can_write_log(p_kind text, p_log uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select (p_kind = 'account' and p_log = app.current_account_id() and app.may('account.write'))
      or (p_kind = 'vault' and app.vault_role(p_log) = 'admin' and app.may('vault.write'))
      or (p_kind = 'org' and app.org_role(p_log) in ('owner', 'admin', 'manager') and app.may('vault.write'))
$$;
-- +goose StatementEnd

-- Redeems an open invitation once: the caller becomes an invited account of the org (an admin admits it with
-- add-member and moves it to "member"). A wrong or used secret, or an expired invitation, is "no such invitation".
-- +goose StatementBegin
create or replace function app.redeem_org_invite(p_org uuid, p_hash bytea) returns void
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
-- +goose StatementEnd

-- An invited account reads only the genesis of the org log and only its own row of the members.
drop policy app_rw_read on app.log_entries;
create policy app_rw_read on app.log_entries for select to app_rw
  using ((log_kind = 'account' and log_id = app.current_account_id() and app.may('account.read'))
         or (log_kind = 'account' and log_id = app.recovery_account())
         or (log_kind = 'vault' and app.vault_role(log_id) is not null and app.may('vault.read'))
         or (log_kind = 'account' and log_id = app.machine_account() and app.may('machine.read'))
         or (log_kind = 'vault' and app.machine_vault(log_id) and app.may('machine.read'))
         or (log_kind = 'account' and app.may('account.read') and app.may_read_account(log_id))
         or (log_kind = 'org' and app.org_role(log_id) in ('owner', 'admin', 'manager', 'member')
             and app.may('vault.read'))
         or (log_kind = 'org' and app.org_role(log_id) = 'invited' and seq = 0 and app.may('vault.read')));

drop policy app_rw_read on app.org_members;
create policy app_rw_read on app.org_members for select to app_rw
  using (account_id = app.current_account_id()
         or app.org_role(org_id) in ('owner', 'admin', 'manager', 'member'));

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
