-- The members of a vault read the account log of a former member up to the end of its membership (spec/05 SH-2b,
-- OI-80; phase 2).
--
-- SH-2a (migration 00011) lets former co-members keep a prefix of each other's account log. An account that joins a
-- vault after a grantee left it never shared with the grantee, so it read nothing of the grantee's log and a fresh
-- device of it could not validate the vault log, whose grant names the grantee (VL-3, fail closed). Decision (OI-80,
-- option 1, "vault history"): every current member of a vault (any role) reads a former member's account log up to
-- the length it had when that account's membership of the vault ended. The vault log names the account anyway, and
-- the account consented to the vault's members by being one.
--
-- When a vault membership is deleted while other members remain, app.vault_member_left records the account's log
-- length in app.former_vault_members (a cut-off only grows: it may become a member and leave again). Race-free, with
-- the locks of SH-2a in the same order: the end-of-sharing lock ("sharing-ends") and then the account log's lock
-- ("account-log:<id>", taken by every append since 00011), so an append in flight is either counted or waits until
-- the membership has ended. The rows go with their vault and, for a deleted account, when deleted_at is set (AD-5
-- alone decides then; its readers are a superset). Memberships that ended before this migration have no cut-off: the
-- server kept no log lengths at removal, and created_at and the audit trail hold transaction start times that do not
-- order an append against a concurrent removal, so a backfill could not be exact.
--
-- The readable prefix is the larger of the SH-2a cut-off and the SH-2b cut-offs of every vault the caller is a member
-- of: app.former_peer_upto returns that maximum, so the log policy (app_rw_read_former) and GetPeerAccountLog's
-- truncated flag stay as they are. The runtime role neither reads nor writes app.former_vault_members.

-- +goose Up
create table app.former_vault_members (
  vault_id   uuid        not null references app.vaults on delete cascade,
  account_id uuid        not null references app.accounts,
  upto       bigint      not null check (upto >= 0),
  ended_at   timestamptz not null default now(),
  primary key (vault_id, account_id)
);
create index former_vault_members_account_idx on app.former_vault_members (account_id);

-- A vault membership ended: record the vault cut-off (SH-2b) if other members remain, then check every remaining
-- member for the end of the sharing (SH-2a, as in 00011).
-- +goose StatementBegin
create or replace function app.vault_member_left() returns trigger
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
-- +goose StatementEnd

-- A deleted account is governed by AD-5 alone: its cut-offs go, pairwise and per vault.
-- +goose StatementBegin
create or replace function app.forget_former_peers() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.former_peers where reader_account = new.id or account_id = new.id;
  delete from app.former_vault_members where account_id = new.id;
  return null;
end
$$;
-- +goose StatementEnd

-- The prefix of another account's log that the caller reads as a former co-member (SH-2a) or as a member of a vault
-- the account has left (SH-2b): the largest applicable cut-off (null: none). Definer: the log policy calls it for the
-- runtime role, which cannot read either table.
-- +goose StatementBegin
create or replace function app.former_peer_upto(p_account uuid) returns bigint
language sql stable security definer set search_path = app, pg_temp
as $$
  select max(u.upto) from (
    select f.upto from app.former_peers f
     where f.reader_account = app.current_account_id() and f.account_id = p_account
    union all
    select h.upto from app.former_vault_members h join app.vault_members m on m.vault_id = h.vault_id
     where h.account_id = p_account and m.account_id = app.current_account_id()) u
$$;
-- +goose StatementEnd

create trigger former_vault_members_audit after insert or update or delete on app.former_vault_members
  for each row execute function app.audit('vault_id', 'account_id');

alter table app.former_vault_members enable row level security;
alter table app.former_vault_members force  row level security;
create policy owner_all on app.former_vault_members to app_owner using (true) with check (true);

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
