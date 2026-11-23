-- Former co-members read a prefix of each other's account log (spec/05 SH-2a, OI-59; phase 2).
--
-- A vault log names every account it ever granted (VL-3 resolves the grantee's account log to validate the grant,
-- even after a revoke), an org log every account it ever added. Two accounts that stopped sharing any vault and any
-- org could no longer read each other's log (SH-2), so a fresh device of a remaining member could not validate the
-- vault or org log any more (fail closed). Decision (OI-59, option A): former co-members keep reading each other's
-- account log, but only the prefix that existed at the moment they stopped sharing; nothing written later (devices,
-- rotations, recovery changes) reaches them. No new information flows, and the consent was given when they shared.
--
-- "Sharing" is the mirror relation of SH-2: a common vault (mirror membership, any role) or a common org in which
-- both are admitted (role other than invited). When a vault membership is deleted, or an admitted org membership is
-- deleted or turned into an invitation, every remaining peer of that vault or org with which the account now shares
-- nothing is recorded in app.former_peers in both directions, each with the other's account-log length (the number
-- of entries) as the cut-off; a cut-off only grows (they may share and stop sharing again). Race-free:
--   * one transaction-scoped advisory lock ("sharing-ends") serialises the end-of-sharing checks, so of two
--     concurrent removals that together end the sharing, the second sees the first (read committed: each statement
--     after the lock takes a new snapshot) and records the pair;
--   * appends to an account log take the advisory lock "account-log:<id>" (a new trigger), and the recording takes
--     it for both accounts before it counts their entries: an append in flight is either counted or waits until the
--     sharing has ended, so no entry a co-member could read while still sharing lies beyond its cut-off.
-- Sharing again restores the normal rules (the full log; the row stays and only matters once they stop again). A
-- deleted account is governed by AD-5 alone: its rows go when deleted_at is set. Memberships that ended before this
-- migration have no recorded cut-off (the server never kept log lengths at removal) and stay unreadable.
--
-- The runtime role neither reads nor writes app.former_peers; the log policy reads it through
-- app.former_peer_upto. GetPeerAccountLog tells the caller that it reads a prefix (independent of whether the
-- account's log continued).

-- +goose Up
create table app.former_peers (
  reader_account uuid        not null references app.accounts,
  account_id     uuid        not null references app.accounts,
  upto           bigint      not null check (upto >= 0),
  ended_at       timestamptz not null default now(),
  primary key (reader_account, account_id),
  constraint former_peers_other check (reader_account <> account_id)
);
create index former_peers_account_idx on app.former_peers (account_id);

-- Appends to an account log are serialised with the recording of cut-offs (app.end_sharing).
-- +goose StatementBegin
create function app.lock_account_log() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('account-log:' || new.log_id::text, 0));
  return new;
end
$$;
-- +goose StatementEnd

-- The number of entries of an account log. Called only from app.end_sharing.
-- +goose StatementBegin
create function app.account_log_length(p_account uuid) returns bigint
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(max(e.seq) + 1, 0) from app.log_entries e where e.log_kind = 'account' and e.log_id = p_account
$$;
-- +goose StatementEnd

-- Whether two accounts share a vault (mirror membership, any role) or are both admitted members of an org (SH-2).
-- +goose StatementBegin
create function app.shares_any(p_a uuid, p_b uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.vault_members a join app.vault_members b on b.vault_id = a.vault_id
                  where a.account_id = p_a and b.account_id = p_b)
      or app.shares_org(p_a, p_b)
$$;
-- +goose StatementEnd

-- Records that two accounts stopped sharing, if they did: each keeps reading the other's account log up to its
-- current length (SH-2a). Runs inside the membership triggers, as the owner role (memberships change only through
-- definer functions and symbolon-admin).
-- +goose StatementBegin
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
-- +goose StatementEnd

-- A vault membership ended: check every remaining member of the vault.
-- +goose StatementBegin
create function app.vault_member_left() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_peer uuid;
begin
  for v_peer in select m.account_id from app.vault_members m
                 where m.vault_id = old.vault_id and m.account_id <> old.account_id order by m.account_id loop
    perform app.end_sharing(old.account_id, v_peer);
  end loop;
  return null;
end
$$;
-- +goose StatementEnd

-- An admitted org membership ended (deleted, or turned into an invitation): check every remaining admitted member.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- A deleted account is governed by AD-5 alone: its cut-offs go, as reader and as account.
-- +goose StatementBegin
create function app.forget_former_peers() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.former_peers where reader_account = new.id or account_id = new.id;
  return null;
end
$$;
-- +goose StatementEnd

-- The prefix of another account's log that the caller reads as a former co-member (null: none). Definer: the log
-- policy calls it for the runtime role, which cannot read app.former_peers.
-- +goose StatementBegin
create function app.former_peer_upto(p_account uuid) returns bigint
language sql stable security definer set search_path = app, pg_temp
as $$
  select f.upto from app.former_peers f where f.reader_account = app.current_account_id() and f.account_id = p_account
$$;
-- +goose StatementEnd

create trigger log_entries_account_lock before insert on app.log_entries
  for each row when (new.log_kind = 'account') execute function app.lock_account_log();
create trigger vault_members_left after delete on app.vault_members
  for each row execute function app.vault_member_left();
create trigger org_members_left after delete on app.org_members
  for each row when (old.role <> 'invited') execute function app.org_member_left();
create trigger org_members_invited after update of role on app.org_members
  for each row when (old.role <> 'invited' and new.role = 'invited') execute function app.org_member_left();
create trigger accounts_forget_former_peers after update of deleted_at on app.accounts
  for each row when (old.deleted_at is null and new.deleted_at is not null)
  execute function app.forget_former_peers();
create trigger former_peers_audit after insert or update or delete on app.former_peers
  for each row execute function app.audit('reader_account', 'account_id');

alter table app.former_peers enable row level security;
alter table app.former_peers force  row level security;
create policy owner_all on app.former_peers to app_owner using (true) with check (true);

-- Former co-members read the prefix (an additional permissive policy: the rules of app_rw_read stay as they are).
create policy app_rw_read_former on app.log_entries for select to app_rw
  using (log_kind = 'account' and seq < app.former_peer_upto(log_id) and app.may('account.read'));

grant execute on function app.former_peer_upto(uuid) to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
