-- Vault log and head chain are checked in one step (spec/04 SY-10, OI-308), and changes of the access mirror name the
-- log position their role comes from (spec/05 RV-9, OI-337).
--
-- An entry that ends a right names the last head of the vault (03 §5.1), and a head names its position in the log. If
-- the two cross, clients that saw the head first and clients that saw the entry first would disagree for good. The
-- server therefore stores both values as the client states them, next to the opaque objects, and compares them:
--   * an entry that names a head is stored only while the chain ends exactly at that head (-1: only while it is empty);
--   * a head for position p with number n is stored only if for every stored entry at q that names head s:
--     q > p => n <= s, and n = s => the same hash; q <= p => n > s.
-- All entries that name a head are compared, not only the two around p: after a backup that lost heads the end of the
-- chain, and with it s, can be lower than in an older entry. There is one such entry per change that ends a right.
--
-- Both triggers take one lock per vault ("vault-chain:<id>") and read after they hold it: in a volatile function under
-- read committed every statement sees what was committed when it starts, so the second of two concurrent writers sees
-- the first. The account row comes first, as in the erasure and in app.put_item_blob: the foreign key of the author would
-- take it after the lock, while the erasure holds it and waits for the vault's rows. No transaction takes the lock of
-- the chains together with the one of the memberships or the rows of the quotas (00039).
--
-- A refusal is 23505, like a position that is taken: an ordinary lost race. The client syncs and tries again.
-- Rows from before this migration have no values: a head without a position, an entry that names nothing. A head
-- without a position (from a client of before) is refused once the vault has an entry that names a head.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

alter table app.vault_heads add column log_seq bigint;
alter table app.vault_heads add constraint vault_heads_log_seq check (log_seq >= 0) not valid;
comment on column app.vault_heads.log_seq is 'position in the vault log that the head names, as stated by the client; null: not stated (before 00041 or by an older client)';

alter table app.log_entries add column bound_seq bigint;
alter table app.log_entries add column bound_hash bytea;
-- NOT VALID saves the scan under the lock; the new columns are null in every existing row, which the check allows.
alter table app.log_entries add constraint log_entries_bound check (
  (bound_seq is null and bound_hash is null)
  or (log_kind = 'vault' and bound_seq = -1 and bound_hash is null)
  or (log_kind = 'vault' and bound_seq >= 0 and bound_hash is not null and octet_length(bound_hash) = 32)) not valid;
comment on column app.log_entries.bound_seq is 'number of the head that a vault-log entry names, as stated by the client; -1: the empty chain, null: none';

-- The server is stopped during a migration, and the index starts empty.
-- squawk-ignore require-concurrent-index-creation
create index log_entries_bound_idx on app.log_entries (log_id, seq) where bound_seq is not null;

-- The position in the vault log of the last accepted change of an account's role in the access mirror (OI-337), also for
-- accounts that were removed: a late call that carries a role from an older log must not bring it back. The rows go with
-- the vault and when the account is deleted (AD-3).
create table app.vault_role_positions (
  vault_id   uuid   not null references app.vaults on delete cascade,
  account_id uuid   not null references app.accounts,
  log_seq    bigint not null check (log_seq >= 0),
  primary key (vault_id, account_id)
);
create index vault_role_positions_account_idx on app.vault_role_positions (account_id);

-- Serialises the two chains of a vault for the rest of the transaction. Called only from the triggers below.
-- +goose StatementBegin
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
-- +goose StatementEnd

-- Continuity of signed logs (body of 00001), and for a vault-log entry that names a head: the chain ends there (SY-10).
-- +goose StatementBegin
create or replace function app.check_log_chain() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_seq  bigint;
  v_hash bytea;
begin
  if app.can_write_log(new.log_kind, new.log_id) is not true then -- null for a stranger, whom 00001 let pass here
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
-- +goose StatementEnd

-- Continuity of the head chain (body of 00001), and the head against the entries that name one (SY-10).
-- +goose StatementBegin
create or replace function app.check_head_chain() returns trigger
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
  if new.log_seq is null then
    if app.vault_has_bound_entry(new.vault_id) then
      raise exception using errcode = '23505', message = 'the head states no log position';
    end if;
    return new;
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
-- +goose StatementEnd

-- Whether a vault log holds an entry that names a head. Called only from definer functions.
-- +goose StatementBegin
create function app.vault_has_bound_entry(p_vault uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select exists (select 1 from app.log_entries e
                  where e.log_kind = 'vault' and e.log_id = p_vault and e.bound_seq is not null)
$$;
-- +goose StatementEnd

-- Sets an account's server-side role in a vault the caller administers (body of 00027). p_log_seq is the position in
-- the vault log that the role comes from: 23505 when it lies beyond the last stored entry or before the position of the
-- account's last accepted change. Null comes from a client of before: accepted while no entry of the vault names a head
-- (after that such a client cannot read the log any more) and counted as the last stored position, so that it holds
-- against every older call that states one.
-- The account row is locked before the memberships, as in the erasure. The caller must be an admin before the wait for
-- the lock (a stranger must not take it) and after it: the call before may have removed it.
-- The old function goes: a second one beside it would be a way around the check.
-- squawk-ignore ban-drop-function
drop function app.set_vault_member(uuid, uuid, text);
-- +goose StatementBegin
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
  if p_log_seq is null then
    if app.vault_has_bound_entry(p_vault) then
      raise exception using errcode = '23505', message = 'the change states no log position';
    end if;
  elsif p_log_seq > coalesce(v_last, -1) then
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
  select p_vault, a.id, coalesce(p_log_seq, v_last, 0) from app.accounts a
   where a.id = p_account and a.deleted_at is null
  on conflict (vault_id, account_id) do update set log_seq = excluded.log_seq where r.log_seq <> excluded.log_seq;
end
$$;
-- +goose StatementEnd

-- A deleted account is governed by AD-5 alone: its cut-offs (body of 00012) and its positions in the mirror go. It
-- cannot become a member again, so no late call can bring a role back.
-- +goose StatementBegin
create or replace function app.forget_former_peers() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.former_peers where reader_account = new.id or account_id = new.id;
  delete from app.former_vault_members where account_id = new.id;
  delete from app.vault_role_positions where account_id = new.id;
  return null;
end
$$;
-- +goose StatementEnd

create trigger vault_role_positions_audit after insert or update or delete on app.vault_role_positions
  for each row execute function app.audit('vault_id', 'account_id');

alter table app.vault_role_positions enable row level security;
alter table app.vault_role_positions force  row level security;
create policy owner_all on app.vault_role_positions to app_owner using (true) with check (true);

grant execute on function app.set_vault_member(uuid, uuid, text, bigint) to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
