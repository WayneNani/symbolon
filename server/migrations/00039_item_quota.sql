-- Storage quota for item revisions (spec/04 IQ-1, IQ-2).
--
-- Attachments count against a quota since 00008; the item blobs of a vault did not, so one account could fill the disk
-- of the instance. Every stored revision now counts against its vault and its author, with its length and 1 KiB for the
-- rows around it (index, audit), so that tiny blobs are not free. Two counter tables hold the sums: a trigger adds
-- what an insert stores and takes off what a purge or an erasure deletes, so no write sums up a vault.
--
-- app.put_item_blob is the only way to store a revision now (app_rw loses its insert right): it takes the two counter
-- rows, vault before account, compares them with the limits of the server's configuration and stores the blob. Writes to
-- one vault, or by one account, thus wait for each other for the length of one insert.
--
-- Blobs of at most 1 KiB may use a reserve of 1/16 above each limit: deleting an item writes a small revision first
-- (04 TR-4), and a full vault must stay cleanable. Existing vaults above a limit keep their data and take no new
-- revision beyond it until something is purged or the operator raises the limit.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

create table app.item_usage_vaults (
  vault_id uuid   primary key references app.vaults on delete cascade,
  bytes    bigint not null check (bytes >= 0)
);
create table app.item_usage_accounts (
  account_id uuid   primary key references app.accounts,
  bytes      bigint not null check (bytes >= 0)
);

-- What a blob of p_length bytes counts.
-- +goose StatementBegin
create function app.item_charge(p_length integer) returns bigint
language sql immutable set search_path = app, pg_temp
as $$ select p_length::bigint + 1024 $$;
-- +goose StatementEnd

-- Keeps the counters. Locks the vaults' rows before the accounts' rows and each kind by id, like app.put_item_blob.
-- +goose StatementBegin
create function app.count_item_blobs() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if tg_op = 'INSERT' then
    insert into app.item_usage_vaults as u (vault_id, bytes)
    select c.vault_id, sum(app.item_charge(octet_length(c.blob))) from changed c group by c.vault_id order by c.vault_id
    on conflict (vault_id) do update set bytes = u.bytes + excluded.bytes;
    insert into app.item_usage_accounts as u (account_id, bytes)
    select c.author_account, sum(app.item_charge(octet_length(c.blob))) from changed c
     group by c.author_account order by c.author_account
    on conflict (account_id) do update set bytes = u.bytes + excluded.bytes;
    return null;
  end if;
  perform 1 from app.item_usage_vaults u where u.vault_id in (select c.vault_id from changed c)
    order by u.vault_id for update;
  update app.item_usage_vaults u set bytes = greatest(u.bytes - d.bytes, 0)
    from (select c.vault_id, sum(app.item_charge(octet_length(c.blob))) as bytes from changed c group by c.vault_id) d
   where u.vault_id = d.vault_id;
  perform 1 from app.item_usage_accounts u where u.account_id in (select c.author_account from changed c)
    order by u.account_id for update;
  update app.item_usage_accounts u set bytes = greatest(u.bytes - d.bytes, 0)
    from (select c.author_account, sum(app.item_charge(octet_length(c.blob))) as bytes
            from changed c group by c.author_account) d
   where u.account_id = d.author_account;
  return null;
end
$$;
-- +goose StatementEnd

-- The triggers come before the first count: creating them locks out writers until the end of the transaction.
create trigger item_blobs_count_insert after insert on app.item_blobs
  referencing new table as changed for each statement execute function app.count_item_blobs();
create trigger item_blobs_count_delete after delete on app.item_blobs
  referencing old table as changed for each statement execute function app.count_item_blobs();

insert into app.item_usage_vaults (vault_id, bytes)
select b.vault_id, sum(app.item_charge(octet_length(b.blob))) from app.item_blobs b group by b.vault_id;
insert into app.item_usage_accounts (account_id, bytes)
select b.author_account, sum(app.item_charge(octet_length(b.blob))) from app.item_blobs b group by b.author_account;

-- Stores one revision of an item as the current account (04 SY-6, IQ-1). Errors: 42501 no write access; 23505 these bytes
-- are stored already (also when the quota is full: a repeated upload has succeeded); SY001 the revision does not continue the
-- item; SY013 the vault's and SY014 the account's quota is full. The account row is locked first, as the erasure does.
-- +goose StatementBegin
create function app.put_item_blob(p_vault uuid, p_item uuid, p_rev bigint, p_blob bytea, p_vault_quota bigint,
                                  p_account_quota bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_charge bigint := app.item_charge(octet_length(p_blob));
  v_reserve integer := case when octet_length(p_blob) <= 1024 then 16 end;
  v_vault bigint;
  v_account bigint;
begin
  if v_me is null or app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform 1 from app.accounts a where a.id = v_me and a.deleted_at is null for key share;
  if not found then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  if exists (select 1 from app.item_blobs b
              where b.vault_id = p_vault and b.item_id = p_item and b.rev = p_rev and b.blob_hash = sha256(p_blob)) then
    raise exception using errcode = '23505', message = 'revision already stored';
  end if;
  insert into app.item_usage_vaults (vault_id, bytes) values (p_vault, 0) on conflict do nothing;
  select u.bytes into v_vault from app.item_usage_vaults u where u.vault_id = p_vault for update;
  insert into app.item_usage_accounts (account_id, bytes) values (v_me, 0) on conflict do nothing;
  select u.bytes into v_account from app.item_usage_accounts u where u.account_id = v_me for update;
  if v_vault + v_charge - coalesce(p_vault_quota / v_reserve, 0) > p_vault_quota then
    raise exception using errcode = 'SY013', message = 'item quota of the vault exceeded';
  end if;
  if v_account + v_charge - coalesce(p_account_quota / v_reserve, 0) > p_account_quota then
    raise exception using errcode = 'SY014', message = 'item quota of the account exceeded';
  end if;
  insert into app.item_blobs (vault_id, item_id, rev, blob, author_account) values (p_vault, p_item, p_rev, p_blob, v_me);
end
$$;
-- +goose StatementEnd

revoke insert on app.item_blobs from app_rw;
revoke insert (vault_id, item_id, rev, blob, author_account) on app.item_blobs from app_rw;
drop policy app_rw_insert on app.item_blobs;

alter table app.item_usage_vaults   enable row level security;
alter table app.item_usage_vaults   force  row level security;
alter table app.item_usage_accounts enable row level security;
alter table app.item_usage_accounts force  row level security;
create policy owner_all on app.item_usage_vaults   to app_owner using (true) with check (true);
create policy owner_all on app.item_usage_accounts to app_owner using (true) with check (true);

grant execute on function app.put_item_blob(uuid, uuid, bigint, bytea, bigint, bigint) to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
