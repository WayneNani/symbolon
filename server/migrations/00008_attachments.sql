-- Attachments and purge (spec/04 §4.1 AT-6…AT-9, §5 TR-5; AP 2.6).
--
-- An attachment is a list of chunk ciphertexts the server cannot read. Every chunk is 2^k + 72 bytes (12 <= k <= 20:
-- the padded classes of AT-2 plus the CAEAD overhead), so the server learns only padded totals. Index 0 creates the
-- attachment for its uploader, index n needs index n - 1, one write per index, at most 4096 chunks; only the uploader
-- adds chunks, only until the commit, which requires every chunk but the last to be full. Uncommitted attachments
-- are deleted after 24 hours. Each chunk counts against a vault quota and the uploader's account quota, both passed
-- by the server from its configuration. Readers fetch chunks of committed attachments only, one audit row per chunk.
--
-- PurgeItem (TR-5) deletes the revisions of an item below a revision that must be the newest, and the attachments
-- uploaded for the item, in one transaction. The server cannot check that the newest revision is a tombstone.
--
-- app.can_write_vault() is NULL for a caller without a role in the vault, so every check below is written as
-- "is not true" (a plain "not" would let NULL through).
--
-- Chunks live in Postgres (AT-9): RLS + FORCE, role checks and the audit trigger as for item blobs, no file paths,
-- deletion in the purge transaction, one backup path. app_rw has no grants on either table; the definer functions
-- below are the only way in.

-- +goose Up
create table app.attachments (
  vault_id       uuid    not null references app.vaults,
  id             uuid    not null,
  -- The item the uploader named: a hint for the purge (TR-5), unchecked.
  item_id        uuid    not null,
  author_account uuid    not null references app.accounts,
  chunks         integer not null default 0 check (chunks between 0 and 4096),
  size           bigint  not null default 0 check (size between 0 and 4295262208), -- at most 4096 full chunks
  created_at     timestamptz not null default now(),
  committed_at   timestamptz,
  primary key (vault_id, id),
  constraint attachments_committed check (committed_at is null or chunks >= 1)
);
create index attachments_item_idx on app.attachments (vault_id, item_id);
create index attachments_author_idx on app.attachments (author_account);
create index attachments_open_idx on app.attachments (created_at) where committed_at is null;

create table app.attachment_chunks (
  vault_id      uuid    not null,
  attachment_id uuid    not null,
  idx           integer not null check (idx between 0 and 4095),
  chunk         bytea   not null check (octet_length(chunk) in (4168, 8264, 16456, 32840, 65608, 131144, 262216,
                                                                524360, 1048648)),
  primary key (vault_id, attachment_id, idx),
  foreign key (vault_id, attachment_id) references app.attachments on delete cascade
);
comment on column app.attachment_chunks.chunk is 'sensitive: ciphertext, read only through app.fetch_attachment_chunk (audited per chunk)';

-- Deletes at most 100 attachments that were not committed within 24 hours (AT-7). Called by every chunk upload.
-- +goose StatementBegin
create function app.purge_attachments() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.attachments
   where (vault_id, id) in (select a.vault_id, a.id from app.attachments a
                             where a.committed_at is null and a.created_at < now() - interval '24 hours'
                             order by a.created_at limit 100);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;
-- +goose StatementEnd

-- Stores chunk p_idx of attachment p_att (AT-7, AT-8). Errors: 42501 no write right or not the uploader; 23505
-- index already written or attachment exists; SY001 index does not continue the upload or attachment missing;
-- SY002 committed attachment or another item; SY010 quota exceeded.
-- +goose StatementBegin
create function app.put_attachment_chunk(p_vault uuid, p_item uuid, p_att uuid, p_idx integer, p_chunk bytea,
                                         p_vault_quota bigint, p_account_quota bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  r app.attachments%rowtype;
  v_len bigint := octet_length(p_chunk);
begin
  if v_me is null or app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform app.purge_attachments();
  -- Vault first, then account: every upload takes the locks in this order.
  perform pg_advisory_xact_lock(hashtextextended('attachments-vault:' || p_vault::text, 0));
  perform pg_advisory_xact_lock(hashtextextended('attachments-account:' || v_me::text, 0));
  if p_idx = 0 then
    insert into app.attachments (vault_id, id, item_id, author_account) values (p_vault, p_att, p_item, v_me);
  end if;
  select * into r from app.attachments a where a.vault_id = p_vault and a.id = p_att for update;
  if not found then
    raise exception using errcode = 'SY001', message = 'no such upload';
  end if;
  if r.author_account <> v_me then
    raise exception using errcode = '42501', message = 'not the uploader';
  end if;
  if r.committed_at is not null or r.item_id <> p_item then
    raise exception using errcode = 'SY002', message = 'attachment is committed or belongs to another item';
  end if;
  if p_idx < r.chunks then
    raise exception using errcode = '23505', message = 'chunk already written';
  end if;
  if p_idx > r.chunks then
    raise exception using errcode = 'SY001', message = 'chunk does not continue the upload';
  end if;
  if (select coalesce(sum(a.size), 0) from app.attachments a where a.vault_id = p_vault) + v_len > p_vault_quota then
    raise exception using errcode = 'SY010', message = 'vault attachment quota exceeded';
  end if;
  if (select coalesce(sum(a.size), 0) from app.attachments a where a.author_account = v_me) + v_len > p_account_quota then
    raise exception using errcode = 'SY010', message = 'account attachment quota exceeded';
  end if;
  insert into app.attachment_chunks (vault_id, attachment_id, idx, chunk) values (p_vault, p_att, p_idx, p_chunk);
  update app.attachments a set chunks = a.chunks + 1, size = a.size + v_len
   where a.vault_id = p_vault and a.id = p_att;
end
$$;
-- +goose StatementEnd

-- Commits an upload of the current account (AT-7). Errors: SY005 no such upload of the caller; SY001 the upload has
-- another number of chunks; SY002 a chunk before the last is not full; 23505 committed with another count.
-- +goose StatementBegin
create function app.commit_attachment(p_vault uuid, p_att uuid, p_chunks integer) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.attachments%rowtype;
begin
  if app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  select * into r from app.attachments a
   where a.vault_id = p_vault and a.id = p_att and a.author_account = app.current_account_id() for update;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such upload';
  end if;
  if r.committed_at is not null then
    if r.chunks = p_chunks then
      return;
    end if;
    raise exception using errcode = '23505', message = 'committed with another chunk count';
  end if;
  if r.chunks <> p_chunks then
    raise exception using errcode = 'SY001', message = 'upload incomplete';
  end if;
  if exists (select 1 from app.attachment_chunks c
              where c.vault_id = p_vault and c.attachment_id = p_att and c.idx < p_chunks - 1
                and octet_length(c.chunk) <> 1048648) then
    raise exception using errcode = 'SY002', message = 'only the last chunk may be short';
  end if;
  update app.attachments a set committed_at = now() where a.vault_id = p_vault and a.id = p_att;
end
$$;
-- +goose StatementEnd

-- Chunk p_idx of a committed attachment of a vault the caller reads, with one audit row; no row if it does not
-- exist, is not committed or the caller has no access.
-- +goose StatementBegin
create function app.fetch_attachment_chunk(p_vault uuid, p_att uuid, p_idx integer)
returns table (chunk bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
begin
  if app.vault_role(p_vault) is null or app.may('vault.read') is not true then
    return;
  end if;
  return query
    with hit as (
      select c.chunk from app.attachment_chunks c
        join app.attachments a on a.vault_id = c.vault_id and a.id = c.attachment_id
       where c.vault_id = p_vault and c.attachment_id = p_att and c.idx = p_idx and a.committed_at is not null),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key)
      select app.current_account_id(), 'attachment_chunks', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'attachment_id', p_att, 'idx', p_idx)
        from hit h)
    select h.chunk from hit h;
end
$$;
-- +goose StatementEnd

-- Purge of an item (TR-5): p_rev must be the item's newest stored revision (>= 1). Deletes the revisions below it
-- and the attachments uploaded for the item. Errors: 42501 no write access; SY005 no such item; SY001 p_rev is not
-- the newest revision.
-- +goose StatementBegin
create function app.purge_item(p_vault uuid, p_item uuid, p_rev bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_newest bigint;
begin
  if app.can_write_vault(p_vault) is not true then
    raise exception using errcode = '42501', message = 'no write access to the vault';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('attachments-vault:' || p_vault::text, 0));
  select max(b.rev) into v_newest from app.item_blobs b where b.vault_id = p_vault and b.item_id = p_item;
  if v_newest is null then
    raise exception using errcode = 'SY005', message = 'no such item';
  end if;
  if p_rev < 1 or v_newest <> p_rev then
    raise exception using errcode = 'SY001', message = 'not the newest revision';
  end if;
  delete from app.item_blobs b where b.vault_id = p_vault and b.item_id = p_item and b.rev < p_rev;
  delete from app.attachments a where a.vault_id = p_vault and a.item_id = p_item;
end
$$;
-- +goose StatementEnd

create trigger attachments_audit after insert or update or delete on app.attachments
  for each row execute function app.audit('vault_id', 'id', 'item_id');
-- attachment_chunks has no row trigger: every chunk upload updates its attachment row (audited with the changed
-- columns), chunks are deleted only with their attachment (audited), and every read is audited by
-- app.fetch_attachment_chunk. A row trigger would convert each 1 MiB chunk to jsonb only to drop it.

alter table app.attachments       enable row level security;
alter table app.attachments       force  row level security;
alter table app.attachment_chunks enable row level security;
alter table app.attachment_chunks force  row level security;
create policy owner_all on app.attachments       to app_owner using (true) with check (true);
create policy owner_all on app.attachment_chunks to app_owner using (true) with check (true);

grant execute on function
  app.purge_attachments(), app.put_attachment_chunk(uuid, uuid, uuid, integer, bytea, bigint, bigint),
  app.commit_attachment(uuid, uuid, integer), app.fetch_attachment_chunk(uuid, uuid, integer),
  app.purge_item(uuid, uuid, bigint)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
