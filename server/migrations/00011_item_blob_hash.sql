-- Item blobs by content (spec/04 SY-6, SY-7; OI-77).
--
-- A writer that lost the head race (SY-3) after its blob was stored left that blob at (vault, item, rev), and the
-- primary key refused every later blob of the same revision: the item could no longer be written by anyone. Blobs
-- are now keyed by (vault, item, rev, blob_hash) with blob_hash = SHA-256 of the stored bytes (the client's
-- blob_hash, 04 §1), computed by the database, so no caller can name a hash for bytes it did not send. Several blobs
-- may share (item, rev); none is ever changed or replaced (app_rw has no update right, and the hash is generated).
-- rev n still needs a blob at rev n - 1 (app.check_item_rev, any of them). Readers fetch by the full triple from a
-- head or from prev (GetItemBlobs names the hash), so a blob that no head references is never served to an honest
-- client. Blobs that no head references stay until the item is purged (app.purge_item deletes every blob below the
-- tombstone's revision); collecting them earlier is OI-79.
--
-- Locks: the table is rewritten under an ACCESS EXCLUSIVE lock (generated column, new primary key). symbolon-admin
-- migrate runs before a deploy, while no server serves requests (store.Migrate), and item_blobs holds one row per
-- item revision, so the non-concurrent steps below block nothing.

-- +goose Up
-- squawk-ignore adding-field-with-default
alter table app.item_blobs add column blob_hash bytea generated always as (sha256(blob)) stored;

-- squawk-ignore require-concurrent-index-creation
create unique index item_blobs_content_idx on app.item_blobs (vault_id, item_id, rev, blob_hash);
alter table app.item_blobs drop constraint item_blobs_pkey;
alter table app.item_blobs add constraint item_blobs_pkey primary key using index item_blobs_content_idx;

comment on column app.item_blobs.blob_hash is 'SHA-256 of blob, generated: part of the key, so race losers do not block a revision (spec/04 SY-6)';

-- Item blobs for vault members (vault.read) and for machines granted the vault (machine.read), audited per blob.
-- Each request names item, revision and blob hash; only the blob with that hash is returned.
drop function app.fetch_item_blobs(uuid, uuid[], bigint[]);

-- +goose StatementBegin
create function app.fetch_item_blobs(p_vault uuid, p_items uuid[], p_revs bigint[], p_hashes bytea[])
returns table (item_id uuid, rev bigint, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_member boolean := app.vault_role(p_vault) is not null and app.may('vault.read');
  v_machine boolean := app.machine_vault(p_vault) and app.may('machine.read');
begin
  if not (v_member or v_machine) then
    return;
  end if;
  return query
    with hit as (
      select b.item_id, b.rev, b.blob from app.item_blobs b
        join unnest(p_items, p_revs, p_hashes) as r (r_item, r_rev, r_hash)
          on b.item_id = r.r_item and b.rev = r.r_rev and b.blob_hash = r.r_hash
       where b.vault_id = p_vault),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select app.current_account_id(), 'item_blobs', 'FETCH',
             jsonb_build_object('vault_id', p_vault, 'item_id', h.item_id, 'rev', h.rev),
             case when v_machine and not v_member then jsonb_build_object('machine', app.current_machine()) end
        from hit h)
    select h.item_id, h.rev, h.blob from hit h order by h.item_id, h.rev;
end
$$;
-- +goose StatementEnd

grant execute on function app.fetch_item_blobs(uuid, uuid[], bigint[], bytea[]) to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
