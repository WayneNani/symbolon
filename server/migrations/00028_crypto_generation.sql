-- Generation byte of the ciphertexts (spec/01 §1.1 GN-1): CAEAD and CAEAD-GCM start with g, one byte longer (overhead
-- 73 and 61 bytes). The lengths the server checks move by one byte:
--   attachment chunks 2^k + 73 (12 <= k <= 20; 00008, and the full chunk in app.commit_attachment),
--   share link blobs 61…65597 (00007), request link blobs 61…4157 (00017),
--   sealed addresses 317 bytes (share and request links, mail jobs; 00020).
-- Ciphertexts without the generation byte cannot be read by any client of this format, so there is nothing to
-- convert: a server with such data is set up anew (no users before 1.0). The new checks are NOT VALID, so existing
-- rows of the old format do not stop the migration; every insert and update is checked.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- Each check is replaced in this transaction by the one for the new length: the guarantee changes on purpose, it
-- does not go away.

-- squawk-ignore ban-drop-constraint
alter table app.attachment_chunks drop constraint attachment_chunks_chunk_check;
alter table app.attachment_chunks add constraint attachment_chunks_chunk_check
  check (octet_length(chunk) in (4169, 8265, 16457, 32841, 65609, 131145, 262217, 524361, 1048649)) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.share_links drop constraint share_links_blob_check;
alter table app.share_links add constraint share_links_blob_check
  check (octet_length(blob) between 61 and 65597) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.request_links drop constraint request_links_blob_check;
alter table app.request_links add constraint request_links_blob_check
  check (octet_length(blob) between 61 and 4157) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.share_links drop constraint share_links_mail_check;
alter table app.share_links add constraint share_links_mail_check check (octet_length(mail) = 317) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.request_links drop constraint request_links_mail_check;
alter table app.request_links add constraint request_links_mail_check check (octet_length(mail) = 317) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.mail_jobs drop constraint mail_jobs_sealed_check;
alter table app.mail_jobs add constraint mail_jobs_sealed_check check (octet_length(sealed) = 317) not valid;

-- Commits an upload of p_chunks chunks (as 00008, with the full chunk of 2^20 + 73 bytes).
-- +goose StatementBegin
create or replace function app.commit_attachment(p_vault uuid, p_att uuid, p_chunks integer) returns void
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
                and octet_length(c.chunk) <> 1048649) then
    raise exception using errcode = 'SY002', message = 'only the last chunk may be short';
  end if;
  update app.attachments a set committed_at = now() where a.vault_id = p_vault and a.id = p_att;
end
$$;
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
