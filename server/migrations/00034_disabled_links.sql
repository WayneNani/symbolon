-- Links of a disabled account (spec/08 SL-20, spec/18 RL-21; OI-307): while the operator keeps an account disabled
-- (00032, spec/05 SV-5), its share and request links are "gone" to everyone without a session.
--
-- Every public way to a link runs one of two checks on the locked row: app.share_access (open_share_link,
-- send_share_link_code) or app.request_access (open_request_link, submit_request_link, send_request_link_code). Both
-- now answer 'gone' for a disabled owner, before the access secret is compared: the same result as for an unknown,
-- revoked or expired link, and no view, submission, code or failed attempt is counted. Code mails that already wait
-- are not claimed (app.claim_mail). Nothing is deleted: enabling the account makes the links work again until their
-- own expiry, which keeps running, and waiting mails go out if their 10 minutes have not passed.
--
-- Concurrency: the calls lock the link row first and read app.accounts afterwards, in a new snapshot. Disabling locks
-- the account's open links after it set the mark (app.settle_links, trigger). So a call that found the account
-- enabled ends before the disable commits, and a call that comes later sees the mark: once `account disable` has
-- returned, nothing is served or stored any more. The order (account, then links) is that of the erasure, and the
-- public calls never lock the account, so the two cannot deadlock. A deleted account's links are gone already (AD-3);
-- its erasure does not run the trigger.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- The access check of SL-11, SL-12, SL-20 on the locked row r, shared by the open and the code request: 'gone' (also
-- while the owner's account is disabled), 'denied' (counted; at 10 the share locks) or 'ok'.
-- +goose StatementBegin
create or replace function app.share_access(r app.share_links, p_found boolean, p_access_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not p_found or r.blob is null or r.expires_at <= now() then
    return 'gone';
  end if;
  if not exists (select 1 from app.accounts a where a.id = r.owner_account and a.disabled_at is null) then
    return 'gone';
  end if;
  if sha256(p_access_hash) is distinct from sha256(r.verifier) then
    update app.share_links s
       set failed_attempts = s.failed_attempts + 1,
           blob = case when s.failed_attempts + 1 >= 10 then null else s.blob end,
           verifier = case when s.failed_attempts + 1 >= 10 then null else s.verifier end,
           mail = case when s.failed_attempts + 1 >= 10 then null else s.mail end,
           code_hash = case when s.failed_attempts + 1 >= 10 then null else s.code_hash end,
           ended_at = case when s.failed_attempts + 1 >= 10 then now() end
     where s.id = r.id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'share_links', 'DENIED', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
    return 'denied';
  end if;
  return 'ok';
end
$$;
-- +goose StatementEnd

-- The access check of RL-12, RL-21 on the locked row r, shared by open, submit and the code request (as
-- app.share_access).
-- +goose StatementBegin
create or replace function app.request_access(r app.request_links, p_found boolean, p_access_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not p_found or r.blob is null or r.expires_at <= now() then
    return 'gone';
  end if;
  if not exists (select 1 from app.accounts a where a.id = r.owner_account and a.disabled_at is null) then
    return 'gone';
  end if;
  if sha256(p_access_hash) is distinct from sha256(r.verifier) then
    update app.request_links q
       set failed_attempts = q.failed_attempts + 1,
           blob = case when q.failed_attempts + 1 >= 10 then null else q.blob end,
           verifier = case when q.failed_attempts + 1 >= 10 then null else q.verifier end,
           mail = case when q.failed_attempts + 1 >= 10 then null else q.mail end,
           code_hash = case when q.failed_attempts + 1 >= 10 then null else q.code_hash end,
           ended_at = case when q.failed_attempts + 1 >= 10 then now() end
     where q.id = r.id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'request_links', 'DENIED', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
    return 'denied';
  end if;
  return 'ok';
end
$$;
-- +goose StatementEnd

-- MC-10 with SL-20 and RL-21: claims at most 32 jobs (p_limit, clamped) that are neither claimed nor expired and
-- whose owner is not disabled, and returns them with their secrets. A claimed job is never handed out again.
-- +goose StatementBegin
create or replace function app.claim_mail(p_limit integer)
returns table (id bigint, kind bigint, link_id uuid, sealed bytea, mail_key bytea, code text,
               expires_at timestamptz)
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'mailer only';
  end if;
  perform app.purge_mail_jobs();
  return query
  with c as (
    select j.id from app.mail_jobs j
     where j.claimed_at is null and j.sealed is not null and j.expires_at > now()
       and exists (select 1 from app.accounts a where a.id = j.owner_account and a.disabled_at is null)
     order by j.id
     limit least(greatest(p_limit, 0), 32)
       for update skip locked
  )
  update app.mail_jobs j set claimed_at = now()
    from c where j.id = c.id
  returning j.id, j.kind, j.link_id, j.sealed, j.mail_key, j.code, j.expires_at;
end
$$;
-- +goose StatementEnd

-- Waits for the public calls that hold an open link of a newly disabled account (see above). Expired links are left
-- out: they are never served, and the purge locks them in its own order. symbolon-admin runs it as the owner.
-- +goose StatementBegin
create function app.settle_links() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform 1 from app.share_links l
   where l.owner_account = new.id and l.blob is not null and l.expires_at > now() order by l.id for update;
  perform 1 from app.request_links l
   where l.owner_account = new.id and l.blob is not null and l.expires_at > now() order by l.id for update;
  return null;
end
$$;
-- +goose StatementEnd

create trigger accounts_settle_links after update of disabled_at on app.accounts
  for each row when (new.disabled_at is not null and old.disabled_at is null and new.deleted_at is null)
  execute function app.settle_links();
revoke execute on function app.settle_links() from public;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
