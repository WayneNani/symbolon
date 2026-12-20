-- Email confirmation of share and request links (spec/18-request-links.md §10, MC-1…MC-16; OI-17; phase 3).
--
-- A link with email carries the sealed address E (316 bytes, CAEAD-GCM under K_mail, a key from the link). The API
-- server never opens it. A code request brings K_mail; the server then stores the hash of a fresh 6-digit code with
-- the link and queues one job (owner, kind, link, E, K_mail, code) for the separate mailer, which connects as its
-- own role app_mailer and can only claim jobs and report their outcome (app.claim_mail, app.mail_result). E, K_mail
-- and the code leave the queue row when the mailer reports or when the job expires (10 minutes); the row itself
-- stays 24 hours for the per-owner limit and is then deleted. No hash of an address is ever stored.
--
-- The gate is server-enforced only (MC-6, like expiry): an open or submission of a link with email needs the current
-- code; a wrong one is counted and the fifth locks the link. Limits against mail-bombing (MC-8, MC-12): one code per
-- link and 60 s, 10 per link, 20 per owner and 24 hours, 200 queued jobs in total.
--
-- The grants to app_mailer are given only when that role exists (the mailer is optional and off by default); an
-- operator who adds it later runs the two grants at the end of this file as app_owner (docs/betrieb.md).
--
-- Numbered 00020 (after 00019, the phase-3 export, whose app.export_account it extends); 00021 belongs to a parallel
-- branch.

-- +goose Up
alter table app.share_links
  add column mail          bytea check (octet_length(mail) = 316),
  add column email         boolean not null default false,
  add column code_hash     bytea check (octet_length(code_hash) = 32),
  add column code_issued   timestamptz,
  add column code_until    timestamptz,
  add column codes_sent    bigint not null default 0 check (codes_sent between 0 and 10),
  add column code_failures bigint not null default 0 check (code_failures between 0 and 5);
comment on column app.share_links.mail is 'sensitive: sealed address (MC-4), handed only to the mail queue';
comment on column app.share_links.code_hash is 'sensitive: H(LABEL("mail-code") || id || code), compared inside the open';

alter table app.request_links
  add column mail          bytea check (octet_length(mail) = 316),
  add column email         boolean not null default false,
  add column code_hash     bytea check (octet_length(code_hash) = 32),
  add column code_issued   timestamptz,
  add column code_until    timestamptz,
  add column codes_sent    bigint not null default 0 check (codes_sent between 0 and 10),
  add column code_failures bigint not null default 0 check (code_failures between 0 and 5);
comment on column app.request_links.mail is 'sensitive: sealed address (MC-4), handed only to the mail queue';
comment on column app.request_links.code_hash is 'sensitive: H(LABEL("mail-code") || id || code), compared inside open and submit';

create table app.mail_jobs (
  id            bigint      generated always as identity primary key,
  owner_account uuid        not null,
  kind          bigint      not null check (kind in (1, 2)),  -- 1 share link, 2 request link (MC-4)
  link_id       uuid        not null,
  -- 32-bit prefix of the link id for the audit trail (as share and request links).
  log_ref       text        generated always as (substr(link_id::text, 1, 8)) stored,
  sealed        bytea       check (octet_length(sealed) = 316),
  mail_key      bytea       check (octet_length(mail_key) = 32),
  code          text        check (code ~ '^[0-9]{6}$'),
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  claimed_at    timestamptz,
  done_at       timestamptz,
  outcome       text        check (outcome in ('sent', 'failed', 'limited', 'invalid', 'expired')),
  constraint mail_jobs_secrets check ((sealed is null) = (mail_key is null) and (sealed is null) = (code is null)),
  constraint mail_jobs_done check ((done_at is null) = (outcome is null) and (outcome is null) = (sealed is not null))
);
create index mail_jobs_owner_idx on app.mail_jobs (owner_account, created_at);
create index mail_jobs_pending_idx on app.mail_jobs (id) where claimed_at is null and sealed is not null;
create index mail_jobs_created_idx on app.mail_jobs (created_at);
comment on column app.mail_jobs.sealed is 'sensitive: sealed address, read only by app.claim_mail';
comment on column app.mail_jobs.mail_key is 'sensitive: address key K_mail, read only by app.claim_mail';
comment on column app.mail_jobs.code is 'sensitive: one-time code, read only by app.claim_mail';

-- Wipes the secrets of at most 100 jobs that expired unreported and deletes at most 100 rows older than 24 hours.
-- +goose StatementBegin
create function app.purge_mail_jobs() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expired integer;
  v_deleted integer;
begin
  update app.mail_jobs set sealed = null, mail_key = null, code = null, done_at = now(), outcome = 'expired'
   where id in (select j.id from app.mail_jobs j where j.sealed is not null and j.expires_at <= now()
                 order by j.id limit 100);
  get diagnostics v_expired = row_count;
  delete from app.mail_jobs
   where id in (select j.id from app.mail_jobs j where j.created_at < now() - interval '24 hours'
                 order by j.id limit 100);
  get diagnostics v_deleted = row_count;
  return v_expired + v_deleted;
end
$$;
-- +goose StatementEnd

-- Queues one code mail (MC-5) unless the owner sent 20 in the last 24 hours or 200 jobs wait (MC-12). Internal:
-- only the code requests below call it. Serialised by one advisory lock, so that the caps hold under concurrency.
-- +goose StatementBegin
create function app.queue_mail(p_owner uuid, p_kind bigint, p_link uuid, p_sealed bytea, p_mail_key bytea,
                               p_code text) returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('mail-queue', 0));
  if (select count(*) from app.mail_jobs
       where owner_account = p_owner and created_at > now() - interval '24 hours') >= 20 then
    return false;
  end if;
  if (select count(*) from app.mail_jobs
       where claimed_at is null and sealed is not null and expires_at > now()) >= 200 then
    return false;
  end if;
  insert into app.mail_jobs (owner_account, kind, link_id, sealed, mail_key, code, expires_at)
  values (p_owner, p_kind, p_link, p_sealed, p_mail_key, p_code, now() + interval '10 minutes');
  return true;
end
$$;
-- +goose StatementEnd

-- The code check of MC-6 on the values of a locked link row: 'none' (a link without email and no code given),
-- 'invalid' (a code for a link without email), 'nocode' (email, but no code given or no current code), 'wrong' or
-- 'match'. The hashes are compared as SHA-256 of both sides (as the verifiers).
-- +goose StatementBegin
create function app.mail_code_verdict(p_email boolean, p_stored bytea, p_until timestamptz, p_given bytea)
returns text
language plpgsql set search_path = app, pg_temp
as $$
begin
  if not p_email then
    return case when p_given is null then 'none' else 'invalid' end;
  end if;
  if p_given is null or p_stored is null or p_until <= now() then
    return 'nocode';
  end if;
  if sha256(p_given) is distinct from sha256(p_stored) then
    return 'wrong';
  end if;
  return 'match';
end
$$;
-- +goose StatementEnd

-- ---------------------------------------------------------------------------------------------------------------
-- Share links.

-- SL-13 with E and the code: expired shares also lose their sealed address and code.
-- +goose StatementBegin
create or replace function app.purge_share_links() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ended integer;
  v_deleted integer;
begin
  update app.share_links set blob = null, verifier = null, mail = null, code_hash = null, ended_at = expires_at
   where id in (select s.id from app.share_links s where s.blob is not null and s.expires_at <= now()
                 order by s.expires_at limit 100);
  get diagnostics v_ended = row_count;
  delete from app.share_links
   where id in (select s.id from app.share_links s where s.ended_at < now() - interval '30 days'
                 order by s.ended_at limit 100);
  get diagnostics v_deleted = row_count;
  return v_ended + v_deleted;
end
$$;
-- +goose StatementEnd

drop function app.create_share_link(uuid, bytea, bytea, bytea, timestamptz, integer);

-- SL-10 with the optional sealed address (MC-4); the server takes it only when email confirmation is on.
-- +goose StatementBegin
create function app.create_share_link(p_id uuid, p_meta bytea, p_blob bytea, p_verifier bytea,
                                      p_expires timestamptz, p_max_views integer, p_mail bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  if p_expires <= now() or p_expires > now() + interval '30 days 1 hour' then
    raise exception using errcode = 'SY002', message = 'expiry out of range';
  end if;
  perform app.purge_share_links();
  perform pg_advisory_xact_lock(hashtextextended('share-links:' || v_me::text, 0));
  if (select count(*) from app.share_links
       where owner_account = v_me and blob is not null and expires_at > now()) >= 256 then
    raise exception using errcode = 'SY010', message = 'too many open share links';
  end if;
  insert into app.share_links (id, owner_account, meta, blob, verifier, expires_at, max_views, mail, email)
  values (p_id, v_me, p_meta, p_blob, p_verifier, p_expires, p_max_views, p_mail, p_mail is not null);
end
$$;
-- +goose StatementEnd

-- SL-14: revocation also deletes the sealed address and the code.
-- +goose StatementBegin
create or replace function app.revoke_share_link(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.share_links
     set revoked_at = coalesce(revoked_at, now()), blob = null, verifier = null, mail = null, code_hash = null,
         ended_at = coalesce(ended_at, now())
   where id = p_id and owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such share link';
  end if;
end
$$;
-- +goose StatementEnd

-- The access check of SL-11, SL-12 on the locked row r, shared by the open and the code request: 'gone', 'denied'
-- (counted; at 10 the share locks) or 'ok'.
-- +goose StatementBegin
create function app.share_access(r app.share_links, p_found boolean, p_access_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not p_found or r.blob is null or r.expires_at <= now() then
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

drop function app.open_share_link(uuid, bytea);

-- The recipient's open (SL-11, SL-12) with the code check of MC-6 for a share with email. p_code_hash is
-- H(LABEL("mail-code") ‖ id ‖ code) or null. Result: 'ok' with meta and ciphertext (one view counted, the code
-- used), 'denied', 'gone', 'nocode' (none given or none current; not counted), 'wrong' (counted; the fifth wrong code
-- locks the share) or 'invalid' (a code for a share without email).
-- +goose StatementBegin
create function app.open_share_link(p_id uuid, p_access_hash bytea, p_code_hash bytea)
returns table (result text, meta bytea, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.share_links%rowtype;
  v_result text;
  v_last boolean;
begin
  perform app.purge_share_links();
  select * into r from app.share_links s where s.id = p_id for update;
  v_result := app.share_access(r, found, p_access_hash);
  if v_result <> 'ok' then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  v_result := app.mail_code_verdict(r.email, r.code_hash, r.code_until, p_code_hash);
  if v_result = 'wrong' then
    update app.share_links s
       set code_failures = s.code_failures + 1,
           blob = case when s.code_failures + 1 >= 5 then null else s.blob end,
           verifier = case when s.code_failures + 1 >= 5 then null else s.verifier end,
           mail = case when s.code_failures + 1 >= 5 then null else s.mail end,
           code_hash = case when s.code_failures + 1 >= 5 then null else s.code_hash end,
           ended_at = case when s.code_failures + 1 >= 5 then now() end
     where s.id = p_id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'share_links', 'WRONG_CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  end if;
  if v_result not in ('none', 'match') then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  v_last := cardinality(r.viewed_at) + 1 >= r.max_views;
  update app.share_links s
     set viewed_at = s.viewed_at || now(),
         blob = case when v_last then null else s.blob end,
         verifier = case when v_last then null else s.verifier end,
         mail = case when v_last then null else s.mail end,
         code_hash = null,
         ended_at = case when v_last then now() end
   where s.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'share_links', 'OPEN', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query select 'ok'::text, r.meta, r.blob;
end
$$;
-- +goose StatementEnd

-- A code request for a share with email (MC-5). p_code and p_code_hash come from the server's CSPRNG. Result: 'ok'
-- (code stored, job queued), 'gone', 'denied', 'nomail' or 'limited' (MC-8, MC-12).
-- +goose StatementBegin
create function app.send_share_link_code(p_id uuid, p_access_hash bytea, p_mail_key bytea, p_code text,
                                         p_code_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.share_links%rowtype;
  v_result text;
begin
  perform app.purge_share_links();
  perform app.purge_mail_jobs();
  select * into r from app.share_links s where s.id = p_id for update;
  v_result := app.share_access(r, found, p_access_hash);
  if v_result <> 'ok' then
    return v_result;
  end if;
  if r.mail is null then
    return 'nomail';
  end if;
  if r.code_issued > now() - interval '60 seconds' or r.codes_sent >= 10 then
    return 'limited';
  end if;
  if not app.queue_mail(r.owner_account, 1::bigint, p_id, r.mail, p_mail_key, p_code) then
    return 'limited';
  end if;
  update app.share_links s
     set code_hash = p_code_hash, code_issued = now(), code_until = now() + interval '10 minutes',
         codes_sent = s.codes_sent + 1
   where s.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'share_links', 'CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;
-- +goose StatementEnd

-- ---------------------------------------------------------------------------------------------------------------
-- Request links.

-- RL-13 with E and the code.
-- +goose StatementBegin
create or replace function app.purge_request_links() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ended integer;
  v_deleted integer;
begin
  update app.request_links set blob = null, verifier = null, mail = null, code_hash = null, ended_at = expires_at
   where id in (select r.id from app.request_links r where r.blob is not null and r.expires_at <= now()
                 order by r.expires_at limit 100);
  get diagnostics v_ended = row_count;
  delete from app.request_links
   where id in (select r.id from app.request_links r where r.ended_at < now() - interval '30 days'
                 order by r.ended_at limit 100);
  get diagnostics v_deleted = row_count;
  return v_ended + v_deleted;
end
$$;
-- +goose StatementEnd

drop function app.create_request_link(uuid, bytea, bytea, bytea, bytea, timestamptz, integer);

-- RL-10 with the optional sealed address (MC-4).
-- +goose StatementBegin
create function app.create_request_link(p_id uuid, p_terms bytea, p_blob bytea, p_verifier bytea, p_state bytea,
                                        p_expires timestamptz, p_max integer, p_mail bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  if p_expires <= now() or p_expires > now() + interval '30 days 1 hour' then
    raise exception using errcode = 'SY002', message = 'expiry out of range';
  end if;
  perform app.purge_request_links();
  perform pg_advisory_xact_lock(hashtextextended('request-links:' || v_me::text, 0));
  if (select count(*) from app.request_links
       where owner_account = v_me and blob is not null and expires_at > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open request links';
  end if;
  if (select count(*) from app.request_links where owner_account = v_me) >= 128 then
    raise exception using errcode = 'SY010', message = 'too many request links';
  end if;
  insert into app.request_links (id, owner_account, terms, blob, verifier, state, expires_at, max_submissions, mail,
                                 email)
  values (p_id, v_me, p_terms, p_blob, p_verifier, p_state, p_expires, p_max, p_mail, p_mail is not null);
end
$$;
-- +goose StatementEnd

-- RL-14: revocation also deletes the sealed address and the code.
-- +goose StatementBegin
create or replace function app.revoke_request_link(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.request_links
     set revoked_at = coalesce(revoked_at, now()), blob = null, verifier = null, mail = null, code_hash = null,
         ended_at = coalesce(ended_at, now())
   where id = p_id and owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request link';
  end if;
end
$$;
-- +goose StatementEnd

-- RL-12: the access check now also deletes E and the code with the lock.
-- +goose StatementBegin
create or replace function app.request_access(r app.request_links, p_found boolean, p_access_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not p_found or r.blob is null or r.expires_at <= now() then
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

-- MC-6 for request links on the locked row r after the access check: the verdict of app.mail_code_verdict; a wrong
-- code is counted (the fifth locks the request).
-- +goose StatementBegin
create function app.request_code(r app.request_links, p_code_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_result text := app.mail_code_verdict(r.email, r.code_hash, r.code_until, p_code_hash);
begin
  if v_result = 'wrong' then
    update app.request_links q
       set code_failures = q.code_failures + 1,
           blob = case when q.code_failures + 1 >= 5 then null else q.blob end,
           verifier = case when q.code_failures + 1 >= 5 then null else q.verifier end,
           mail = case when q.code_failures + 1 >= 5 then null else q.mail end,
           code_hash = case when q.code_failures + 1 >= 5 then null else q.code_hash end,
           ended_at = case when q.code_failures + 1 >= 5 then now() end
     where q.id = r.id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'request_links', 'WRONG_CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  end if;
  return v_result;
end
$$;
-- +goose StatementEnd

drop function app.open_request_link(uuid, bytea);

-- The submitter page's fetch (RL-12, MC-6, MC-7): with the right code a request with email extends the code to 60
-- minutes after its issue (time to fill in the form) without using it. Results as app.open_share_link.
-- +goose StatementBegin
create function app.open_request_link(p_id uuid, p_access_hash bytea, p_code_hash bytea)
returns table (result text, terms bytea, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
  v_result text;
begin
  perform app.purge_request_links();
  select * into r from app.request_links q where q.id = p_id for update;
  v_result := app.request_access(r, found, p_access_hash);
  if v_result = 'ok' then
    v_result := app.request_code(r, p_code_hash);
  end if;
  if v_result not in ('none', 'match') then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  if v_result = 'match' then
    update app.request_links q set code_until = q.code_issued + interval '60 minutes' where q.id = p_id;
  end if;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'OPEN', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query select 'ok'::text, r.terms, r.blob;
end
$$;
-- +goose StatementEnd

drop function app.submit_request_link(uuid, bytea, bytea, bytea);

-- A submission (RL-12, MC-6, MC-7): a request with email needs the current code and uses it.
-- +goose StatementBegin
create function app.submit_request_link(p_id uuid, p_access_hash bytea, p_code_hash bytea, p_enc bytea, p_ct bytea)
returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
  v_result text;
  v_last boolean;
begin
  perform app.purge_request_links();
  select * into r from app.request_links q where q.id = p_id for update;
  v_result := app.request_access(r, found, p_access_hash);
  if v_result = 'ok' then
    v_result := app.request_code(r, p_code_hash);
  end if;
  if v_result not in ('none', 'match') then
    return v_result;
  end if;
  v_last := r.submissions + 1 >= r.max_submissions;
  insert into app.request_submissions (request_id, seq, enc, ct) values (p_id, r.submissions + 1, p_enc, p_ct);
  update app.request_links q
     set submissions = q.submissions + 1,
         blob = case when v_last then null else q.blob end,
         verifier = case when v_last then null else q.verifier end,
         mail = case when v_last then null else q.mail end,
         code_hash = null,
         ended_at = case when v_last then now() end
   where q.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'SUBMIT', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;
-- +goose StatementEnd

-- A code request for a request with email (MC-5). Results as app.send_share_link_code.
-- +goose StatementBegin
create function app.send_request_link_code(p_id uuid, p_access_hash bytea, p_mail_key bytea, p_code text,
                                           p_code_hash bytea) returns text
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
  v_result text;
begin
  perform app.purge_request_links();
  perform app.purge_mail_jobs();
  select * into r from app.request_links q where q.id = p_id for update;
  v_result := app.request_access(r, found, p_access_hash);
  if v_result <> 'ok' then
    return v_result;
  end if;
  if r.mail is null then
    return 'nomail';
  end if;
  if r.code_issued > now() - interval '60 seconds' or r.codes_sent >= 10 then
    return 'limited';
  end if;
  if not app.queue_mail(r.owner_account, 2::bigint, p_id, r.mail, p_mail_key, p_code) then
    return 'limited';
  end if;
  update app.request_links q
     set code_hash = p_code_hash, code_issued = now(), code_until = now() + interval '10 minutes',
         codes_sent = q.codes_sent + 1
   where q.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'CODE', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;
-- +goose StatementEnd

-- ---------------------------------------------------------------------------------------------------------------
-- The mailer (MC-10): claim and report, only without an account or machine identity (as the push notifier).

-- Claims at most 32 jobs (p_limit, clamped) that are neither claimed nor expired and returns them with their secrets.
-- A claimed job is never handed out again.
-- +goose StatementBegin
create function app.claim_mail(p_limit integer)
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

-- Records the outcome of a claimed job and wipes its secrets: 'sent', 'failed', 'limited' (MC-13) or 'invalid' (the
-- sealed address did not open or failed MC-3).
-- +goose StatementBegin
create function app.mail_result(p_id bigint, p_outcome text) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'mailer only';
  end if;
  if p_outcome not in ('sent', 'failed', 'limited', 'invalid') then
    raise exception using errcode = 'SY002', message = 'unknown outcome';
  end if;
  update app.mail_jobs
     set sealed = null, mail_key = null, code = null, done_at = now(), outcome = p_outcome
   where id = p_id and claimed_at is not null and done_at is null;
end
$$;
-- +goose StatementEnd

-- A deleted account's queued mails go with it (05 §15.1).
-- +goose StatementBegin
create function app.mail_jobs_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.mail_jobs where owner_account = new.id;
  return new;
end
$$;
-- +goose StatementEnd
create trigger accounts_mail_jobs_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null) execute function app.mail_jobs_forget();

create trigger mail_jobs_audit after insert or update or delete on app.mail_jobs
  for each row execute function app.audit('owner_account', 'log_ref', 'outcome');

alter table app.mail_jobs enable row level security;
alter table app.mail_jobs force  row level security;
create policy owner_all on app.mail_jobs to app_owner using (true) with check (true);

grant select (email, codes_sent, code_failures) on app.share_links to app_rw;
grant select (email, codes_sent, code_failures) on app.request_links to app_rw;

grant execute on function
  app.create_share_link(uuid, bytea, bytea, bytea, timestamptz, integer, bytea),
  app.open_share_link(uuid, bytea, bytea),
  app.send_share_link_code(uuid, bytea, bytea, text, bytea),
  app.create_request_link(uuid, bytea, bytea, bytea, bytea, timestamptz, integer, bytea),
  app.open_request_link(uuid, bytea, bytea),
  app.submit_request_link(uuid, bytea, bytea, bytea, bytea),
  app.send_request_link_code(uuid, bytea, bytea, text, bytea),
  app.purge_mail_jobs()
to app_rw;
revoke execute on function app.share_access(app.share_links, boolean, bytea) from public;
revoke execute on function app.request_code(app.request_links, bytea) from public;
revoke execute on function app.mail_code_verdict(boolean, bytea, timestamptz, bytea) from public;
revoke execute on function app.queue_mail(uuid, bigint, uuid, bytea, bytea, text) from public;

-- Server export EX-1 (spec/05 §15.2): 00019's document plus, per share and request link, the email flag and the
-- code counters, and the account's code mails of the last 24 hours (kind, log_ref, time, outcome; nothing secret).
-- +goose StatementBegin
create or replace function app.export_account() returns jsonb
language plpgsql stable security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_doc jsonb;
begin
  if v_me is null or app.may('account.read') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select jsonb_build_object(
    'format', 'symbolon-server-export',
    'version', 1,
    'generated_at', now(),
    'account', (select jsonb_build_object('id', a.id, 'handle', a.handle, 'created_at', a.created_at)
                  from app.accounts a where a.id = v_me),
    'authorities', (select coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'kind', x.kind,
                                     'kid', encode(x.kid, 'hex'), 'created_at', x.created_at,
                                     'removed_at', x.removed_at) order by x.created_at, x.id), '[]')
                      from app.authorities x where x.account_id = v_me),
    'credentials', (select coalesce(jsonb_agg(jsonb_build_object('id', encode(c.credential_id, 'hex'),
                                     'authority_id', c.authority_id, 'created_at', c.created_at,
                                     'last_used_at', c.last_used_at, 'removed_at', c.removed_at)
                                     order by c.created_at, c.credential_id), '[]')
                      from app.webauthn_credentials c where c.account_id = v_me),
    'sessions', (select coalesce(jsonb_agg(jsonb_build_object('method', s.method, 'authority_id', s.authority_id,
                                  'machine_id', s.machine_id, 'created_at', s.created_at,
                                  'expires_at', s.expires_at, 'revoked_at', s.revoked_at)
                                  order by s.created_at), '[]')
                   from app.sessions s where s.account_id = v_me),
    'machines', (select coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'kid', encode(m.kid, 'hex'),
                                  'created_at', m.created_at, 'revoked_at', m.revoked_at)
                                  order by m.created_at, m.id), '[]')
                   from app.machines m where m.account_id = v_me),
    'vault_memberships', (select coalesce(jsonb_agg(jsonb_build_object('vault_id', m.vault_id, 'role', m.role,
                                           'created_at', m.created_at) order by m.vault_id), '[]')
                            from app.vault_members m where m.account_id = v_me),
    'org_memberships', (select coalesce(jsonb_agg(jsonb_build_object('org_id', m.org_id, 'role', m.role,
                                         'created_at', m.created_at) order by m.org_id), '[]')
                          from app.org_members m where m.account_id = v_me),
    'org_invites', (select coalesce(jsonb_agg(jsonb_build_object('id', i.id, 'org_id', i.org_id,
                                     'created_at', i.created_at, 'expires_at', i.expires_at,
                                     'redeemed', i.redeemed_at is not null) order by i.created_at, i.id), '[]')
                      from app.org_invites i where i.created_by = v_me),
    'share_links', (select coalesce(jsonb_agg(jsonb_build_object('log_ref', l.log_ref, 'created_at', l.created_at,
                                     'expires_at', l.expires_at, 'max_views', l.max_views,
                                     'views', cardinality(l.viewed_at), 'failed_attempts', l.failed_attempts,
                                     'revoked_at', l.revoked_at, 'ended_at', l.ended_at, 'email', l.email,
                                     'codes_sent', l.codes_sent, 'code_failures', l.code_failures)
                                     order by l.created_at, l.id), '[]')
                      from app.share_links l where l.owner_account = v_me),
    'gossip', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', g.authority_id,
                                'updated_at', g.updated_at) order by g.authority_id), '[]')
                 from app.gossip g where g.account_id = v_me),
    -- Phase 3 (00019): what the account created or holds; never terms, forms, verifiers, states, envelopes,
    -- payloads, request bytes, endpoints or keys.
    'request_links', (select coalesce(jsonb_agg(jsonb_build_object('log_ref', l.log_ref,
                                       'created_at', l.created_at, 'expires_at', l.expires_at,
                                       'max_submissions', l.max_submissions, 'submissions', l.submissions,
                                       'pending', (select count(*) from app.request_submissions s
                                                    where s.request_id = l.id),
                                       'failed_attempts', l.failed_attempts,
                                       'state', case when l.revoked_at is not null then 'revoked'
                                                     when l.failed_attempts >= 10 or l.code_failures >= 5 then 'locked'
                                                     when l.submissions >= l.max_submissions then 'used'
                                                     when l.expires_at <= now() then 'expired'
                                                     else 'active' end,
                                       'revoked_at', l.revoked_at, 'ended_at', l.ended_at, 'email', l.email,
                                       'codes_sent', l.codes_sent, 'code_failures', l.code_failures)
                                       order by l.created_at, l.id), '[]')
                        from app.request_links l where l.owner_account = v_me),
    -- Email confirmation (00020): the code mails of the last 24 hours, never address, key or code.
    'mail_codes', (select coalesce(jsonb_agg(jsonb_build_object('kind', case j.kind when 1 then 'share' else 'request' end,
                                    'log_ref', j.log_ref, 'created_at', j.created_at, 'outcome', j.outcome)
                                    order by j.created_at, j.id), '[]')
                     from app.mail_jobs j where j.owner_account = v_me),
    'emergency', jsonb_build_object(
       -- Setups of the account with their trustees (the owner chose them, EA-28).
       'setups', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', s.authority_id,
                                   'threshold', s.threshold, 'wait_seconds', s.wait_seconds,
                                   'created_at', s.created_at,
                                   'trustees', (select coalesce(jsonb_agg(jsonb_build_object('trustee_id', h.trustee_id,
                                                                  'index', h.idx) order by h.idx), '[]')
                                                  from app.emergency_shares h
                                                 where h.account_id = s.account_id
                                                   and h.authority_id = s.authority_id))
                                   order by s.created_at, s.authority_id), '[]')
                    from app.emergency_setups s where s.account_id = v_me),
       -- Shares the account holds as a trustee (owner and index, not the envelope).
       'shares', (select coalesce(jsonb_agg(jsonb_build_object('account_id', h.account_id,
                                   'authority_id', h.authority_id, 'index', h.idx)
                                   order by h.account_id, h.authority_id), '[]')
                    from app.emergency_shares h where h.trustee_id = v_me),
       -- Requests the account made and requests against its setups (not the signed request).
       'requests', (select coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'account_id', r.account_id,
                                     'authority_id', r.authority_id, 'requester_id', r.requester_id,
                                     'created_at', r.created_at, 'vetoed_at', r.vetoed_at)
                                     order by r.created_at, r.id), '[]')
                      from app.emergency_requests r where r.requester_id = v_me or r.account_id = v_me),
       -- Releases the account gave as a trustee (not the envelope).
       'releases', (select coalesce(jsonb_agg(jsonb_build_object('request_id', x.request_id, 'index', x.idx,
                                     'created_at', x.created_at) order by x.created_at, x.request_id), '[]')
                      from app.emergency_releases x where x.trustee_id = v_me)),
    'org_proposals', (select coalesce(jsonb_agg(jsonb_build_object('org_id', p.org_id, 'id', p.id,
                                       'created_at', p.created_at, 'expires_at', p.expires_at)
                                       order by p.created_at, p.id), '[]')
                        from app.org_proposals p where p.created_by = v_me),
    'org_approvals', (select coalesce(jsonb_agg(jsonb_build_object('org_id', x.org_id,
                                       'proposal_id', x.proposal_id, 'created_at', x.created_at)
                                       order by x.created_at, x.proposal_id), '[]')
                        from app.org_approvals x where x.account_id = v_me),
    'access_requests', (select coalesce(jsonb_agg(jsonb_build_object('vault_id', q.vault_id, 'id', q.id,
                                         'created_at', q.created_at, 'expires_at', q.expires_at)
                                         order by q.created_at, q.id), '[]')
                          from app.access_requests q where q.requester_id = v_me),
    -- Push subscriptions (spec/17) without endpoint and keys (NT-18); listed by internal/store before 00019.
    'push_subscriptions', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', s.authority_id,
                                            'created_at', s.created_at, 'updated_at', s.updated_at)
                                            order by s.created_at, s.id), '[]')
                             from app.push_subscriptions s where s.account_id = v_me),
    'authored', jsonb_build_object(
       'account_log_entries', (select count(*) from app.log_entries e
                                where e.author_account = v_me and e.log_kind = 'account'),
       'vault_log_entries', (select count(*) from app.log_entries e
                              where e.author_account = v_me and e.log_kind = 'vault'),
       'org_log_entries', (select count(*) from app.log_entries e
                            where e.author_account = v_me and e.log_kind = 'org'),
       'vault_heads', (select count(*) from app.vault_heads h where h.author_account = v_me),
       'item_revisions', (select count(*) from app.item_blobs b where b.author_account = v_me),
       'account_envelopes', (select count(*) from app.envelopes e where e.account_id = v_me),
       'vault_envelopes_sent', (select count(*) from app.vault_envelopes e where e.sender_account = v_me)),
    'access', (select jsonb_build_object(
                 'truncated', count(*) > 10000,
                 'records', coalesce(jsonb_agg(jsonb_build_object('at', r.at, 'account_id', r.account_id,
                              'authority_id', r.authority_id, 'machine_id', r.machine_id, 'vault_id', r.vault_id,
                              'kind', r.kind, 'object_id', r.object_id, 'number', r.number, 'via', r.via)
                              order by r.id desc) filter (where r.n <= 10000), '[]'))
                 from (select l.*, row_number() over (order by l.id desc) as n
                         from app.access_log l where l.owner_account = v_me) r),
    'audit', (select jsonb_build_object(
                'truncated', count(*) > 10000,
                'events', coalesce(jsonb_agg(jsonb_build_object('at', r.at, 'table', r.table_name, 'op', r.op)
                            order by r.id desc) filter (where r.n <= 10000), '[]'))
                from (select l.id, l.at, l.table_name, l.op, row_number() over (order by l.id desc) as n
                        from app.audit_log l where l.actor = v_me) r))
  into v_doc;
  return v_doc;
end
$$;
-- +goose StatementEnd

-- The mailer's role (created by the operator, never by a migration). Without it, an operator who installs the
-- mailer later runs these two statements as app_owner.
-- +goose StatementBegin
do $$
begin
  if exists (select from pg_roles where rolname = 'app_mailer') then
    grant usage on schema app to app_mailer;
    grant execute on function app.claim_mail(integer), app.mail_result(bigint, text) to app_mailer;
  end if;
end
$$;
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
