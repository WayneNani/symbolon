-- Request links (spec/18-request-links.md, AP 3.9; phase 3).
--
-- The server stores, per request, the clear terms (the AD of the sealed form, parsed by the server for expiry and
-- submission limit), the sealed form, the verifier V = H(LABEL("request-access") ‖ A), the requester's wrapped state
-- and the submissions (HPKE enc and ciphertext). It never sees the link key, the form key, the password, the
-- request's keys or the target vault; A arrives only with a fetch or a submission and is compared through its hash.
-- Expiry, the submission limit, revocation and the lock after 10 wrong access secrets are enforced here only
-- (RL-12): the last allowed submission ends the request in the same transaction. Pending submissions stay readable
-- by the owner until deleted or purged 30 days after the request ended (RL-13).
--
-- Numbered 00017: 00015 is AP 3.10, 00016 notifications (AP 3.8), 00018 the emergency review fix.

-- +goose Up
create table app.request_links (
  id              uuid    primary key,
  owner_account   uuid    not null references app.accounts,
  -- 32-bit prefix of the id for the audit trail (RL-16, as share links).
  log_ref         text    generated always as (substr(id::text, 1, 8)) stored,
  terms           bytea   not null check (octet_length(terms) between 1 and 256),
  blob            bytea   check (octet_length(blob) between 60 and 4156),
  verifier        bytea   check (octet_length(verifier) = 32),
  state           bytea   not null check (octet_length(state) between 1 and 8192),
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  max_submissions bigint  not null check (max_submissions between 1 and 10),
  submissions     bigint  not null default 0 check (submissions >= 0),
  failed_attempts bigint  not null default 0 check (failed_attempts between 0 and 10),
  revoked_at      timestamptz,
  -- When the sealed form was deleted (last submission, revocation, lock or expiry); null while the request is open.
  ended_at        timestamptz,
  constraint request_links_open check ((blob is null) = (verifier is null)),
  constraint request_links_ended check ((blob is null) = (ended_at is not null)),
  constraint request_links_count check (submissions <= max_submissions)
);
create index request_links_owner_idx on app.request_links (owner_account, id);
create index request_links_expiry_idx on app.request_links (expires_at) where blob is not null;
create index request_links_ended_idx on app.request_links (ended_at) where ended_at is not null;
comment on column app.request_links.blob is 'sensitive: sealed form, read only through app.open_request_link (audited)';
comment on column app.request_links.verifier is 'sensitive: compared only inside app.open_request_link and app.submit_request_link';
comment on column app.request_links.state is 'sensitive: wrapped key of the requester, read only through app.request_inbox (audited)';

create table app.request_submissions (
  request_id  uuid        not null references app.request_links on delete cascade,
  -- 32-bit prefix of the request id for the audit trail (RL-16).
  log_ref     text        generated always as (substr(request_id::text, 1, 8)) stored,
  seq         bigint      not null check (seq between 1 and 10),
  received_at timestamptz not null default now(),
  enc         bytea       not null check (octet_length(enc) = 32),
  ct          bytea       not null check (octet_length(ct) between 272 and 16400),
  primary key (request_id, seq)
);
comment on column app.request_submissions.ct is 'sensitive: ciphertext, read only through app.request_inbox (audited)';

-- Deletes the sealed form of at most 100 expired requests and at most 100 rows (with their submissions) that ended
-- more than 30 days ago (RL-13). Called by create, list and the public calls, and periodically by the server.
-- +goose StatementBegin
create function app.purge_request_links() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ended integer;
  v_deleted integer;
begin
  update app.request_links set blob = null, verifier = null, ended_at = expires_at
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

-- Stores a request of the current account (RL-10). The server has parsed the terms and passes expiry and limit; the
-- expiry must lie in the future and at most 30 days (plus one hour for clock skew) ahead. At most 32 open requests
-- and 128 rows per account.
-- +goose StatementBegin
create function app.create_request_link(p_id uuid, p_terms bytea, p_blob bytea, p_verifier bytea, p_state bytea,
                                        p_expires timestamptz, p_max integer) returns void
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
  insert into app.request_links (id, owner_account, terms, blob, verifier, state, expires_at, max_submissions)
  values (p_id, v_me, p_terms, p_blob, p_verifier, p_state, p_expires, p_max);
end
$$;
-- +goose StatementEnd

-- Ends a request of the current account now (RL-14); pending submissions stay.
-- +goose StatementBegin
create function app.revoke_request_link(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.request_links
     set revoked_at = coalesce(revoked_at, now()), blob = null, verifier = null, ended_at = coalesce(ended_at, now())
   where id = p_id and owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request link';
  end if;
end
$$;
-- +goose StatementEnd

-- Removes one pending submission of a request of the current account (after import or discard).
-- +goose StatementBegin
create function app.delete_request_submission(p_id uuid, p_seq bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ref text;
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select r.log_ref into v_ref from app.request_links r
   where r.id = p_id and r.owner_account = app.current_account_id();
  delete from app.request_submissions s where s.request_id = p_id and s.seq = p_seq and v_ref is not null;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such submission';
  end if;
end
$$;
-- +goose StatementEnd

-- The owner's inbox (18 §7): the stored state and every pending submission of a request of the current account,
-- one row per submission (seq null when there is none). The only way to the state and the ciphertexts; audited.
-- +goose StatementBegin
create function app.request_inbox(p_id uuid)
returns table (state bytea, seq bigint, received_at timestamptz, enc bytea, ct bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.request_links%rowtype;
begin
  if not app.may('account.read') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select * into r from app.request_links q where q.id = p_id and q.owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request link';
  end if;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (app.current_account_id(), 'request_links', 'INBOX',
          jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query
    select r.state, s.seq, s.received_at, s.enc, s.ct
      from (select 1) one left join app.request_submissions s on s.request_id = p_id
     order by s.seq;
end
$$;
-- +goose StatementEnd

-- Checks the access secret of a request for the public calls (RL-12) on the locked row r: 'gone' (no such request,
-- or revoked, used up, locked, expired), 'denied' (wrong access secret: counted, the request locks at 10) or 'ok'.
-- p_access_hash is H(LABEL("request-access") ‖ A); the comparison runs on SHA-256 of both sides (as share links).
-- +goose StatementBegin
create function app.request_access(r app.request_links, p_found boolean, p_access_hash bytea) returns text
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

-- The submitter page's fetch (RL-12), for requests without a session: 'ok' with terms and sealed form, 'denied' or
-- 'gone'. Counts nothing but wrong access secrets.
-- +goose StatementBegin
create function app.open_request_link(p_id uuid, p_access_hash bytea)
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
  if v_result <> 'ok' then
    return query select v_result, null::bytea, null::bytea;
    return;
  end if;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'OPEN', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query select 'ok'::text, r.terms, r.blob;
end
$$;
-- +goose StatementEnd

-- A submission (RL-12): with the right access secret it stores enc and ct under the next seq and the server's time;
-- the last allowed submission deletes the sealed form and the verifier in the same transaction. Result 'ok',
-- 'denied' or 'gone'.
-- +goose StatementBegin
create function app.submit_request_link(p_id uuid, p_access_hash bytea, p_enc bytea, p_ct bytea) returns text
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
  if v_result <> 'ok' then
    return v_result;
  end if;
  v_last := r.submissions + 1 >= r.max_submissions;
  insert into app.request_submissions (request_id, seq, enc, ct) values (p_id, r.submissions + 1, p_enc, p_ct);
  update app.request_links q
     set submissions = q.submissions + 1,
         blob = case when v_last then null else q.blob end,
         verifier = case when v_last then null else q.verifier end,
         ended_at = case when v_last then now() end
   where q.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'request_links', 'SUBMIT', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return 'ok';
end
$$;
-- +goose StatementEnd

-- A deleted account's requests and their submissions go with it (05 §15.1).
-- +goose StatementBegin
create function app.request_links_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.request_links where owner_account = new.id;
  return new;
end
$$;
-- +goose StatementEnd
create trigger accounts_request_links_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null) execute function app.request_links_forget();

-- A submission pings the devices of the request's owner (spec/17 NT-1, OI-180): content-free, like every ping.
-- +goose StatementBegin
create function app.request_submission_push() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform app.push_queue_accounts(array(select l.owner_account from app.request_links l where l.id = new.request_id));
  return null;
end
$$;
-- +goose StatementEnd
create trigger request_submissions_push after insert on app.request_submissions
  for each row execute function app.request_submission_push();

create trigger request_links_audit after insert or update or delete on app.request_links
  for each row execute function app.audit('owner_account', 'log_ref');
create trigger request_submissions_audit after insert or update or delete on app.request_submissions
  for each row execute function app.audit('log_ref', 'seq');

alter table app.request_links enable row level security;
alter table app.request_links force  row level security;
create policy owner_all on app.request_links to app_owner using (true) with check (true);
create policy app_rw_read on app.request_links for select to app_rw
  using (owner_account = app.current_account_id() and app.may('account.read'));

alter table app.request_submissions enable row level security;
alter table app.request_submissions force  row level security;
create policy owner_all on app.request_submissions to app_owner using (true) with check (true);
create policy app_rw_read on app.request_submissions for select to app_rw
  using (app.may('account.read') and exists (select 1 from app.request_links l
                                              where l.id = request_id and l.owner_account = app.current_account_id()));

grant select (id, owner_account, log_ref, created_at, expires_at, max_submissions, submissions, failed_attempts,
              revoked_at, ended_at) on app.request_links to app_rw;
grant select (request_id, log_ref, seq, received_at) on app.request_submissions to app_rw;

grant execute on function
  app.purge_request_links(), app.create_request_link(uuid, bytea, bytea, bytea, bytea, timestamptz, integer),
  app.revoke_request_link(uuid), app.delete_request_submission(uuid, bigint), app.request_inbox(uuid),
  app.open_request_link(uuid, bytea), app.submit_request_link(uuid, bytea, bytea, bytea)
to app_rw;
revoke execute on function app.request_access(app.request_links, boolean, bytea) from public;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
