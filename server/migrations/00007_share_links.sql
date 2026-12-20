-- External share links (spec/08-share-links.md, AP 2.7; phase 2).
--
-- The server stores the meta (the AD of the ciphertext), the ciphertext and the verifier V = H(LABEL("share-access")
-- ‖ A) of each share. It never sees the link key, the content key or the password; the access secret A arrives
-- only with an open request and is compared through its hash. Expiry, view limit and revocation are enforced here
-- only (SL-3): a share is served at most max_views times, never at or after expires_at, never after revocation or
-- after 10 wrong access secrets, and its ciphertext is deleted in the same transaction as the last view (SL-11).
--
-- Numbered 00010 so that it does not collide with migrations of parallel branches (renumbered at merge).

-- +goose Up
create table app.share_links (
  id              uuid    primary key,
  owner_account   uuid    not null references app.accounts,
  -- 32-bit prefix of the id for the audit trail: enough to correlate with the owner's list, too short to address
  -- a share (SL-16).
  log_ref         text    generated always as (substr(id::text, 1, 8)) stored,
  meta            bytea   not null check (octet_length(meta) between 1 and 256),
  blob            bytea   check (octet_length(blob) between 60 and 65596),
  verifier        bytea   check (octet_length(verifier) = 32),
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  max_views       bigint  not null check (max_views between 1 and 100),
  viewed_at       timestamptz[] not null default '{}',
  failed_attempts bigint  not null default 0 check (failed_attempts between 0 and 10),
  revoked_at      timestamptz,
  -- When the ciphertext was deleted (last view, revocation, lock or expiry); null while it can be opened.
  ended_at        timestamptz,
  constraint share_links_content check ((blob is null) = (verifier is null)),
  constraint share_links_ended check ((blob is null) = (ended_at is not null)),
  constraint share_links_views check (cardinality(viewed_at) <= max_views)
);
create index share_links_owner_idx on app.share_links (owner_account, id);
create index share_links_expiry_idx on app.share_links (expires_at) where blob is not null;
create index share_links_ended_idx on app.share_links (ended_at) where ended_at is not null;
comment on column app.share_links.blob is 'sensitive: ciphertext, read only through app.open_share_link (audited)';
comment on column app.share_links.verifier is 'sensitive: compared only inside app.open_share_link';

-- Deletes the ciphertext of at most 100 expired shares and at most 100 rows that ended more than 30 days ago
-- (SL-13). Called by create, list and open, and periodically by the server. Returns the number of rows changed.
-- +goose StatementBegin
create function app.purge_share_links() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_ended integer;
  v_deleted integer;
begin
  update app.share_links set blob = null, verifier = null, ended_at = expires_at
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

-- Stores a share of the current account (SL-10). The server has parsed the meta and passes its expiry and view
-- limit; the expiry must lie in the future and at most 30 days (plus one hour for clock skew) ahead. At most 256
-- shares that can still be opened per account.
-- +goose StatementBegin
create function app.create_share_link(p_id uuid, p_meta bytea, p_blob bytea, p_verifier bytea,
                                      p_expires timestamptz, p_max_views integer) returns void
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
  insert into app.share_links (id, owner_account, meta, blob, verifier, expires_at, max_views)
  values (p_id, v_me, p_meta, p_blob, p_verifier, p_expires, p_max_views);
end
$$;
-- +goose StatementEnd

-- Ends a share of the current account now (SL-14): the ciphertext and the verifier are deleted.
-- +goose StatementBegin
create function app.revoke_share_link(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.share_links
     set revoked_at = coalesce(revoked_at, now()), blob = null, verifier = null, ended_at = coalesce(ended_at, now())
   where id = p_id and owner_account = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such share link';
  end if;
end
$$;
-- +goose StatementEnd

-- The recipient's open (SL-11, SL-12), for requests without a session. p_access_hash is H(LABEL("share-access") ‖
-- A). The comparison runs on SHA-256 of both sides, so its timing reveals nothing usable about the verifier. Result:
-- 'ok' with meta and ciphertext (one view counted; the ciphertext is deleted with the last view, in this
-- transaction), 'denied' (wrong access secret; counted, the share locks at 10) or 'gone'.
-- +goose StatementBegin
create function app.open_share_link(p_id uuid, p_access_hash bytea)
returns table (result text, meta bytea, blob bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  r app.share_links%rowtype;
  v_last boolean;
begin
  perform app.purge_share_links();
  select * into r from app.share_links s where s.id = p_id for update;
  if not found or r.blob is null or r.expires_at <= now() then
    return query select 'gone'::text, null::bytea, null::bytea;
    return;
  end if;
  if sha256(p_access_hash) is distinct from sha256(r.verifier) then
    update app.share_links s
       set failed_attempts = s.failed_attempts + 1,
           blob = case when s.failed_attempts + 1 >= 10 then null else s.blob end,
           verifier = case when s.failed_attempts + 1 >= 10 then null else s.verifier end,
           ended_at = case when s.failed_attempts + 1 >= 10 then now() end
     where s.id = p_id;
    insert into app.audit_log (actor, table_name, op, row_key)
    values (null, 'share_links', 'DENIED', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
    return query select 'denied'::text, null::bytea, null::bytea;
    return;
  end if;
  v_last := cardinality(r.viewed_at) + 1 >= r.max_views;
  update app.share_links s
     set viewed_at = s.viewed_at || now(),
         blob = case when v_last then null else s.blob end,
         verifier = case when v_last then null else s.verifier end,
         ended_at = case when v_last then now() end
   where s.id = p_id;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'share_links', 'OPEN', jsonb_build_object('owner_account', r.owner_account, 'log_ref', r.log_ref));
  return query select 'ok'::text, r.meta, r.blob;
end
$$;
-- +goose StatementEnd

create trigger share_links_audit after insert or update or delete on app.share_links
  for each row execute function app.audit('owner_account', 'log_ref');

alter table app.share_links enable row level security;
alter table app.share_links force  row level security;
create policy owner_all on app.share_links to app_owner using (true) with check (true);
create policy app_rw_read on app.share_links for select to app_rw
  using (owner_account = app.current_account_id() and app.may('account.read'));

grant select (id, owner_account, log_ref, created_at, expires_at, max_views, viewed_at, failed_attempts, revoked_at,
              ended_at) on app.share_links to app_rw;

grant execute on function
  app.purge_share_links(), app.create_share_link(uuid, bytea, bytea, bytea, timestamptz, integer),
  app.revoke_share_link(uuid), app.open_share_link(uuid, bytea)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
