-- Emergency access (spec/12-emergency-access.md, AP 3.6; phase 3).
--
-- The owner stores a setup for one of its emergency authorities (kind 'emergency' in app.authorities): k, the
-- waiting period and one signcrypted share envelope per trustee. Trustees store activation requests (opaque signed
-- bytes) and release envelopes addressed to the requester. The server never sees the emergency secret or a share.
--
-- Everything here is defence in depth for an honest server (EA-27): a release is accepted only from a listed trustee
-- other than the requester, only after created_at + wait and only without a veto; the emergency authority signs in
-- and fetches its recovery envelope only while one of its requests passed the waiting period without veto. Clients
-- count the waiting period on their own clocks and trust none of it (EA-14, EA-15).

-- +goose Up
alter table app.authorities drop constraint authorities_kind_check;
alter table app.authorities add constraint authorities_kind_check
  check (kind in ('device', 'passkey', 'recovery', 'emergency'));

create table app.emergency_setups (
  account_id   uuid    not null references app.accounts,
  authority_id uuid    not null,
  threshold    integer not null check (threshold between 2 and 16),
  wait_seconds bigint  not null check (wait_seconds between 259200 and 7776000),
  created_at   timestamptz not null default now(),
  primary key (account_id, authority_id)
);

create table app.emergency_shares (
  account_id   uuid    not null,
  authority_id uuid    not null,
  trustee_id   uuid    not null references app.accounts,
  idx          integer not null check (idx between 1 and 16),
  envelope     bytea   not null check (octet_length(envelope) between 1 and 16384),
  primary key (account_id, authority_id, trustee_id),
  constraint emergency_shares_idx_key unique (account_id, authority_id, idx),
  foreign key (account_id, authority_id) references app.emergency_setups on delete cascade
);
create index emergency_shares_trustee_idx on app.emergency_shares (trustee_id);
comment on column app.emergency_shares.envelope is 'sensitive: SC envelope of a Shamir share, read only by its trustee';

create table app.emergency_requests (
  id           uuid   primary key,
  account_id   uuid   not null,
  authority_id uuid   not null,
  requester_id uuid   not null references app.accounts,
  request      bytea  not null check (octet_length(request) between 1 and 4096),
  created_at   timestamptz not null default now(),
  vetoed_at    timestamptz,
  foreign key (account_id, authority_id) references app.emergency_setups on delete cascade
);
create index emergency_requests_setup_idx on app.emergency_requests (account_id, authority_id);

create table app.emergency_releases (
  request_id uuid    not null references app.emergency_requests on delete cascade,
  trustee_id uuid    not null references app.accounts,
  idx        integer not null check (idx between 1 and 16),
  envelope   bytea   not null check (octet_length(envelope) between 1 and 16384),
  created_at timestamptz not null default now(),
  primary key (request_id, trustee_id)
);
comment on column app.emergency_releases.envelope is 'sensitive: SC envelope of a released share, read only by the requester';

-- Whether a request of the setup passed the waiting period without veto (EA-27).
-- +goose StatementBegin
create function app.emergency_open(p_account uuid, p_authority uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.emergency_requests r
                   join app.emergency_setups s on s.account_id = r.account_id and s.authority_id = r.authority_id
                  where r.account_id = p_account and r.authority_id = p_authority and r.vetoed_at is null
                    and r.created_at + make_interval(secs => s.wait_seconds) <= now())
$$;
-- +goose StatementEnd

-- Whether the current account and p_account are linked by a setup: owner and trustee, or two trustees of the same
-- setup (EA-28; they validate each other's records, requests and releases).
-- +goose StatementBegin
create function app.emergency_linked(p_account uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  with me as (select app.current_account_id() as id)
  select exists (select 1 from me, app.emergency_shares s
                  where me.id is not null
                    and ((s.account_id = p_account and s.trustee_id = me.id)
                      or (s.account_id = me.id and s.trustee_id = p_account)
                      or (s.trustee_id = me.id and exists (
                            select 1 from app.emergency_shares o
                             where o.account_id = s.account_id and o.authority_id = s.authority_id
                               and o.trustee_id = p_account))))
$$;
-- +goose StatementEnd

-- Stores a setup of the current account (EA-7) for a registered, active emergency authority of it.
-- +goose StatementBegin
create function app.create_emergency_setup(p_authority uuid, p_threshold integer, p_wait bigint,
                                           p_trustees uuid[], p_idx integer[], p_envelopes bytea[]) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  if not exists (select 1 from app.authorities x
                  where x.account_id = v_me and x.id = p_authority and x.kind = 'emergency' and x.removed_at is null) then
    raise exception using errcode = 'SY002', message = 'no such emergency authority';
  end if;
  if cardinality(p_trustees) < p_threshold or v_me = any(p_trustees)
     or exists (select 1 from app.accounts a where a.id = any(p_trustees) and a.deleted_at is not null) then
    raise exception using errcode = 'SY002', message = 'invalid trustees';
  end if;
  insert into app.emergency_setups (account_id, authority_id, threshold, wait_seconds)
  values (v_me, p_authority, p_threshold, p_wait);
  insert into app.emergency_shares (account_id, authority_id, trustee_id, idx, envelope)
  select v_me, p_authority, t.trustee, t.idx, t.envelope
    from unnest(p_trustees, p_idx, p_envelopes) as t(trustee, idx, envelope);
end
$$;
-- +goose StatementEnd

-- Deletes a setup of the current account with its shares, requests and releases (EA-23).
-- +goose StatementBegin
create function app.delete_emergency_setup(p_authority uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  delete from app.emergency_setups where account_id = app.current_account_id() and authority_id = p_authority;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such setup';
  end if;
end
$$;
-- +goose StatementEnd

-- The share envelopes addressed to the current account as a trustee.
-- +goose StatementBegin
create function app.list_emergency_shares()
returns table (account_id uuid, authority_id uuid, idx integer, envelope bytea, threshold integer, wait_seconds bigint)
language sql stable security definer set search_path = app, pg_temp
as $$
  select s.account_id, s.authority_id, s.idx, s.envelope, u.threshold, u.wait_seconds
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.trustee_id = app.current_account_id() and app.may('account.read')
   order by s.account_id, s.authority_id
   limit 256
$$;
-- +goose StatementEnd

-- Stores a request of the current account, a trustee of the setup (EA-11). At most 8 requests per setup that are
-- not vetoed. Returns the server time of the request.
-- +goose StatementBegin
create function app.create_emergency_request(p_id uuid, p_account uuid, p_authority uuid, p_request bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_at timestamptz;
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  if not exists (select 1 from app.emergency_shares s
                  where s.account_id = p_account and s.authority_id = p_authority and s.trustee_id = v_me) then
    raise exception using errcode = 'SY005', message = 'no such setup';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('emergency:' || p_authority::text, 0));
  if (select count(*) from app.emergency_requests r
       where r.account_id = p_account and r.authority_id = p_authority and r.vetoed_at is null) >= 8 then
    raise exception using errcode = 'SY010', message = 'too many requests';
  end if;
  insert into app.emergency_requests (id, account_id, authority_id, requester_id, request)
  values (p_id, p_account, p_authority, v_me, p_request)
  returning created_at into v_at;
  return v_at;
end
$$;
-- +goose StatementEnd

-- Requests against the current account's setups and against setups it holds a share of (EA-20, EA-22), newest
-- first, at most 256.
-- +goose StatementBegin
create function app.list_emergency_requests()
returns table (id uuid, account_id uuid, authority_id uuid, requester_id uuid, request bytea, created_at timestamptz,
               vetoed boolean, wait_seconds bigint)
language sql stable security definer set search_path = app, pg_temp
as $$
  select r.id, r.account_id, r.authority_id, r.requester_id, r.request, r.created_at, r.vetoed_at is not null,
         u.wait_seconds
    from app.emergency_requests r
    join app.emergency_setups u on u.account_id = r.account_id and u.authority_id = r.authority_id
   where app.may('account.read')
     and (r.account_id = app.current_account_id()
          or exists (select 1 from app.emergency_shares s
                      where s.account_id = r.account_id and s.authority_id = r.authority_id
                        and s.trustee_id = app.current_account_id()))
   order by r.created_at desc, r.id
   limit 256
$$;
-- +goose StatementEnd

-- The owner marks a request against its setup as vetoed and deletes its releases (EA-21).
-- +goose StatementBegin
create function app.veto_emergency_request(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.emergency_requests set vetoed_at = coalesce(vetoed_at, now())
   where id = p_id and account_id = app.current_account_id();
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  delete from app.emergency_releases where request_id = p_id;
end
$$;
-- +goose StatementEnd

-- Stores the current account's release for a request (EA-19, EA-27): a listed trustee other than the requester,
-- not vetoed, after the waiting period on the server's clock; once per trustee and request.
-- +goose StatementBegin
create function app.put_emergency_release(p_request uuid, p_envelope bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  r app.emergency_requests%rowtype;
  v_idx integer;
  v_wait bigint;
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select * into r from app.emergency_requests q where q.id = p_request;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  select s.idx, u.wait_seconds into v_idx, v_wait
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.account_id = r.account_id and s.authority_id = r.authority_id and s.trustee_id = v_me;
  if v_idx is null or r.requester_id = v_me then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  if r.vetoed_at is not null or r.created_at + make_interval(secs => v_wait) > now() then
    raise exception using errcode = 'SY002', message = 'vetoed or waiting';
  end if;
  insert into app.emergency_releases (request_id, trustee_id, idx, envelope) values (p_request, v_me, v_idx, p_envelope);
end
$$;
-- +goose StatementEnd

-- The releases of one of the current account's own requests (EA-24).
-- +goose StatementBegin
create function app.list_emergency_releases(p_request uuid)
returns table (trustee_id uuid, idx integer, envelope bytea)
language plpgsql stable security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.read') or not exists (select 1 from app.emergency_requests r
                                                  where r.id = p_request and r.requester_id = app.current_account_id()) then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  return query select x.trustee_id, x.idx, x.envelope from app.emergency_releases x
                where x.request_id = p_request order by x.idx;
end
$$;
-- +goose StatementEnd

-- Sign-in of an emergency authority only while a request passed the waiting period without veto (EA-27).
-- +goose StatementBegin
create or replace function app.signin_authority(p_account uuid, p_authority uuid)
returns table (kind text, bundle bytea)
language sql stable security definer set search_path = app, pg_temp
as $$
  select x.kind, x.bundle from app.authorities x join app.accounts a on a.id = x.account_id
   where x.account_id = p_account and x.id = p_authority and x.removed_at is null and a.disabled_at is null
     and (x.kind <> 'emergency' or app.emergency_open(p_account, p_authority))
$$;
-- +goose StatementEnd

-- Recovery envelopes: also the emergency authority's, under the same condition (EA-27).
-- +goose StatementBegin
create or replace function app.fetch_recovery_envelopes()
returns table (seq bigint, id uuid, recipient bytea, log_seq bigint, payload bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
#variable_conflict use_column
declare
  v_account uuid := app.recovery_account();
begin
  if v_account is null then
    return;
  end if;
  return query
    with hit as (
      select distinct on (e.recipient) e.seq, e.id, e.recipient, e.log_seq, e.payload
        from app.envelopes e
        join app.authorities x on x.account_id = e.account_id and x.kid = e.recipient
       where e.account_id = v_account and x.removed_at is null
         and (x.kind = 'recovery' or (x.kind = 'emergency' and app.emergency_open(v_account, x.id)))
       order by e.recipient, e.log_seq desc nulls last, e.seq desc),
    logged as (
      insert into app.audit_log (actor, table_name, op, row_key, detail)
      select null, 'envelopes', 'FETCH', jsonb_build_object('account_id', v_account, 'id', h.id),
             '{"via": "recovery"}'::jsonb
        from hit h)
    select h.seq, h.id, h.recipient, h.log_seq, h.payload from hit h order by h.seq;
end
$$;
-- +goose StatementEnd

-- A deleted account's setups, shares, requests and releases go with it (05 §15.1).
-- +goose StatementBegin
create function app.emergency_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.emergency_setups where account_id = new.id;
  delete from app.emergency_releases where trustee_id = new.id;
  delete from app.emergency_requests where requester_id = new.id;
  delete from app.emergency_shares where trustee_id = new.id;
  return new;
end
$$;
-- +goose StatementEnd
create trigger accounts_emergency_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null) execute function app.emergency_forget();

create trigger emergency_setups_audit after insert or update or delete on app.emergency_setups
  for each row execute function app.audit('account_id', 'authority_id');
create trigger emergency_shares_audit after insert or update or delete on app.emergency_shares
  for each row execute function app.audit('account_id', 'authority_id', 'trustee_id');
create trigger emergency_requests_audit after insert or update or delete on app.emergency_requests
  for each row execute function app.audit('account_id', 'id');
create trigger emergency_releases_audit after insert or update or delete on app.emergency_releases
  for each row execute function app.audit('request_id', 'trustee_id');

alter table app.emergency_setups   enable row level security;
alter table app.emergency_setups   force  row level security;
alter table app.emergency_shares   enable row level security;
alter table app.emergency_shares   force  row level security;
alter table app.emergency_requests enable row level security;
alter table app.emergency_requests force  row level security;
alter table app.emergency_releases enable row level security;
alter table app.emergency_releases force  row level security;
create policy owner_all on app.emergency_setups   to app_owner using (true) with check (true);
create policy owner_all on app.emergency_shares   to app_owner using (true) with check (true);
create policy owner_all on app.emergency_requests to app_owner using (true) with check (true);
create policy owner_all on app.emergency_releases to app_owner using (true) with check (true);

-- Account logs of linked accounts (EA-28), besides the reads of 05 SH-2.
create policy app_rw_read_emergency on app.log_entries for select to app_rw
  using (log_kind = 'account' and app.may('account.read') and app.emergency_linked(log_id));

grant execute on function
  app.emergency_open(uuid, uuid), app.emergency_linked(uuid),
  app.create_emergency_setup(uuid, integer, bigint, uuid[], integer[], bytea[]), app.delete_emergency_setup(uuid),
  app.list_emergency_shares(), app.create_emergency_request(uuid, uuid, uuid, bytea), app.list_emergency_requests(),
  app.veto_emergency_request(uuid), app.put_emergency_release(uuid, bytea), app.list_emergency_releases(uuid)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
