-- Emergency access: limits per requester and request expiry (spec/12 EA-31; review of AP 3.6).
--
-- 00013 capped the requests of a setup at 8 that are not vetoed, and requests never expired: one malicious trustee
-- could file 8 requests and lock every other trustee out of the setup for good. Now a request is open from its
-- creation until the waiting period plus the release window (30 days) has passed; after that the server lists it no
-- more, accepts no release for it and does not count it for the emergency authority's sign-in gate (EA-27). Each
-- trustee has at most 2 open, not vetoed requests per setup (one more for a new request after a rotation, EA-30);
-- there is no cap per setup beyond that (at most 16 trustees). Honest clients refuse a release after their own
-- first sight plus the waiting period plus the release window as well (EA-31). Numbered 00018: 00015 is the
-- access requests of AP 3.10, 00016 the notifications and 00017 the request links (merge order agreed); renumber if
-- the merge order changes.

-- +goose Up

-- Whether a request created at p_created of a setup with waiting period p_wait is still open (EA-31).
-- +goose StatementBegin
create function app.emergency_live(p_created timestamptz, p_wait bigint) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select now() < p_created + make_interval(secs => p_wait + 2592000)
$$;
-- +goose StatementEnd

-- Whether a request of the setup passed the waiting period without veto and is not expired (EA-27, EA-31).
-- +goose StatementBegin
create or replace function app.emergency_open(p_account uuid, p_authority uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.emergency_requests r
                   join app.emergency_setups s on s.account_id = r.account_id and s.authority_id = r.authority_id
                  where r.account_id = p_account and r.authority_id = p_authority and r.vetoed_at is null
                    and r.created_at + make_interval(secs => s.wait_seconds) <= now()
                    and app.emergency_live(r.created_at, s.wait_seconds))
$$;
-- +goose StatementEnd

-- Stores a request of the current account, a trustee of the setup (EA-11). At most 2 open requests per requester
-- and setup that are not vetoed (EA-31). Returns the server time of the request.
-- +goose StatementBegin
create or replace function app.create_emergency_request(p_id uuid, p_account uuid, p_authority uuid, p_request bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_wait bigint;
  v_at timestamptz;
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select u.wait_seconds into v_wait
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.account_id = p_account and s.authority_id = p_authority and s.trustee_id = v_me;
  if v_wait is null then
    raise exception using errcode = 'SY005', message = 'no such setup';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('emergency:' || p_authority::text, 0));
  if (select count(*) from app.emergency_requests r
       where r.account_id = p_account and r.authority_id = p_authority and r.requester_id = v_me
         and r.vetoed_at is null and app.emergency_live(r.created_at, v_wait)) >= 2 then
    raise exception using errcode = 'SY010', message = 'too many open requests';
  end if;
  insert into app.emergency_requests (id, account_id, authority_id, requester_id, request)
  values (p_id, p_account, p_authority, v_me, p_request)
  returning created_at into v_at;
  return v_at;
end
$$;
-- +goose StatementEnd

-- Open requests against the current account's setups and against setups it holds a share of (EA-20, EA-22, EA-31),
-- newest first, at most 256.
-- +goose StatementBegin
create or replace function app.list_emergency_requests()
returns table (id uuid, account_id uuid, authority_id uuid, requester_id uuid, request bytea, created_at timestamptz,
               vetoed boolean, wait_seconds bigint)
language sql stable security definer set search_path = app, pg_temp
as $$
  select r.id, r.account_id, r.authority_id, r.requester_id, r.request, r.created_at, r.vetoed_at is not null,
         u.wait_seconds
    from app.emergency_requests r
    join app.emergency_setups u on u.account_id = r.account_id and u.authority_id = r.authority_id
   where app.may('account.read')
     and app.emergency_live(r.created_at, u.wait_seconds)
     and (r.account_id = app.current_account_id()
          or exists (select 1 from app.emergency_shares s
                      where s.account_id = r.account_id and s.authority_id = r.authority_id
                        and s.trustee_id = app.current_account_id()))
   order by r.created_at desc, r.id
   limit 256
$$;
-- +goose StatementEnd

-- Stores the current account's release for a request (EA-19, EA-27, EA-31): a listed trustee other than the
-- requester, not vetoed, after the waiting period on the server's clock and before the request expired; once per
-- trustee and request.
-- +goose StatementBegin
create or replace function app.put_emergency_release(p_request uuid, p_envelope bytea) returns void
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
  if r.vetoed_at is not null or r.created_at + make_interval(secs => v_wait) > now()
     or not app.emergency_live(r.created_at, v_wait) then
    raise exception using errcode = 'SY002', message = 'vetoed, waiting or expired';
  end if;
  insert into app.emergency_releases (request_id, trustee_id, idx, envelope) values (p_request, v_me, v_idx, p_envelope);
end
$$;
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
