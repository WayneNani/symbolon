-- Emergency access: listings that nobody can crowd out, one setup per account, trustees only among connected accounts
-- (spec/12 EA-27, EA-28, EA-32, EA-33).
--
-- 1. Listing. The requests against the own account and those the account sees as a trustee came in one list, newest first,
--    cut at 256 without a sign of it. Anyone can name an account as a trustee, so requests of strangers could push a
--    request against the own account out of the owner's sight. Now a caller asks for the two kinds separately and
--    pages through both and through its shares; the share of one owner can be asked for directly. A client from
--    before gets the requests against its own account first.
-- 2. One setup per account. The log knows one active emergency authority (03 AL-13); the server took a setup for every
--    registered emergency authority. A new setup now clears the setups of revoked authorities (a deletion that never
--    arrived) and is refused while another one is in force. Accounts that hold more than one keep them: no constraint
--    is added that existing rows could fail.
-- 3. Trustees. A setup lets owner and trustees read each other's account logs (EA-28), so naming a stranger as a
--    trustee opened the stranger's log. A trustee must now be an account whose current log the owner can read in full
--    already. Honest clients need that log before the setup anyway (EA-5).
-- 4. Veto. Sessions the emergency authority opened end with the last open request (EA-27 only stopped new ones).

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- Whether the current account can read the whole current account log of another account: by a common vault or org
-- (05 SH-2), by a live setup (EA-28) or as a former co-member while nothing was added since (SH-2a, SH-2b).
-- +goose StatementBegin
create function app.account_log_readable(p_account uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select app.may_read_account(p_account) or app.emergency_linked(p_account)
      or coalesce((select max(e.seq) from app.log_entries e where e.log_kind = 'account' and e.log_id = p_account)
                  < app.former_peer_upto(p_account), false)
$$;
-- +goose StatementEnd

-- Stores a setup of the current account (EA-7) for a registered, active emergency authority of it. Unknown, deleted
-- and unconnected trustees get the same answer.
-- +goose StatementBegin
create or replace function app.create_emergency_setup(p_authority uuid, p_threshold integer, p_wait bigint,
                                                      p_trustees uuid[], p_idx integer[], p_envelopes bytea[])
returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('emergency-setup:' || v_me::text, 0));
  if not exists (select 1 from app.authorities x
                  where x.account_id = v_me and x.id = p_authority and x.kind = 'emergency' and x.removed_at is null) then
    raise exception using errcode = 'SY002', message = 'no such emergency authority';
  end if;
  if cardinality(p_trustees) < p_threshold or v_me = any(p_trustees)
     or exists (select 1 from unnest(p_trustees) as t(id)
                 where not exists (select 1 from app.accounts a where a.id = t.id and a.deleted_at is null)
                    or not app.account_log_readable(t.id)) then
    raise exception using errcode = 'SY002', message = 'invalid trustees';
  end if;
  delete from app.emergency_setups s
   where s.account_id = v_me
     and not exists (select 1 from app.authorities x
                      where x.account_id = v_me and x.id = s.authority_id and x.removed_at is null);
  if exists (select 1 from app.emergency_setups s where s.account_id = v_me) then
    raise exception using errcode = '23505', message = 'the account has an emergency setup';
  end if;
  insert into app.emergency_setups (account_id, authority_id, threshold, wait_seconds)
  values (v_me, p_authority, p_threshold, p_wait);
  insert into app.emergency_shares (account_id, authority_id, trustee_id, idx, envelope)
  select v_me, p_authority, t.trustee, t.idx, t.envelope
    from unnest(p_trustees, p_idx, p_envelopes) as t(trustee, idx, envelope);
end
$$;
-- +goose StatementEnd

-- The share envelopes addressed to the current account as a trustee, of one owner if p_owner is given, ordered by
-- owner and authority after the given pair.
-- squawk-ignore ban-drop-function
drop function app.list_emergency_shares();
-- +goose StatementBegin
create function app.list_emergency_shares(p_owner uuid, p_after_owner uuid, p_after_authority uuid, p_limit integer)
returns table (account_id uuid, authority_id uuid, idx integer, envelope bytea, threshold integer, wait_seconds bigint)
language sql stable security definer set search_path = app, pg_temp
as $$
  select s.account_id, s.authority_id, s.idx, s.envelope, u.threshold, u.wait_seconds
    from app.emergency_shares s
    join app.emergency_setups u on u.account_id = s.account_id and u.authority_id = s.authority_id
   where s.trustee_id = app.current_account_id() and app.may('account.read')
     and (p_owner is null or s.account_id = p_owner)
     and (p_after_owner is null or (s.account_id, s.authority_id) > (p_after_owner, p_after_authority))
   order by s.account_id, s.authority_id
   limit p_limit
$$;
-- +goose StatementEnd

-- Open requests (EA-20, EA-22, EA-31) against the current account's setups (p_scope 'own') or against setups of
-- others it holds a share of ('trustee'), each ordered by id after p_after; 'all' is the list of clients from before:
-- the own ones first, then the newest.
-- squawk-ignore ban-drop-function
drop function app.list_emergency_requests();
-- +goose StatementBegin
create function app.list_emergency_requests(p_scope text, p_after uuid, p_limit integer)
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
     and ((p_scope in ('own', 'all') and r.account_id = app.current_account_id())
          or (p_scope in ('trustee', 'all') and exists (
                select 1 from app.emergency_shares s
                 where s.account_id = r.account_id and s.authority_id = r.authority_id
                   and s.trustee_id = app.current_account_id())))
     and (p_after is null or r.id > p_after)
   order by case when p_scope = 'all' then r.account_id <> app.current_account_id() end,
            case when p_scope = 'all' then r.created_at end desc, r.id
   limit p_limit
$$;
-- +goose StatementEnd

-- The owner marks a request against its setup as vetoed and deletes its releases (EA-21). When no request keeps the
-- emergency authority's sign-in open (EA-27), its sessions end.
-- +goose StatementBegin
create or replace function app.veto_emergency_request(p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_authority uuid;
begin
  if not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.emergency_requests set vetoed_at = coalesce(vetoed_at, now())
   where id = p_id and account_id = v_me
  returning authority_id into v_authority;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
  delete from app.emergency_releases where request_id = p_id;
  if not app.emergency_open(v_me, v_authority) then
    update app.sessions set revoked_at = now()
     where account_id = v_me and authority_id = v_authority and revoked_at is null;
  end if;
end
$$;
-- +goose StatementEnd

grant execute on function app.list_emergency_shares(uuid, uuid, uuid, integer),
  app.list_emergency_requests(text, uuid, integer) to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
