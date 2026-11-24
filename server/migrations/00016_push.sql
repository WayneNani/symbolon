-- Notifications without content (spec/17-notifications.md, AP 3.8; phase 3).
--
-- A device authority that opted in stores one push subscription (endpoint, p256dh, auth of RFC 8291). Writes that
-- create an object an account can read (NT-1) mark the subscriptions of that account's devices pending, in the same
-- transaction, except the subscription of the writing device (NT-3). The server's notifier claims pending
-- subscriptions without an account identity, sends one constant, encrypted ping per subscription and reports the
-- outcome (NT-15). A pending mark is a flag, so any number of writes before the ping is sent makes one ping.
--
-- Endpoint and keys are sensitive (they let anyone wake the device): the runtime role reads them only through the
-- claim. The delivery bookkeeping lives in its own table that the runtime role cannot touch at all; it changes on
-- every write and every ping and carries no content, so it is not audited (the subscription itself is).
--
-- Numbering: 00017 leaves 00016 to AP 3.9 (request links, in flight); renumber if the branches land in another
-- order.

-- +goose Up
create table app.push_subscriptions (
  id           uuid        primary key default gen_random_uuid(),
  account_id   uuid        not null,
  authority_id uuid        not null,
  endpoint     text        not null check (octet_length(endpoint) between 1 and 1000),
  p256dh       bytea       not null check (octet_length(p256dh) = 65),
  auth         bytea       not null check (octet_length(auth) = 16),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  constraint push_subscriptions_device_key unique (account_id, authority_id),
  constraint push_subscriptions_authority_fkey foreign key (account_id, authority_id)
    references app.authorities (account_id, id) on delete cascade
);
comment on column app.push_subscriptions.endpoint is 'sensitive: push resource URL, read only by app.claim_push';
comment on column app.push_subscriptions.p256dh is 'sensitive: subscription key, read only by app.claim_push';
comment on column app.push_subscriptions.auth is 'sensitive: subscription secret, read only by app.claim_push';

create table app.push_delivery (
  subscription_id uuid        primary key references app.push_subscriptions on delete cascade,
  queued_at       timestamptz, -- pending since (null: nothing pending)
  sent_at         timestamptz, -- last ping sent
  not_before      timestamptz, -- deferred by a 429 of the push service
  failures        integer     not null default 0 check (failures >= 0)
);
create index push_delivery_queued_idx on app.push_delivery (queued_at) where queued_at is not null;

-- The authority of the current session (05 §17), or null (WebAuthn, machine and anonymous requests).
-- +goose StatementBegin
create function app.current_authority_id() returns uuid
language sql stable set search_path = app, pg_temp
as $$ select nullif(current_setting('app.authority_id', true), '')::uuid $$;
-- +goose StatementEnd

-- Marks the subscriptions of the given accounts pending, except the writing device's (NT-1, NT-3). Internal: only
-- the trigger below calls it.
-- +goose StatementBegin
create function app.push_queue_accounts(p_accounts uuid[]) returns void
language sql security definer set search_path = app, pg_temp
as $$
  update app.push_delivery d set queued_at = now()
    from app.push_subscriptions s
   where d.subscription_id = s.id and d.queued_at is null and s.account_id = any (p_accounts)
     and s.authority_id is distinct from app.current_authority_id()
$$;
-- +goose StatementEnd

-- One trigger function for every write of NT-1 (and the removal of an authority's subscription, NT-11). Which
-- accounts can read the new object follows the server-side mirror (memberships, emergency setups).
-- +goose StatementBegin
create function app.push_on_write() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_accounts uuid[];
begin
  case tg_table_name
    when 'log_entries' then
      if new.log_kind = 'account' then
        v_accounts := array[new.log_id];
      elsif new.log_kind = 'vault' then
        select array_agg(m.account_id) into v_accounts from app.vault_members m where m.vault_id = new.log_id;
      else
        select array_agg(m.account_id) into v_accounts from app.org_members m where m.org_id = new.log_id;
      end if;
    when 'vault_heads' then
      select array_agg(m.account_id) into v_accounts from app.vault_members m where m.vault_id = new.vault_id;
    when 'vault_members', 'org_members', 'envelopes', 'vault_envelopes', 'pairing_sessions' then
      v_accounts := array[new.account_id];
    when 'emergency_shares' then
      v_accounts := array[new.trustee_id];
    when 'emergency_requests' then
      select array_agg(s.trustee_id) || new.account_id || new.requester_id into v_accounts
        from app.emergency_shares s where s.account_id = new.account_id and s.authority_id = new.authority_id;
    when 'emergency_releases' then
      select array[r.requester_id] into v_accounts from app.emergency_requests r where r.id = new.request_id;
    when 'access_requests' then
      select array_agg(m.account_id) into v_accounts from app.vault_members m
       where m.vault_id = new.vault_id and m.role = 'admin';
    when 'org_proposals', 'org_approvals' then
      select array_agg(m.account_id) into v_accounts from app.org_members m
       where m.org_id = new.org_id and m.role in ('owner', 'admin');
    when 'authorities' then
      delete from app.push_subscriptions where account_id = new.account_id and authority_id = new.id;
      return null;
  end case;
  perform app.push_queue_accounts(v_accounts);
  return null;
end
$$;
-- +goose StatementEnd

create trigger log_entries_push after insert on app.log_entries
  for each row execute function app.push_on_write();
create trigger vault_heads_push after insert on app.vault_heads
  for each row execute function app.push_on_write();
create trigger vault_members_push after insert on app.vault_members
  for each row execute function app.push_on_write();
create trigger org_members_push after insert on app.org_members
  for each row execute function app.push_on_write();
create trigger envelopes_push after insert on app.envelopes
  for each row execute function app.push_on_write();
create trigger vault_envelopes_push after insert on app.vault_envelopes
  for each row execute function app.push_on_write();
-- Only confirmation requests: pairing rendezvous are created without a session (NT-2).
create trigger pairing_sessions_push after insert on app.pairing_sessions
  for each row when (new.kind = 'confirm') execute function app.push_on_write();
create trigger emergency_shares_push after insert on app.emergency_shares
  for each row execute function app.push_on_write();
create trigger emergency_requests_push after insert on app.emergency_requests
  for each row execute function app.push_on_write();
create trigger emergency_requests_veto_push after update of vetoed_at on app.emergency_requests
  for each row when (old.vetoed_at is null and new.vetoed_at is not null) execute function app.push_on_write();
create trigger emergency_releases_push after insert on app.emergency_releases
  for each row execute function app.push_on_write();
create trigger access_requests_push after insert on app.access_requests
  for each row execute function app.push_on_write();
create trigger org_proposals_push after insert on app.org_proposals
  for each row execute function app.push_on_write();
create trigger org_approvals_push after insert or update on app.org_approvals
  for each row execute function app.push_on_write();
create trigger authorities_push after update of removed_at on app.authorities
  for each row when (new.removed_at is not null) execute function app.push_on_write();

-- Stores or replaces the subscription of the session's device authority (NT-7). An unchanged subscription changes
-- nothing (the app re-registers after every unlock, NT-10); a changed one starts with a clean delivery state.
-- +goose StatementBegin
create function app.register_push(p_endpoint text, p_p256dh bytea, p_auth bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_account   uuid := app.current_account_id();
  v_authority uuid := app.current_authority_id();
  v_id        uuid;
begin
  if not app.may('account.write') or v_account is null then
    raise exception using errcode = '42501', message = 'device session required';
  end if;
  if not exists (select 1 from app.authorities a where a.account_id = v_account and a.id = v_authority
                    and a.kind = 'device' and a.removed_at is null) then
    raise exception using errcode = '42501', message = 'device session required';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('push:' || v_account::text, 0));
  select s.id into v_id from app.push_subscriptions s where s.account_id = v_account and s.authority_id = v_authority;
  if v_id is null then
    if (select count(*) from app.push_subscriptions where account_id = v_account) >= 32 then
      raise exception using errcode = 'SY010', message = 'too many push subscriptions';
    end if;
    insert into app.push_subscriptions (account_id, authority_id, endpoint, p256dh, auth)
    values (v_account, v_authority, p_endpoint, p_p256dh, p_auth) returning id into v_id;
    insert into app.push_delivery (subscription_id) values (v_id);
    return;
  end if;
  update app.push_subscriptions
     set endpoint = p_endpoint, p256dh = p_p256dh, auth = p_auth, updated_at = now()
   where id = v_id and (endpoint, p256dh, auth) is distinct from (p_endpoint, p_p256dh, p_auth);
  if found then
    update app.push_delivery set queued_at = null, sent_at = null, not_before = null, failures = 0
     where subscription_id = v_id;
  end if;
end
$$;
-- +goose StatementEnd

-- Deletes the subscription of the session's device authority, if any (NT-6).
-- +goose StatementBegin
create function app.unregister_push() returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('account.write') or app.current_account_id() is null then
    raise exception using errcode = '42501', message = 'device session required';
  end if;
  delete from app.push_subscriptions
   where account_id = app.current_account_id() and authority_id = app.current_authority_id();
end
$$;
-- +goose StatementEnd

-- The notifier's claim (NT-15, NT-16): at most p_limit subscriptions whose mark is at least p_delay old, whose last
-- ping is at least p_interval old and that are not deferred; their marks are cleared and sent_at set. Only in a
-- transaction without an account or machine identity (the server's background task, never a request).
-- +goose StatementBegin
create function app.claim_push(p_delay interval, p_interval interval, p_limit integer)
returns table (id uuid, endpoint text, p256dh bytea, auth bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'notifier only';
  end if;
  return query
  with c as (
    select d.subscription_id from app.push_delivery d
     where d.queued_at <= now() - p_delay
       and (d.sent_at is null or d.sent_at <= now() - p_interval)
       and (d.not_before is null or d.not_before <= now())
     order by d.queued_at
     limit least(greatest(p_limit, 0), 256)
       for update skip locked
  ), u as (
    update app.push_delivery d set queued_at = null, sent_at = now(), not_before = null
      from c where d.subscription_id = c.subscription_id
    returning d.subscription_id
  )
  select s.id, s.endpoint, s.p256dh, s.auth from app.push_subscriptions s join u on u.subscription_id = s.id;
end
$$;
-- +goose StatementEnd

-- Records the outcome of a ping (NT-15): 'ok' resets the failure count, 'gone' deletes the subscription, 'deferred'
-- defers the next ping by p_seconds (at most one hour), 'failed' counts a failure and deletes the subscription at 16
-- consecutive failures. Notifier only, like app.claim_push.
-- +goose StatementBegin
create function app.push_result(p_id uuid, p_outcome text, p_seconds integer) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if nullif(current_setting('app.account_id', true), '') is not null
     or nullif(current_setting('app.machine_id', true), '') is not null then
    raise exception using errcode = '42501', message = 'notifier only';
  end if;
  case p_outcome
    when 'ok' then
      update app.push_delivery set failures = 0 where subscription_id = p_id;
    when 'gone' then
      delete from app.push_subscriptions where id = p_id;
    when 'deferred' then
      update app.push_delivery
         set not_before = now() + make_interval(secs => least(greatest(p_seconds, 1), 3600))
       where subscription_id = p_id;
    when 'failed' then
      update app.push_delivery set failures = failures + 1 where subscription_id = p_id;
      delete from app.push_subscriptions s
       using app.push_delivery d where d.subscription_id = s.id and s.id = p_id and d.failures >= 16;
    else
      raise exception using errcode = 'SY002', message = 'unknown outcome';
  end case;
end
$$;
-- +goose StatementEnd

create trigger push_subscriptions_audit after insert or update or delete on app.push_subscriptions
  for each row execute function app.audit('account_id', 'authority_id');

alter table app.push_subscriptions enable row level security;
alter table app.push_subscriptions force  row level security;
alter table app.push_delivery      enable row level security;
alter table app.push_delivery      force  row level security;
create policy owner_all on app.push_subscriptions to app_owner using (true) with check (true);
create policy owner_all on app.push_delivery to app_owner using (true) with check (true);
create policy app_rw_read on app.push_subscriptions for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));

grant select (id, account_id, authority_id, created_at, updated_at) on app.push_subscriptions to app_rw;
grant execute on function
  app.current_authority_id(), app.register_push(text, bytea, bytea), app.unregister_push(),
  app.claim_push(interval, interval, integer), app.push_result(uuid, text, integer)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
