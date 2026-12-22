-- Sign-ins, rendezvous responses and push pings of a disabled account (spec/05 SV-5, PR-5, spec/17 NT-15).
--
-- A sign-in spans several transactions: the server reads the authority, credential or machine (only of an active
-- account), verifies the signature and then creates the session. Disabling (00032) ends the sessions that exist at
-- that moment, so a session created right after it stayed valid in the table: unusable while the account is disabled
-- (app.session_by_token), but alive again as soon as the operator enables the account. Now app.create_session and
-- app.create_machine_session check the account themselves, on its locked row: a session either exists before the
-- disable, which then ends it, or is not created. A response to a pairing or machine request is not handed out while
-- the account is disabled (the answer is that of an unknown request; the request keeps its own expiry), and the
-- notifier leaves the account's subscriptions marked, so a ping goes out after the account is enabled.
--
-- Lock order: the account row comes first everywhere (sign-in, disable 00032, erasure 00009). app.record_credential_use,
-- the first statement of a passkey login, therefore locks the account too: it used to lock the credential row and
-- then, through the foreign key of the new session, the account, the opposite order of the erasure. FOR SHARE does not
-- block other sign-ins and conflicts with the FOR UPDATE of disable and erasure.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- Locks the row of an active account until the end of the transaction; SY004 for an unknown, disabled or deleted one.
-- Called only from definer functions.
-- +goose StatementBegin
create function app.lock_active_account(p_account uuid) returns void
language plpgsql set search_path = app, pg_temp
as $$
begin
  perform 1 from app.accounts where id = p_account and disabled_at is null for share;
  if not found then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
end
$$;
-- +goose StatementEnd

-- Stores the updated counters and flags after a successful assertion (body of 00001, after the account lock).
-- +goose StatementBegin
create or replace function app.record_credential_use(p_account uuid, p_credential_id bytea, p_credential jsonb)
returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform app.lock_active_account(p_account);
  update app.webauthn_credentials set credential = p_credential, last_used_at = now()
   where account_id = p_account and credential_id = p_credential_id and removed_at is null;
end
$$;
-- +goose StatementEnd

-- Creates a session bound to a session public key (body of 00002, after the account lock).
-- +goose StatementBegin
create or replace function app.create_session(p_token_hash bytea, p_account uuid, p_method text, p_authority uuid,
                                   p_credential bytea, p_session_key bytea, p_privileges text[], p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '7 days');
begin
  if cardinality(p_privileges) = 0
     or not p_privileges <@ (select array_agg(code) from app.privileges) then
    raise exception using errcode = 'SY002', message = 'unknown privilege';
  end if;
  perform app.lock_active_account(p_account);
  insert into app.sessions (token_hash, account_id, method, authority_id, credential_id, session_key, privileges,
                            expires_at)
  values (p_token_hash, p_account, p_method, p_authority, p_credential, p_session_key, p_privileges, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Creates a machine session (body of 00024, after the account lock).
-- +goose StatementBegin
create or replace function app.create_machine_session(p_token_hash bytea, p_account uuid, p_machine uuid,
                                                      p_session_key bytea, p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '7 days');
begin
  perform app.lock_active_account(p_account);
  insert into app.sessions (token_hash, account_id, method, machine_id, session_key, privileges, expires_at)
  values (p_token_hash, p_account, 'machine', p_machine, p_session_key, array['machine.read', 'agent.request'],
          v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Returns the response once it exists and deletes the session (body of 00004). The account is locked before the
-- request, in the order of the erasure; for a disabled account the answer is that of an unknown request.
-- +goose StatementBegin
create or replace function app.take_rendezvous_response(p_kind text, p_id uuid, p_poll_hash bytea)
returns table (ready boolean, response bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_response bytea;
begin
  perform 1 from app.accounts a
   where a.id = (select s.account_id from app.pairing_sessions s where s.id = p_id) and a.disabled_at is null for share;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such session';
  end if;
  select s.response into v_response from app.pairing_sessions s
   where s.id = p_id and s.kind = p_kind and s.poll_token_hash = p_poll_hash and s.expires_at > now()
     and (p_kind in ('pairing', 'machine') or s.account_id = app.current_account_id())
   for update;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such session';
  end if;
  if v_response is null then
    return query select false, null::bytea;
    return;
  end if;
  delete from app.pairing_sessions where id = p_id;
  return query select true, v_response;
end
$$;
-- +goose StatementEnd

-- The notifier's claim (body of 00016), only for subscriptions of active accounts: the marks of a disabled account
-- stay as they are.
-- +goose StatementBegin
create or replace function app.claim_push(p_delay interval, p_interval interval, p_limit integer)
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
      join app.push_subscriptions s on s.id = d.subscription_id
      join app.accounts a on a.id = s.account_id
     where d.queued_at <= now() - p_delay
       and (d.sent_at is null or d.sent_at <= now() - p_interval)
       and (d.not_before is null or d.not_before <= now())
       and a.disabled_at is null
     order by d.queued_at
     limit least(greatest(p_limit, 0), 256)
       for update of d skip locked
  ), u as (
    update app.push_delivery d set queued_at = null, sent_at = now(), not_before = null
      from c where d.subscription_id = c.subscription_id
    returning d.subscription_id
  )
  select s.id, s.endpoint, s.p256dh, s.auth from app.push_subscriptions s join u on u.subscription_id = s.id;
end
$$;
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
