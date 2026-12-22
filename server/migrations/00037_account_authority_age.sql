-- Who may delete an account, and what the owner sees of the registered authorities (spec/05 AD-1, spec/02 LC-2).
--
-- RegisterAuthority is a claim of a signed-in session (02 LC-1): the server cannot read the account log. A session
-- alone could therefore register an authority of its own and sign the deletion request with it; the fresh signature
-- AD-1 asks for proved nothing about the owner's devices. Now the database decides which authority may delete: a device or passkey
-- authority (no recovery and no emergency authority) that is active and was registered at least 7 days ago, or with
-- the account. For 7 days the owner's clients can warn about an authority the account log does not list
-- (AuthService.ListAuthorities) and revoke it.
--
-- The time of the registration is the database's: app_rw loses the right to write created_at (and every other column
-- it never writes) of authorities and credentials. The founding authority is the one whose row app.create_account's
-- transaction wrote: both rows carry that transaction's now(), and no later transaction can.
--
-- A passkey credential names the authority it belongs to when the ceremony begins, before that authority is
-- registered (05 SK-4). A credential for an authority that is registered already, or that has a credential, is refused:
-- it would sign in under the name of the owner's own passkey.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

revoke insert, update on app.authorities, app.webauthn_credentials from app_rw;
grant insert (account_id, id, kind, kid, bundle), update (removed_at) on app.authorities to app_rw;
grant insert (credential_id, account_id, authority_id, credential), update (removed_at) on app.webauthn_credentials
  to app_rw;

-- When the current account's authority may delete the account (AD-1): the account's creation for its founding
-- authority, 7 days after the registration for another device or passkey authority. Null for every other kind and
-- for an unknown or removed authority. Runs with the caller's rights (own rows only).
-- +goose StatementBegin
create function app.deletion_allowed_from(p_authority uuid) returns timestamptz
language sql stable set search_path = app, pg_temp
as $$
  select case when x.created_at = a.created_at then a.created_at else x.created_at + interval '7 days' end
    from app.authorities x join app.accounts a on a.id = x.account_id
   where x.account_id = app.current_account_id() and x.id = p_authority and x.removed_at is null
     and x.kind in ('device', 'passkey')
$$;
-- +goose StatementEnd

-- Deletes the current account. The caller verified the signature of p_authority over the deletion request; whether
-- that authority may delete is decided here, after the account row is locked (the order of the erasure). A
-- revocation in progress is waited for. SY012 while the authority is too young.
-- An account is deleted rarely; an old binary beside this schema refuses it until it is replaced (deliberate: the old
-- function deletes without the check).
-- squawk-ignore ban-drop-function
drop function app.delete_own_account();
-- +goose StatementBegin
create function app.delete_own_account(p_authority uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me   uuid := app.current_account_id();
  v_from timestamptz;
begin
  if v_me is null or app.may('account.write') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  perform 1 from app.accounts where id = v_me for update;
  perform 1 from app.authorities where account_id = v_me and id = p_authority for share;
  v_from := app.deletion_allowed_from(p_authority);
  if v_from is null then
    raise exception using errcode = '42501', message = 'not a device or passkey authority of the account';
  end if;
  if v_from > now() then
    raise exception using errcode = 'SY012', message = 'the authority was registered less than 7 days ago';
  end if;
  perform app.erase_account(v_me);
end
$$;
-- +goose StatementEnd

-- Refuses a credential for an authority that is registered or has a credential (see above).
-- +goose StatementBegin
create function app.check_credential_authority() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('credentials:' || new.account_id::text, 0));
  if exists (select 1 from app.authorities a where a.account_id = new.account_id and a.id = new.authority_id)
     or exists (select 1 from app.webauthn_credentials c
                 where c.account_id = new.account_id and c.authority_id = new.authority_id) then
    raise exception using errcode = '23505', message = 'the authority is registered or has a credential';
  end if;
  return new;
end
$$;
-- +goose StatementEnd
create trigger webauthn_credentials_authority before insert on app.webauthn_credentials
  for each row when (new.authority_id is not null) execute function app.check_credential_authority();

grant execute on function app.deletion_allowed_from(uuid), app.delete_own_account(uuid) to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
