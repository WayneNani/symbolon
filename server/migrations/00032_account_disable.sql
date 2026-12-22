-- Operators disable and enable accounts (symbolon-admin account disable/enable; spec/05 SV-5, OI-299).
--
-- The server refuses a disabled account at sign-in, ResolveAccount, the recovery fetch and every session (SV-5), but
-- until now only app.erase_account set accounts.disabled_at. app.operator_set_account_disabled is the owner's way to
-- set and clear it. Disabling ends every session of the account at once (machine sessions included: they carry the
-- owner's account) and records the operator action in app.audit_log, next to the row the audit trigger of
-- app.accounts writes; the pairing window goes through its trigger (00030). Enabling clears the mark only: the ended
-- sessions stay ended, and a deleted account never comes back (its tombstone keeps disabled_at, AD-5). The function
-- runs with the caller's rights; app_rw cannot execute it (default privileges of 00001).

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- Sets (p_disabled) or clears the disabled mark of an account that is not deleted. Returns whether the mark changed
-- and how many sessions ended. Raises SY004 for an unknown or deleted account.
-- +goose StatementBegin
create function app.operator_set_account_disabled(p_account uuid, p_disabled boolean)
returns table (changed boolean, ended bigint)
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_disabled boolean;
  v_ended bigint := 0;
begin
  select a.disabled_at is not null into v_disabled from app.accounts a
   where a.id = p_account and a.deleted_at is null for update;
  if not found then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  if p_disabled then
    update app.sessions set revoked_at = now() where account_id = p_account and revoked_at is null;
    get diagnostics v_ended = row_count;
  end if;
  if v_disabled = p_disabled then
    return query select false, v_ended;
    return;
  end if;
  update app.accounts set disabled_at = case when p_disabled then now() end where id = p_account;
  insert into app.audit_log (actor, table_name, op, row_key)
  values (null, 'accounts', case when p_disabled then 'DISABLE' else 'ENABLE' end, jsonb_build_object('id', p_account));
  return query select true, v_ended;
end
$$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '5s';
drop function app.operator_set_account_disabled(uuid, boolean);
