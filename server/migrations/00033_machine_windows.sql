-- Machine windows (spec/05 MA-7, OI-301), the counterpart of the pairing windows of 00030 (PR-11, OI-39).
--
-- A machine request (app.create_machine_request, public) is stored only while a device of the account has opened
-- the account's machine window (app.open_machine_window, a session with account.write): 10 minutes, at most 8
-- machine requests per window. Without a window nobody can occupy the account's machine-request places, however
-- many addresses they send from. Answering a machine request closes the window (app.close_machine_window, trigger),
-- and so does disabling or deleting the account (app.forget_machine_window, trigger). The window is its own: a
-- pairing window admits no machine request and a machine window no pairing.
--
-- Compatibility: a machine (symbolon machine init) of an older client that asks before the admin's device opened
-- the window is refused (PermissionDenied) and can ask again while the window is open; an older admin client never
-- opens the window, so it no longer approves new machines against this server. Requests stored before this
-- migration stay listed until they expire (10 minutes); they count against no window.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

create table app.machine_windows (
  account_id uuid        primary key references app.accounts,
  opened_at  timestamptz not null default now(),
  expires_at timestamptz not null
);
create index machine_windows_expiry_idx on app.machine_windows (expires_at);

create trigger machine_windows_audit after insert or update or delete on app.machine_windows
  for each row execute function app.audit('account_id');

alter table app.machine_windows enable row level security;
alter table app.machine_windows force  row level security;
create policy owner_all on app.machine_windows to app_owner using (true) with check (true);

-- Opens (or renews) the machine window of the caller's account for 10 minutes: only a session with account.write of
-- an active account. Machine requests stored before count no longer against the window. Returns the expiry.
-- +goose StatementBegin
create function app.open_machine_window() returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_expires timestamptz := now() + interval '10 minutes';
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'account sessions only';
  end if;
  if not exists (select 1 from app.accounts where id = v_me and disabled_at is null and deleted_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  insert into app.machine_windows (account_id, opened_at, expires_at) values (v_me, now(), v_expires)
  on conflict (account_id) do update set opened_at = excluded.opened_at, expires_at = excluded.expires_at;
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Stores a machine request from a machine without a session, only while the account's machine window is open
-- (42501 otherwise, after the unknown-account check), and at most 8 per window.
-- +goose StatementBegin
create or replace function app.create_machine_request(p_id uuid, p_account uuid, p_request bytea, p_poll_hash bytea)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + interval '10 minutes';
  v_opened timestamptz;
begin
  delete from app.pairing_sessions where expires_at <= now();
  delete from app.machine_windows where expires_at <= now();
  if not exists (select 1 from app.accounts where id = p_account and disabled_at is null) then
    raise exception using errcode = 'SY004', message = 'unknown account';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('machine:' || p_account::text, 0));
  select w.opened_at into v_opened from app.machine_windows w where w.account_id = p_account;
  if not found then
    raise exception using errcode = '42501', message = 'no machine window';
  end if;
  if (select count(*) from app.pairing_sessions
       where account_id = p_account and kind = 'machine' and created_at >= v_opened) >= 8 then
    raise exception using errcode = 'SY010', message = 'too many machine requests';
  end if;
  insert into app.pairing_sessions (id, kind, account_id, request, poll_token_hash, expires_at)
  values (p_id, 'machine', p_account, p_request, p_poll_hash, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Closes the account's machine window when one of its machine requests is answered (the runtime role answers with
-- an update and may not delete).
-- +goose StatementBegin
create function app.close_machine_window() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.machine_windows where account_id = new.account_id;
  return null;
end
$$;
-- +goose StatementEnd

create trigger pairing_sessions_close_machine_window after update of completed_at on app.pairing_sessions
  for each row when (new.kind = 'machine' and new.completed_at is not null and old.completed_at is null)
  execute function app.close_machine_window();

-- A disabled or deleted account has no machine window (the erasure and symbolon-admin run as the owner).
-- +goose StatementBegin
create function app.forget_machine_window() returns trigger
language plpgsql set search_path = app, pg_temp
as $$
begin
  delete from app.machine_windows where account_id = new.id;
  return null;
end
$$;
-- +goose StatementEnd

create trigger accounts_forget_machine_window after update of disabled_at, deleted_at on app.accounts
  for each row when (new.disabled_at is not null or new.deleted_at is not null)
  execute function app.forget_machine_window();

revoke execute on function app.close_machine_window(), app.forget_machine_window() from public;
grant execute on function app.open_machine_window() to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
