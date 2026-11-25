-- AI agents: approval per use (spec/23-ai-agents.md §3.1, AP 4.6).
--
-- An agent is a machine of the account (spec/23 AG-1). Its session may store requests (privilege agent.request):
-- an opaque SC envelope to the account identity, kept for at most 10 minutes, at most 4 open per machine and 32 per
-- account. The account's devices list the open requests and store one decision per request (an opaque SC envelope
-- to the agent's bundle); the requesting machine fetches it. Nothing here is a security decision: the devices and
-- the agent check everything against their validated logs and the agent record (spec/23 AG-9, AG-12).
--
-- Numbered 00024: 00023 is the broker (AP 4.1).

-- +goose Up
insert into app.privileges (code) values ('agent.request');

create table app.agent_requests (
  id          uuid  primary key,
  account_id  uuid  not null references app.accounts,
  machine_id  uuid  not null references app.machines on delete cascade,
  envelope    bytea not null check (octet_length(envelope) between 1 and 16384),
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  decision    bytea check (octet_length(decision) between 1 and 131072),
  decided_at  timestamptz,
  constraint agent_requests_decided check ((decision is null) = (decided_at is null))
);
create index agent_requests_account_idx on app.agent_requests (account_id, created_at);
create index agent_requests_machine_idx on app.agent_requests (machine_id);
create index agent_requests_expiry_idx on app.agent_requests (expires_at);
comment on column app.agent_requests.envelope is 'sensitive: ciphertext, read only through app.list_agent_requests';
comment on column app.agent_requests.decision is 'sensitive: ciphertext, read only through app.get_agent_decision';

-- Machine sessions may also ask (spec/23 AG-2).
-- +goose StatementBegin
create or replace function app.create_machine_session(p_token_hash bytea, p_account uuid, p_machine uuid,
                                                      p_session_key bytea, p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '7 days');
begin
  insert into app.sessions (token_hash, account_id, method, machine_id, session_key, privileges, expires_at)
  values (p_token_hash, p_account, 'machine', p_machine, p_session_key, array['machine.read', 'agent.request'],
          v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Deletes at most 100 expired requests, decided or not (spec/23 §3.1).
-- +goose StatementBegin
create function app.purge_agent_requests() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_deleted integer;
begin
  delete from app.agent_requests
   where id in (select r.id from app.agent_requests r where r.expires_at <= now() order by r.expires_at limit 100);
  get diagnostics v_deleted = row_count;
  return v_deleted;
end
$$;
-- +goose StatementEnd

-- Stores an open request of the current machine (AG-8): at most 4 open per machine, 32 per account.
-- +goose StatementBegin
create function app.create_agent_request(p_id uuid, p_envelope bytea) returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_machine uuid := app.current_machine();
  v_account uuid := app.machine_account();
  v_expires timestamptz := now() + interval '10 minutes';
begin
  if v_machine is null or not app.may('agent.request') then
    raise exception using errcode = '42501', message = 'machine sign-in required';
  end if;
  perform app.purge_agent_requests();
  perform pg_advisory_xact_lock(hashtextextended('agent-requests:' || v_account::text, 0));
  if (select count(*) from app.agent_requests where machine_id = v_machine and expires_at > now()) >= 4 then
    raise exception using errcode = 'SY010', message = 'too many open agent requests of this machine';
  end if;
  if (select count(*) from app.agent_requests where account_id = v_account and expires_at > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open agent requests of this account';
  end if;
  insert into app.agent_requests (id, account_id, machine_id, envelope, expires_at)
  values (p_id, v_account, v_machine, p_envelope, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- The decision of one of the current machine's unexpired requests (null while undecided); SY005 for any other id.
-- +goose StatementBegin
create function app.get_agent_decision(p_id uuid) returns table (decided boolean, decision bytea)
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if app.current_machine() is null or not app.may('agent.request') then
    raise exception using errcode = '42501', message = 'machine sign-in required';
  end if;
  return query select r.decision is not null, r.decision from app.agent_requests r
                where r.id = p_id and r.machine_id = app.current_machine() and r.expires_at > now();
  if not found then
    raise exception using errcode = 'SY005', message = 'unknown agent request';
  end if;
end
$$;
-- +goose StatementEnd

-- The open, undecided requests of the current account from active machines, oldest first (at most 32).
-- +goose StatementBegin
create function app.list_agent_requests()
returns table (id uuid, machine_id uuid, envelope bytea, created_at timestamptz)
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.read') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  return query select r.id, r.machine_id, r.envelope, r.created_at
                 from app.agent_requests r join app.machines m on m.id = r.machine_id
                where r.account_id = v_me and r.decision is null and r.expires_at > now() and m.revoked_at is null
                order by r.created_at, r.id limit 32;
end
$$;
-- +goose StatementEnd

-- Stores the decision of an open, undecided request of the current account, once; SY005 for any other request.
-- +goose StatementBegin
create function app.put_agent_decision(p_id uuid, p_decision bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('account.write') then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  update app.agent_requests set decision = p_decision, decided_at = now()
   where id = p_id and account_id = v_me and decision is null and expires_at > now();
  if not found then
    raise exception using errcode = 'SY005', message = 'no open agent request';
  end if;
end
$$;
-- +goose StatementEnd

-- A new request pings the account's devices (spec/17 NT-1); content-free, like every ping.
-- +goose StatementBegin
create function app.agent_request_push() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform app.push_queue_accounts(array[new.account_id]);
  return null;
end
$$;
-- +goose StatementEnd
create trigger agent_requests_push after insert on app.agent_requests
  for each row execute function app.agent_request_push();

-- A revoked machine's requests go with the revocation (spec/23 AG-2).
-- +goose StatementBegin
create function app.agent_requests_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.agent_requests where machine_id = new.id;
  return null;
end
$$;
-- +goose StatementEnd
create trigger machines_agent_requests_forget after update of revoked_at on app.machines
  for each row when (new.revoked_at is not null and old.revoked_at is null)
  execute function app.agent_requests_forget();

create trigger agent_requests_audit after insert or update or delete on app.agent_requests
  for each row execute function app.audit('account_id', 'machine_id');

alter table app.agent_requests enable row level security;
alter table app.agent_requests force  row level security;
create policy owner_all on app.agent_requests to app_owner using (true) with check (true);

grant execute on function
  app.purge_agent_requests(), app.create_agent_request(uuid, bytea), app.get_agent_decision(uuid),
  app.list_agent_requests(), app.put_agent_decision(uuid, bytea)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
