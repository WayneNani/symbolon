-- Access requests and break-glass requests (spec/15 §2–§4 AR-8; AP 3.10, phase 3).
--
-- A member asks the admins of an org-owned vault for access; a break-glass responder files a request that the
-- vault admins' clients release after a waiting period on their own clocks. The server stores the signed request
-- wires as opaque bytes and verifies nothing: clients check every request against their validated vault, org and
-- account logs (AR-3), and an approval is an ordinary grant in the vault log. Limits: only an account that shares an
-- org with an admin of the vault (server-side mirror) stores a request for it; at most 8 live requests per requester
-- and 32 per vault, 16 KiB each. A request lives until it is deleted or one day after the expiry its requester named
-- (capped at 8 days from storing); expired rows are deleted when a request is stored. The vault's mirror admins
-- list and delete the requests of the vault, the requester lists and deletes its own. A deleted account's requests
-- go with it, a deleted vault's with the vault. Setups and vetoes of break-glass are vault-log entries.

-- +goose Up
create table app.access_requests (
  vault_id      uuid        not null references app.vaults on delete cascade,
  id            uuid        not null,
  requester_id  uuid        not null references app.accounts,
  payload       bytea       not null check (octet_length(payload) between 1 and 16384),
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  primary key (vault_id, id)
);
create index access_requests_requester_idx on app.access_requests (requester_id);
create index access_requests_expiry_idx on app.access_requests (expires_at);

-- Whether the current account administers the vault (server-side mirror).
-- +goose StatementBegin
create function app.access_admin(p_vault uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(app.vault_role(p_vault), '') = 'admin'
$$;
-- +goose StatementEnd

-- Refuses (42501) a caller that may not list the requests of a vault: vault.read and mirror admin of the vault.
-- +goose StatementBegin
create function app.access_list_check(p_vault uuid) returns void
language plpgsql stable set search_path = app, pg_temp
as $$
begin
  if not (app.may('vault.read') and app.access_admin(p_vault)) then
    raise exception using errcode = '42501', message = 'vault admins only';
  end if;
end
$$;
-- +goose StatementEnd

-- Deletes at most 100 requests that are more than a day past their expiry.
-- +goose StatementBegin
create function app.purge_access_requests() returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.access_requests
   where (vault_id, id) in (select r.vault_id, r.id from app.access_requests r
                             where r.expires_at + interval '1 day' <= now()
                             order by r.expires_at limit 100);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;
-- +goose StatementEnd

-- Stores a request of the current account for a vault. The caller must share an org with an admin of the vault.
-- A taken id is a unique violation; too many live requests SY010.
-- +goose StatementBegin
create function app.put_access_request(p_vault uuid, p_id uuid, p_payload bytea, p_expires timestamptz) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('vault.write') then
    raise exception using errcode = '42501', message = 'not allowed';
  end if;
  if not exists (select 1 from app.vault_members m
                  where m.vault_id = p_vault and m.role = 'admin' and app.shares_org(v_me, m.account_id)) then
    raise exception using errcode = '42501', message = 'the caller shares no org with an admin of the vault';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('access-requests:' || p_vault::text, 0));
  perform pg_advisory_xact_lock(hashtextextended('access-requester:' || v_me::text, 0));
  perform app.purge_access_requests();
  if (select count(*) from app.access_requests
       where requester_id = v_me and expires_at + interval '1 day' > now()) >= 8 then
    raise exception using errcode = 'SY010', message = 'too many open requests of the caller';
  end if;
  if (select count(*) from app.access_requests
       where vault_id = p_vault and expires_at + interval '1 day' > now()) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open requests for the vault';
  end if;
  insert into app.access_requests (vault_id, id, requester_id, payload, expires_at)
  values (p_vault, p_id, v_me, p_payload, least(p_expires, now() + interval '8 days'));
end
$$;
-- +goose StatementEnd

-- Deletes a request: the vault's admins, or its requester.
-- +goose StatementBegin
create function app.delete_access_request(p_vault uuid, p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
begin
  if v_me is null or not app.may('vault.write') then
    raise exception using errcode = '42501', message = 'not allowed';
  end if;
  delete from app.access_requests
   where vault_id = p_vault and id = p_id and (requester_id = v_me or app.access_admin(p_vault));
  if not found then
    raise exception using errcode = 'SY005', message = 'no such request';
  end if;
end
$$;
-- +goose StatementEnd

-- A deleted account's requests go with it (05 §15.1).
-- +goose StatementBegin
create function app.access_requests_forget() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.access_requests where requester_id = new.id;
  return new;
end
$$;
-- +goose StatementEnd
create trigger accounts_access_requests_forget after update of deleted_at on app.accounts
  for each row when (new.deleted_at is not null and old.deleted_at is null)
  execute function app.access_requests_forget();

create trigger access_requests_audit after insert or update or delete on app.access_requests
  for each row execute function app.audit('vault_id', 'id', 'requester_id');

alter table app.access_requests enable row level security;
alter table app.access_requests force  row level security;
create policy owner_all on app.access_requests to app_owner using (true) with check (true);
create policy app_rw_read on app.access_requests for select to app_rw
  using (app.may('vault.read') and expires_at + interval '1 day' > now()
         and (requester_id = app.current_account_id() or app.access_admin(vault_id)));

grant select on app.access_requests to app_rw;
grant execute on function
  app.access_admin(uuid), app.access_list_check(uuid), app.put_access_request(uuid, uuid, bytea, timestamptz),
  app.delete_access_request(uuid, uuid)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
