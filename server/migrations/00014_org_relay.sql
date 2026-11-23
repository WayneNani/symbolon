-- Proposal relay of orgs (spec/03 QU-5, spec/13 §2 QR-2; AP 3.5, phase 3).
--
-- Quorum changes of an org with a threshold above 1 are proposals that further owners and admins approve in their
-- apps before one of them appends the entry to the org log. The server stores the proposals and approvals outside the
-- log as opaque bytes and verifies nothing: clients decode them strictly and check every approval against their
-- validated org log (QR-4). Only the org's owners and admins (server-side mirror roles) store, list, approve and
-- delete. Limits: at most 32 live proposals per org (1 MiB each, like a log entry), one approval per account and
-- proposal (16 KiB, replaced by a new upload of the same account). A proposal lives until it is deleted or one day
-- after the expiry its proposer named (capped at 30 days from now); expired rows are deleted when a proposal is
-- stored. When an account stops being a member of the org (removal, account deletion), its proposals and approvals
-- in that org go: a former admin's approval no longer counts anyway (QU-2), and nothing of it stays on the server.

-- +goose Up
create table app.org_proposals (
  org_id      uuid        not null references app.orgs on delete cascade,
  id          uuid        not null,
  payload     bytea       not null check (octet_length(payload) between 1 and 1048576),
  created_by  uuid        not null,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  primary key (org_id, id)
);
create index org_proposals_expiry_idx on app.org_proposals (expires_at);

create table app.org_approvals (
  org_id      uuid        not null,
  proposal_id uuid        not null,
  account_id  uuid        not null,
  payload     bytea       not null check (octet_length(payload) between 1 and 16384),
  created_at  timestamptz not null default now(),
  primary key (org_id, proposal_id, account_id),
  foreign key (org_id, proposal_id) references app.org_proposals (org_id, id) on delete cascade
);

-- Whether the current account owns or administers the org (may use the relay).
-- +goose StatementBegin
create function app.org_relay_admin(p_org uuid) returns boolean
language sql stable set search_path = app, pg_temp
as $$
  select coalesce(app.org_role(p_org), '') in ('owner', 'admin')
$$;
-- +goose StatementEnd

-- Deletes at most 100 proposals of an org that are more than a day past their expiry.
-- +goose StatementBegin
create function app.purge_org_proposals(p_org uuid) returns integer
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  delete from app.org_proposals
   where (org_id, id) in (select p.org_id, p.id from app.org_proposals p
                           where p.org_id = p_org and p.expires_at + interval '1 day' <= now()
                           order by p.expires_at limit 100);
  get diagnostics v_n = row_count;
  return v_n;
end
$$;
-- +goose StatementEnd

-- Stores a proposal of an org the current account owns or administers (QR-2). A taken id is a unique violation.
-- +goose StatementBegin
create function app.put_org_proposal(p_org uuid, p_id uuid, p_payload bytea, p_expires timestamptz) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or not app.org_relay_admin(p_org) then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('org-relay:' || p_org::text, 0));
  perform app.purge_org_proposals(p_org);
  if (select count(*) from app.org_proposals where org_id = p_org) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open proposals';
  end if;
  insert into app.org_proposals (org_id, id, payload, created_by, expires_at)
  values (p_org, p_id, p_payload, app.current_account_id(), least(p_expires, now() + interval '30 days'));
end
$$;
-- +goose StatementEnd

-- Stores (or replaces) the current account's approval of a live proposal.
-- +goose StatementBegin
create function app.put_org_approval(p_org uuid, p_id uuid, p_payload bytea) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or not app.org_relay_admin(p_org) then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  if not exists (select 1 from app.org_proposals
                  where org_id = p_org and id = p_id and expires_at + interval '1 day' > now()) then
    raise exception using errcode = 'SY005', message = 'no such proposal';
  end if;
  insert into app.org_approvals (org_id, proposal_id, account_id, payload)
  values (p_org, p_id, app.current_account_id(), p_payload)
  on conflict (org_id, proposal_id, account_id) do update set payload = excluded.payload, created_at = now();
end
$$;
-- +goose StatementEnd

-- Deletes a proposal with its approvals.
-- +goose StatementBegin
create function app.delete_org_proposal(p_org uuid, p_id uuid) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  if not app.may('vault.write') or not app.org_relay_admin(p_org) then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  delete from app.org_proposals where org_id = p_org and id = p_id;
  if not found then
    raise exception using errcode = 'SY005', message = 'no such proposal';
  end if;
end
$$;
-- +goose StatementEnd

-- An account that leaves an org leaves no proposals or approvals there.
-- +goose StatementBegin
create function app.org_member_left_relay() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.org_approvals where org_id = old.org_id and account_id = old.account_id;
  delete from app.org_proposals where org_id = old.org_id and created_by = old.account_id;
  return null;
end
$$;
-- +goose StatementEnd

create trigger org_members_relay after delete on app.org_members
  for each row execute function app.org_member_left_relay();
create trigger org_proposals_audit after insert or update or delete on app.org_proposals
  for each row execute function app.audit('org_id', 'id', 'created_by');
create trigger org_approvals_audit after insert or update or delete on app.org_approvals
  for each row execute function app.audit('org_id', 'proposal_id', 'account_id');

alter table app.org_proposals enable row level security;
alter table app.org_proposals force  row level security;
alter table app.org_approvals enable row level security;
alter table app.org_approvals force  row level security;
create policy owner_all on app.org_proposals to app_owner using (true) with check (true);
create policy owner_all on app.org_approvals to app_owner using (true) with check (true);
create policy app_rw_read on app.org_proposals for select to app_rw
  using (app.org_relay_admin(org_id) and app.may('vault.read') and expires_at + interval '1 day' > now());
create policy app_rw_read on app.org_approvals for select to app_rw
  using (app.org_relay_admin(org_id) and app.may('vault.read'));

grant select on app.org_proposals, app.org_approvals to app_rw;
grant execute on function
  app.org_relay_admin(uuid), app.put_org_proposal(uuid, uuid, bytea, timestamptz),
  app.put_org_approval(uuid, uuid, bytea), app.delete_org_proposal(uuid, uuid)
to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
