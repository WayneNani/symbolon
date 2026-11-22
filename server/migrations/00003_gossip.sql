-- Head cross-check between own devices (spec/07 §7, XC-1, XC-2): the newest gossip record per authority of an
-- account.
--
-- A record is opaque to the server: {authority, epoch, counter, sealed} with sealed = CAEAD under the account key
-- of the uploading device's high-water marks and heads. The server keeps one record per (account, authority) and
-- replaces it on every upload; clients ignore counters they have already seen (XC-3), so a server that serves an
-- older record achieves nothing a withheld one would not. The record is not marked sensitive: it reveals at most
-- the positions the server itself served, so app_rw reads it directly for the own account (no audited fetch).

-- +goose Up
create table app.gossip (
  account_id   uuid   not null,
  authority_id uuid   not null,
  record       bytea  not null check (octet_length(record) between 1 and 131072),
  updated_at   timestamptz not null default now(),
  version      bigint not null default 1,
  primary key (account_id, authority_id),
  -- only registered authorities of the account (RegisterAuthority, CreateAccount) have a slot
  constraint gossip_authority_fkey foreign key (account_id, authority_id) references app.authorities (account_id, id)
);
comment on column app.gossip.record is 'opaque gossip record (spec/07 XC-1), sealed by the client; not sensitive';

alter table app.gossip enable row level security;
alter table app.gossip force  row level security;
create policy owner_all on app.gossip to app_owner using (true) with check (true);
create policy app_rw_read on app.gossip for select to app_rw
  using (account_id = app.current_account_id() and app.may('account.read'));
create policy app_rw_insert on app.gossip for insert to app_rw
  with check (account_id = app.current_account_id() and app.may('account.write'));
create policy app_rw_update on app.gossip for update to app_rw
  using (account_id = app.current_account_id() and app.may('account.write'))
  with check (account_id = app.current_account_id() and app.may('account.write'));

grant select (account_id, authority_id, record, updated_at, version),
      insert (account_id, authority_id, record),
      update (record, updated_at, version) on app.gossip to app_rw;

create trigger gossip_audit after insert or update or delete on app.gossip
  for each row execute function app.audit('account_id', 'authority_id');

-- +goose Down
drop table app.gossip;
