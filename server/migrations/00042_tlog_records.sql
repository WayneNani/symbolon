-- The transparency log speaks C2SP (spec/20 TL-14, OI-303): records of co-signers replace the co-signatures by kid.
--
-- A record is one signed note: a checkpoint with the line of the log key and every line of one co-signer (TL-14). It is
-- replaced only as a whole, by a newer one (a larger size, or the same size and a later time) or by one of another
-- origin: a new generation (CL-1) may start with a smaller tree. The API server checks a record before it stores it. The
-- old co-signatures go: nothing reads their format any more, and the witnesses sign anew. The tree and its
-- leaves (00022) stay.
--
-- tlog_resume holds the operator's one-time confirmation that the log key may sign although its consistency lock is
-- missing (LK-3b, symbolon-admin tlog resume): the size and root the operator looked at. The signer takes the row, and
-- one older than an hour does not count, so that a restored database confirms nothing.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- squawk-ignore ban-drop-function
drop function app.tlog_put_cosignature(bytea, bigint, bytea, bigint, bytea);
-- squawk-ignore ban-drop-function
drop function app.tlog_cosignatures();
-- The server is stopped during a migration, and the witnesses fill the new table within minutes.
-- squawk-ignore ban-drop-table
drop table app.tlog_cosignatures;

create table app.tlog_records (
  cosigner    text        primary key check (octet_length(cosigner) between 1 and 255),
  origin      text        not null check (octet_length(origin) between 1 and 255),
  size        bigint      not null check (size >= 1),
  cosigned_at bigint      not null check (cosigned_at >= 0),
  note        bytea       not null check (octet_length(note) between 1 and 65536),
  updated_at  timestamptz not null default now()
);
comment on table app.tlog_records is 'transparency log: the newest record of each co-signer (spec/20 TL-14); not sensitive';

create table app.tlog_resume (
  id         boolean     primary key default true check (id),
  size       bigint      not null check (size >= 0),
  root       bytea       not null check (octet_length(root) = 32),
  created_at timestamptz not null default now()
);
comment on table app.tlog_resume is 'operator confirmation for a missing consistency lock (spec/20 LK-3b), taken by the signer';

-- The stored records of an origin (public).
-- +goose StatementBegin
create function app.tlog_records_of(p_origin text, out p_cosigner text, out p_size bigint, out p_time bigint, out p_note bytea)
returns setof record
language sql stable security definer set search_path = app, pg_temp
as $$
  select r.cosigner, r.size, r.cosigned_at, r.note from app.tlog_records r where r.origin = p_origin order by r.cosigner
$$;
-- +goose StatementEnd

-- Stores a record the API server checked (TL-14). Returns whether it was stored.
-- +goose StatementBegin
create function app.tlog_put_record(p_origin text, p_cosigner text, p_size bigint, p_time bigint, p_note bytea)
returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  if p_size > (select t.size from app.tlog_tree t where t.id) then
    return false;
  end if;
  insert into app.tlog_records as r (cosigner, origin, size, cosigned_at, note)
  values (p_cosigner, p_origin, p_size, p_time, p_note)
  on conflict (cosigner) do update
    set origin = excluded.origin, size = excluded.size, cosigned_at = excluded.cosigned_at, note = excluded.note,
        updated_at = now()
    where excluded.origin <> r.origin or excluded.size > r.size
       or (excluded.size = r.size and excluded.cosigned_at > r.cosigned_at);
  get diagnostics v_n = row_count;
  return v_n = 1;
end
$$;
-- +goose StatementEnd

-- Takes the operator's confirmation: no row if there is none or it is older than an hour.
-- +goose StatementBegin
create function app.tlog_take_resume(out p_size bigint, out p_root bytea) returns setof record
language sql security definer set search_path = app, pg_temp
as $$
  with taken as (delete from app.tlog_resume returning size, root, created_at)
  select t.size, t.root from taken t where t.created_at > now() - interval '1 hour'
$$;
-- +goose StatementEnd

create trigger tlog_records_audit after insert or update or delete on app.tlog_records
  for each row execute function app.audit('cosigner');
create trigger tlog_resume_audit after insert or update or delete on app.tlog_resume
  for each row execute function app.audit('size');

alter table app.tlog_records enable row level security;
alter table app.tlog_records force  row level security;
alter table app.tlog_resume  enable row level security;
alter table app.tlog_resume  force  row level security;
create policy owner_all on app.tlog_records to app_owner using (true) with check (true);
create policy owner_all on app.tlog_resume  to app_owner using (true) with check (true);

grant execute on function app.tlog_records_of(text), app.tlog_put_record(text, text, bigint, bigint, bytea),
  app.tlog_take_resume() to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
