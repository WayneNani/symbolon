-- Transparency log of account logs (spec/20-transparency.md, TL-1, TL-11…TL-14; AP 4.2, phase 4).
--
-- One leaf per account-log entry, appended by a trigger in the transaction that stores the entry (TL-1, TL-11):
--   leaf       = CBOR {v: 1, seq, entry: entry_hash, account: tag}   (canonical key order: v, seq, entry, account)
--   tag        = SHA-256("symbolon/v1/tlog-account" || account id)
--   leaf_input = "symbolon/v1/tlog-leaf" || leaf;  leaf_hash = SHA-256(0x00 || leaf_input)   (RFC 9162 §2.1.1)
-- The tree's compact range (frontier: the roots of its perfect subtrees, largest first) is kept in one row and
-- extended under one lock for the whole tree, so that leaf indexes have no gaps and follow commit order. The tree
-- head is computed from the frontier (server/internal/store, core/tlog).
--
-- What the runtime role sees: the tree head, the leaf hashes (for proofs) and the stored co-signatures through
-- definer functions, also without a session (the witness API, TL-12, serves no leaves); the leaves themselves only
-- with an account session (TL-13). Co-signatures are written only through app.tlog_put_cosignature after the API
-- server checked them (TL-14: allowed witness, signature, origin, root at that size); the function keeps the newest
-- per witness. Nothing here is sensitive: the leaves hold a hash of a random id, a position and a hash. The leaves
-- and the tree are derivations of the audited account-log entries and not audited themselves; co-signatures are.
--
-- Numbered 00022: 00021 belongs to a parallel branch (fork resolution of vault and org logs).

-- +goose Up
create table app.tlog_leaves (
  idx         bigint      primary key check (idx >= 0),
  account_tag bytea       not null check (octet_length(account_tag) = 32),
  seq         bigint      not null check (seq >= 0),
  entry_hash  bytea       not null check (octet_length(entry_hash) = 32),
  leaf        bytea       not null check (octet_length(leaf) between 1 and 128),
  leaf_hash   bytea       not null check (octet_length(leaf_hash) = 32),
  created_at  timestamptz not null default now()
);
comment on table app.tlog_leaves is 'transparency log: one leaf per account-log entry (spec/20 TL-1); not sensitive';

create table app.tlog_tree (
  id       boolean primary key default true check (id),
  size     bigint  not null default 0 check (size >= 0),
  frontier bytea[] not null default '{}'
);
insert into app.tlog_tree default values;

create table app.tlog_cosignatures (
  witness_kid  bytea       primary key check (octet_length(witness_kid) = 32),
  size         bigint      not null check (size >= 1),
  root         bytea       not null check (octet_length(root) = 32),
  witness_time bigint      not null check (witness_time >= 0),
  cosig        bytea       not null check (octet_length(cosig) between 1 and 16384),
  updated_at   timestamptz not null default now()
);

-- Canonical CBOR head of an unsigned integer (major type 0).
-- +goose StatementBegin
create function app.tlog_uint(p bigint) returns bytea
language sql immutable set search_path = app, pg_temp
as $$
  select case
    when p < 24 then set_byte('\x00'::bytea, 0, p::integer)
    when p < 256 then '\x18'::bytea || set_byte('\x00'::bytea, 0, p::integer)
    when p < 65536 then '\x19'::bytea || substring(int8send(p) from 7 for 2)
    when p < 4294967296 then '\x1a'::bytea || substring(int8send(p) from 5 for 4)
    else '\x1b'::bytea || int8send(p)
  end
$$;
-- +goose StatementEnd

-- Appends the leaf of an account-log entry and extends the frontier (TL-11). Callers hold the tree lock.
-- +goose StatementBegin
create function app.tlog_add(p_account uuid, p_seq bigint, p_entry bytea) returns void
language plpgsql set search_path = app, pg_temp
as $$
declare
  v_tag   bytea;
  v_leaf  bytea;
  v_hash  bytea;
  v_size  bigint;
  v_front bytea[];
  v_node  bytea;
  v_s     bigint;
  v_n     integer;
begin
  v_tag := sha256(convert_to('symbolon/v1/tlog-account', 'UTF8') || uuid_send(p_account));
  v_leaf := '\xa4617601'::bytea || '\x63736571'::bytea || app.tlog_uint(p_seq)
         || '\x65656e7472795820'::bytea || p_entry
         || '\x676163636f756e745820'::bytea || v_tag;
  v_hash := sha256('\x00'::bytea || convert_to('symbolon/v1/tlog-leaf', 'UTF8') || v_leaf);
  select t.size, t.frontier into v_size, v_front from app.tlog_tree t where t.id for update;
  insert into app.tlog_leaves (idx, account_tag, seq, entry_hash, leaf, leaf_hash)
  values (v_size, v_tag, p_seq, p_entry, v_leaf, v_hash);
  v_node := v_hash;
  v_s := v_size;
  while v_s % 2 = 1 loop
    v_n := cardinality(v_front);
    v_node := sha256('\x01'::bytea || v_front[v_n] || v_node);
    v_front := v_front[1:v_n - 1];
    v_s := v_s / 2;
  end loop;
  update app.tlog_tree set size = v_size + 1, frontier = v_front || v_node where id;
end
$$;
-- +goose StatementEnd

-- Trigger of the account-log insert: one leaf per entry, under one lock for the whole tree, so that indexes follow
-- commit order. Definer: the runtime role cannot write the tree. A failure here fails the entry's insert.
-- +goose StatementBegin
create function app.tlog_append() returns trigger
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('tlog', 0));
  perform app.tlog_add(new.log_id, new.seq, new.entry_hash);
  return null;
end
$$;
-- +goose StatementEnd

-- Entries stored before this migration: logged once, in the order they were stored (then by account and seq).
-- +goose StatementBegin
do $$
declare
  r record;
begin
  perform pg_advisory_xact_lock(hashtextextended('tlog', 0));
  for r in select e.log_id, e.seq, e.entry_hash from app.log_entries e where e.log_kind = 'account'
            order by e.created_at, e.log_id, e.seq loop
    perform app.tlog_add(r.log_id, r.seq, r.entry_hash);
  end loop;
end
$$;
-- +goose StatementEnd

create trigger log_entries_tlog after insert on app.log_entries
  for each row when (new.log_kind = 'account') execute function app.tlog_append();

-- The tree head: the number of leaves and the frontier (TL-12, public).
-- +goose StatementBegin
create function app.tlog_head(out p_size bigint, out p_frontier bytea[])
language sql stable security definer set search_path = app, pg_temp
as $$ select t.size, t.frontier from app.tlog_tree t where t.id $$;
-- +goose StatementEnd

-- The leaf hashes of the first p_upto leaves in order, for consistency proofs and roots at a size (public).
-- +goose StatementBegin
create function app.tlog_leaf_hashes(p_upto bigint) returns setof bytea
language sql stable security definer set search_path = app, pg_temp
as $$ select l.leaf_hash from app.tlog_leaves l where l.idx < p_upto order by l.idx $$;
-- +goose StatementEnd

-- The stored co-signatures (public), newest first.
-- +goose StatementBegin
create function app.tlog_cosignatures(out p_kid bytea, out p_size bigint, out p_root bytea, out p_cosig bytea)
returns setof record
language sql stable security definer set search_path = app, pg_temp
as $$
  select c.witness_kid, c.size, c.root, c.cosig from app.tlog_cosignatures c order by c.size desc, c.witness_kid
$$;
-- +goose StatementEnd

-- Stores a co-signature the API server checked (TL-14) if it is newer than the stored one of the witness: a larger
-- size, or the same size and a later witness time. Returns whether it was stored.
-- +goose StatementBegin
create function app.tlog_put_cosignature(p_kid bytea, p_size bigint, p_root bytea, p_time bigint, p_cosig bytea)
returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_n integer;
begin
  if p_size > (select t.size from app.tlog_tree t where t.id) then
    return false;
  end if;
  insert into app.tlog_cosignatures as c (witness_kid, size, root, witness_time, cosig)
  values (p_kid, p_size, p_root, p_time, p_cosig)
  on conflict (witness_kid) do update
    set size = excluded.size, root = excluded.root, witness_time = excluded.witness_time,
        cosig = excluded.cosig, updated_at = now()
    where excluded.size > c.size or (excluded.size = c.size and excluded.witness_time > c.witness_time);
  get diagnostics v_n = row_count;
  return v_n = 1;
end
$$;
-- +goose StatementEnd

create trigger tlog_cosignatures_audit after insert or update or delete on app.tlog_cosignatures
  for each row execute function app.audit('witness_kid');

alter table app.tlog_leaves       enable row level security;
alter table app.tlog_leaves       force  row level security;
alter table app.tlog_tree         enable row level security;
alter table app.tlog_tree         force  row level security;
alter table app.tlog_cosignatures enable row level security;
alter table app.tlog_cosignatures force  row level security;
create policy owner_all on app.tlog_leaves       to app_owner using (true) with check (true);
create policy owner_all on app.tlog_tree         to app_owner using (true) with check (true);
create policy owner_all on app.tlog_cosignatures to app_owner using (true) with check (true);
create policy app_rw_read on app.tlog_leaves for select to app_rw
  using (app.current_account_id() is not null and app.may('account.read'));

grant select (idx, leaf) on app.tlog_leaves to app_rw;
grant execute on function
  app.tlog_head(), app.tlog_leaf_hashes(bigint), app.tlog_cosignatures(),
  app.tlog_put_cosignature(bytea, bigint, bytea, bigint, bytea)
to app_rw;

-- +goose Down
drop trigger log_entries_tlog on app.log_entries;
drop function app.tlog_put_cosignature(bytea, bigint, bytea, bigint, bytea);
drop function app.tlog_cosignatures();
drop function app.tlog_leaf_hashes(bigint);
drop function app.tlog_head();
drop function app.tlog_append();
drop function app.tlog_add(uuid, bigint, bytea);
drop function app.tlog_uint(bigint);
drop table app.tlog_cosignatures;
drop table app.tlog_tree;
drop table app.tlog_leaves;
