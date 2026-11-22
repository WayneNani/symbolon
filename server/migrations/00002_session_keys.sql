-- Server sessions with Ed25519 session keys (spec/05 §17, OI-27) and a shared proof replay cache (OI-28).
--
-- A session is bound to a short-lived Ed25519 session public key that the sign-in certifies; every request proof
-- verifies under it. Existing sessions were bound to hybrid bundles and are ended: clients sign in again.
-- Request nonces move from a per-process cache into app.proof_nonces, so neither a server restart nor a second
-- instance opens a replay window.

-- +goose Up
delete from app.sessions;
alter table app.sessions drop column bundle;
alter table app.sessions add column session_key bytea not null check (octet_length(session_key) = 32);
comment on column app.sessions.session_key is 'Ed25519 session public key; request proofs verify under it';

delete from app.auth_challenges;
alter table app.auth_challenges rename column session_kid to session_key;

drop function app.create_challenge(uuid, text, uuid, uuid, bytea, bytea, bytea, interval);
drop function app.take_challenge(uuid, text);
drop function app.create_session(bytea, uuid, text, uuid, bytea, bytea, text[], interval);
drop function app.session_by_token(bytea);

-- Stores a challenge for at most 5 minutes; at most 32 open challenges per account (begin is unauthenticated).
-- +goose StatementBegin
create function app.create_challenge(p_id uuid, p_kind text, p_account uuid, p_authority uuid, p_session_key bytea,
                                     p_challenge bytea, p_data bytea, p_ttl interval)
returns timestamptz
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_expires timestamptz := now() + least(p_ttl, interval '5 minutes');
begin
  delete from app.auth_challenges where expires_at <= now();
  perform pg_advisory_xact_lock(hashtextextended('challenge:' || p_account::text, 0));
  if (select count(*) from app.auth_challenges where account_id = p_account) >= 32 then
    raise exception using errcode = 'SY010', message = 'too many open challenges';
  end if;
  insert into app.auth_challenges (id, kind, account_id, authority_id, session_key, challenge, data, expires_at)
  values (p_id, p_kind, p_account, p_authority, p_session_key, p_challenge, p_data, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- Removes and returns an unexpired challenge (single use).
-- +goose StatementBegin
create function app.take_challenge(p_id uuid, p_kind text)
returns table (account_id uuid, authority_id uuid, session_key bytea, challenge bytea, data bytea)
language sql security definer set search_path = app, pg_temp
as $$
  delete from app.auth_challenges c
   where c.id = p_id and c.kind = p_kind and c.expires_at > now()
  returning c.account_id, c.authority_id, c.session_key, c.challenge, c.data
$$;
-- +goose StatementEnd

-- Creates a session after the caller verified the sign-in. Privileges must come from the catalog.
-- +goose StatementBegin
create function app.create_session(p_token_hash bytea, p_account uuid, p_method text, p_authority uuid,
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
  insert into app.sessions (token_hash, account_id, method, authority_id, credential_id, session_key, privileges,
                            expires_at)
  values (p_token_hash, p_account, p_method, p_authority, p_credential, p_session_key, p_privileges, v_expires);
  return v_expires;
end
$$;
-- +goose StatementEnd

-- The session behind a token hash: unexpired, not revoked, account active, and the authority or credential that
-- created it still active.
-- +goose StatementBegin
create function app.session_by_token(p_token_hash bytea)
returns table (account_id uuid, authority_id uuid, session_key bytea, privileges text[], expires_at timestamptz)
language sql stable security definer set search_path = app, pg_temp
as $$
  select s.account_id, s.authority_id, s.session_key, s.privileges, s.expires_at
    from app.sessions s join app.accounts a on a.id = s.account_id
   where s.token_hash = p_token_hash and s.revoked_at is null and s.expires_at > now() and a.disabled_at is null
     and (s.authority_id is null or exists (
           select 1 from app.authorities x
            where x.account_id = s.account_id and x.id = s.authority_id and x.removed_at is null))
     and (s.credential_id is null or exists (
           select 1 from app.webauthn_credentials c
            where c.credential_id = s.credential_id and c.removed_at is null))
$$;
-- +goose StatementEnd

-- Nonces of accepted request proofs until they leave the proof window. Unlogged: no WAL per request; after a
-- database crash the table is empty, which reopens the replay window once for at most the proof lifetime.
create unlogged table app.proof_nonces (
  nonce      bytea primary key check (octet_length(nonce) = 16),
  expires_at timestamptz not null
);
create index proof_nonces_expiry_idx on app.proof_nonces (expires_at);
alter table app.proof_nonces enable row level security;
alter table app.proof_nonces force  row level security;
create policy owner_all on app.proof_nonces to app_owner using (true) with check (true);

-- Records a nonce and reports whether it was new. Expiry is capped at 2 minutes; each call removes a bounded
-- batch of expired nonces (skip locked, so concurrent requests do not queue behind the cleanup).
-- +goose StatementBegin
create function app.use_nonce(p_nonce bytea, p_expires timestamptz) returns boolean
language plpgsql security definer set search_path = app, pg_temp
as $$
begin
  delete from app.proof_nonces
   where nonce in (select n.nonce from app.proof_nonces n where n.expires_at <= now() limit 500 for update skip locked);
  insert into app.proof_nonces (nonce, expires_at) values (p_nonce, least(p_expires, now() + interval '2 minutes'))
  on conflict (nonce) do nothing;
  return found;
end
$$;
-- +goose StatementEnd

grant execute on function
  app.create_challenge(uuid, text, uuid, uuid, bytea, bytea, bytea, interval), app.take_challenge(uuid, text),
  app.create_session(bytea, uuid, text, uuid, bytea, bytea, text[], interval), app.session_by_token(bytea),
  app.use_nonce(bytea, timestamptz)
to app_rw;

-- +goose Down
drop function app.use_nonce(bytea, timestamptz);
drop table app.proof_nonces;
drop function app.session_by_token(bytea);
drop function app.create_session(bytea, uuid, text, uuid, bytea, bytea, text[], interval);
drop function app.take_challenge(uuid, text);
drop function app.create_challenge(uuid, text, uuid, uuid, bytea, bytea, bytea, interval);
delete from app.auth_challenges;
alter table app.auth_challenges rename column session_key to session_kid;
delete from app.sessions;
alter table app.sessions drop column session_key;
alter table app.sessions add column bundle bytea not null check (octet_length(bundle) between 1 and 4096);
-- (functions of 00001 are not restored; migrate down past 00001 instead)
