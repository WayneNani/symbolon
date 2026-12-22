-- Machines of an account that lost a vault (spec/05 MA-4, MA-5).
--
-- app.machine_vault, the one check behind every read of a machine session (log, heads, blobs, envelopes, the list of
-- its grants), compared only the vault's first owner (app.vaults.owner_account, which never changes) with the
-- machine's account. An account that another admin removed from a vault it had created was refused itself, but its
-- machines kept reading the vault's new log entries, heads and ciphertexts. The account must now also be a member of
-- the vault, in any role. The raw membership is read, not app.vault_role: machine sessions are exempt from the IdP
-- gate (spec/24 IP-14).

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- Whether the current machine session may read the vault: granted, created by the machine's account, and that account
-- still a member.
-- +goose StatementBegin
create or replace function app.machine_vault(p_vault uuid) returns boolean
language sql stable security definer set search_path = app, pg_temp
as $$
  select exists (select 1 from app.machine_grants g
                   join app.vaults v on v.id = g.vault_id
                   join app.vault_members m on m.vault_id = v.id and m.account_id = v.owner_account
                  where g.vault_id = p_vault and g.machine_id = app.current_machine()
                    and v.owner_account = app.machine_account())
$$;
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
