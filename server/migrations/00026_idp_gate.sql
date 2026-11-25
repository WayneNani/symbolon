-- IdP gate, defence in depth (spec/24 IP-14, IP-15, IP-20; second security review).
--
-- 1. The server mirror never goes back to an older policy position: app.set_org_idp refuses a policy_seq below the
--    stored one (SY001, ErrSequence). The same position is allowed (an owner or admin repairs a mirror that differs
--    from the signed policy at that position, IP-15 self-healing). policy_seq stays a hint the server cannot verify
--    (IP-3): a logged-in admin can still claim the current position with other values; honest clients are not
--    affected (IP-17).
-- 2. A member's own TK envelopes of a linked vault are gated like everything else of the vault: the read policy of
--    app.vault_envelopes asked app.vault_role only for admins and let a gated member read the metadata of its own
--    rows (the payload was already gated in app.fetch_vault_envelopes).

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- +goose StatementBegin
create or replace function app.set_org_idp(p_org uuid, p_issuer text, p_client text, p_max_age integer, p_group text,
                                           p_seq bigint) returns void
language plpgsql security definer set search_path = app, pg_temp
as $$
declare
  v_old app.org_idp;
  v_had boolean;
begin
  if not app.may('vault.write') or coalesce(app.org_role(p_org), '') not in ('owner', 'admin') then
    raise exception using errcode = '42501', message = 'org owners and admins only';
  end if;
  select * into v_old from app.org_idp where org_id = p_org for update;
  v_had := found;
  if v_had and p_seq < v_old.policy_seq then
    raise exception using errcode = 'SY001', message = 'older policy position than the mirror';
  end if;
  if v_had and (v_old.issuer, v_old.client_id, v_old.max_age, v_old.grp)
                is not distinct from (p_issuer, p_client, p_max_age, p_group) then
    update app.org_idp set policy_seq = p_seq, updated_at = now() where org_id = p_org;
    return;
  end if;
  insert into app.org_idp (org_id, issuer, client_id, max_age, grp, policy_seq)
  values (p_org, p_issuer, p_client, p_max_age, p_group, p_seq)
  on conflict (org_id) do update set issuer = excluded.issuer, client_id = excluded.client_id,
    max_age = excluded.max_age, grp = excluded.grp, policy_seq = excluded.policy_seq, updated_at = now();
  delete from app.idp_logins where org_id = p_org;
  if v_had and v_old.issuer is distinct from p_issuer then
    delete from app.idp_subjects where org_id = p_org;
  end if;
end
$$;
-- +goose StatementEnd

drop policy app_rw_read on app.vault_envelopes;
create policy app_rw_read on app.vault_envelopes for select to app_rw
  using ((account_id = app.current_account_id() and app.vault_idp_open(vault_id))
         or app.vault_role(vault_id) = 'admin');

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
