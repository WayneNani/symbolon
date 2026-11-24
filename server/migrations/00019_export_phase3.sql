-- Server export EX-1 for the tables of phase 3 (spec/05 §15.2, OI-174).
--
-- app.export_account (00009) listed share links but none of the phase-3 tables. It now also lists, without any
-- secret: the account's request links (log reference, times, limit, counts, state as ListRequestLinks reports it),
-- its emergency setups with their trustees, the shares it holds as a trustee, the requests it made or that were
-- made against its setups and the releases it gave (no envelope, no signed request), the org proposals and approvals
-- it stored and its access requests (no payload), and its push subscriptions (no endpoint, no keys; internal/store
-- added them to the document until now). The first-level keys of 00009 stay unchanged.

-- +goose Up
-- +goose StatementBegin
create or replace function app.export_account() returns jsonb
language plpgsql stable security definer set search_path = app, pg_temp
as $$
declare
  v_me uuid := app.current_account_id();
  v_doc jsonb;
begin
  if v_me is null or app.may('account.read') is not true then
    raise exception using errcode = '42501', message = 'sign in required';
  end if;
  select jsonb_build_object(
    'format', 'symbolon-server-export',
    'version', 1,
    'generated_at', now(),
    'account', (select jsonb_build_object('id', a.id, 'handle', a.handle, 'created_at', a.created_at)
                  from app.accounts a where a.id = v_me),
    'authorities', (select coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'kind', x.kind,
                                     'kid', encode(x.kid, 'hex'), 'created_at', x.created_at,
                                     'removed_at', x.removed_at) order by x.created_at, x.id), '[]')
                      from app.authorities x where x.account_id = v_me),
    'credentials', (select coalesce(jsonb_agg(jsonb_build_object('id', encode(c.credential_id, 'hex'),
                                     'authority_id', c.authority_id, 'created_at', c.created_at,
                                     'last_used_at', c.last_used_at, 'removed_at', c.removed_at)
                                     order by c.created_at, c.credential_id), '[]')
                      from app.webauthn_credentials c where c.account_id = v_me),
    'sessions', (select coalesce(jsonb_agg(jsonb_build_object('method', s.method, 'authority_id', s.authority_id,
                                  'machine_id', s.machine_id, 'created_at', s.created_at,
                                  'expires_at', s.expires_at, 'revoked_at', s.revoked_at)
                                  order by s.created_at), '[]')
                   from app.sessions s where s.account_id = v_me),
    'machines', (select coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'kid', encode(m.kid, 'hex'),
                                  'created_at', m.created_at, 'revoked_at', m.revoked_at)
                                  order by m.created_at, m.id), '[]')
                   from app.machines m where m.account_id = v_me),
    'vault_memberships', (select coalesce(jsonb_agg(jsonb_build_object('vault_id', m.vault_id, 'role', m.role,
                                           'created_at', m.created_at) order by m.vault_id), '[]')
                            from app.vault_members m where m.account_id = v_me),
    'org_memberships', (select coalesce(jsonb_agg(jsonb_build_object('org_id', m.org_id, 'role', m.role,
                                         'created_at', m.created_at) order by m.org_id), '[]')
                          from app.org_members m where m.account_id = v_me),
    'org_invites', (select coalesce(jsonb_agg(jsonb_build_object('id', i.id, 'org_id', i.org_id,
                                     'created_at', i.created_at, 'expires_at', i.expires_at,
                                     'redeemed', i.redeemed_at is not null) order by i.created_at, i.id), '[]')
                      from app.org_invites i where i.created_by = v_me),
    'share_links', (select coalesce(jsonb_agg(jsonb_build_object('log_ref', l.log_ref, 'created_at', l.created_at,
                                     'expires_at', l.expires_at, 'max_views', l.max_views,
                                     'views', cardinality(l.viewed_at), 'failed_attempts', l.failed_attempts,
                                     'revoked_at', l.revoked_at, 'ended_at', l.ended_at)
                                     order by l.created_at, l.id), '[]')
                      from app.share_links l where l.owner_account = v_me),
    'gossip', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', g.authority_id,
                                'updated_at', g.updated_at) order by g.authority_id), '[]')
                 from app.gossip g where g.account_id = v_me),
    -- Phase 3 (00019): what the account created or holds; never terms, forms, verifiers, states, envelopes,
    -- payloads, request bytes, endpoints or keys.
    'request_links', (select coalesce(jsonb_agg(jsonb_build_object('log_ref', l.log_ref,
                                       'created_at', l.created_at, 'expires_at', l.expires_at,
                                       'max_submissions', l.max_submissions, 'submissions', l.submissions,
                                       'pending', (select count(*) from app.request_submissions s
                                                    where s.request_id = l.id),
                                       'failed_attempts', l.failed_attempts,
                                       'state', case when l.revoked_at is not null then 'revoked'
                                                     when l.failed_attempts >= 10 then 'locked'
                                                     when l.submissions >= l.max_submissions then 'used'
                                                     when l.expires_at <= now() then 'expired'
                                                     else 'active' end,
                                       'revoked_at', l.revoked_at, 'ended_at', l.ended_at)
                                       order by l.created_at, l.id), '[]')
                        from app.request_links l where l.owner_account = v_me),
    'emergency', jsonb_build_object(
       -- Setups of the account with their trustees (the owner chose them, EA-28).
       'setups', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', s.authority_id,
                                   'threshold', s.threshold, 'wait_seconds', s.wait_seconds,
                                   'created_at', s.created_at,
                                   'trustees', (select coalesce(jsonb_agg(jsonb_build_object('trustee_id', h.trustee_id,
                                                                  'index', h.idx) order by h.idx), '[]')
                                                  from app.emergency_shares h
                                                 where h.account_id = s.account_id
                                                   and h.authority_id = s.authority_id))
                                   order by s.created_at, s.authority_id), '[]')
                    from app.emergency_setups s where s.account_id = v_me),
       -- Shares the account holds as a trustee (owner and index, not the envelope).
       'shares', (select coalesce(jsonb_agg(jsonb_build_object('account_id', h.account_id,
                                   'authority_id', h.authority_id, 'index', h.idx)
                                   order by h.account_id, h.authority_id), '[]')
                    from app.emergency_shares h where h.trustee_id = v_me),
       -- Requests the account made and requests against its setups (not the signed request).
       'requests', (select coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'account_id', r.account_id,
                                     'authority_id', r.authority_id, 'requester_id', r.requester_id,
                                     'created_at', r.created_at, 'vetoed_at', r.vetoed_at)
                                     order by r.created_at, r.id), '[]')
                      from app.emergency_requests r where r.requester_id = v_me or r.account_id = v_me),
       -- Releases the account gave as a trustee (not the envelope).
       'releases', (select coalesce(jsonb_agg(jsonb_build_object('request_id', x.request_id, 'index', x.idx,
                                     'created_at', x.created_at) order by x.created_at, x.request_id), '[]')
                      from app.emergency_releases x where x.trustee_id = v_me)),
    'org_proposals', (select coalesce(jsonb_agg(jsonb_build_object('org_id', p.org_id, 'id', p.id,
                                       'created_at', p.created_at, 'expires_at', p.expires_at)
                                       order by p.created_at, p.id), '[]')
                        from app.org_proposals p where p.created_by = v_me),
    'org_approvals', (select coalesce(jsonb_agg(jsonb_build_object('org_id', x.org_id,
                                       'proposal_id', x.proposal_id, 'created_at', x.created_at)
                                       order by x.created_at, x.proposal_id), '[]')
                        from app.org_approvals x where x.account_id = v_me),
    'access_requests', (select coalesce(jsonb_agg(jsonb_build_object('vault_id', q.vault_id, 'id', q.id,
                                         'created_at', q.created_at, 'expires_at', q.expires_at)
                                         order by q.created_at, q.id), '[]')
                          from app.access_requests q where q.requester_id = v_me),
    -- Push subscriptions (spec/17) without endpoint and keys (NT-18); listed by internal/store before 00019.
    'push_subscriptions', (select coalesce(jsonb_agg(jsonb_build_object('authority_id', s.authority_id,
                                            'created_at', s.created_at, 'updated_at', s.updated_at)
                                            order by s.created_at, s.id), '[]')
                             from app.push_subscriptions s where s.account_id = v_me),
    'authored', jsonb_build_object(
       'account_log_entries', (select count(*) from app.log_entries e
                                where e.author_account = v_me and e.log_kind = 'account'),
       'vault_log_entries', (select count(*) from app.log_entries e
                              where e.author_account = v_me and e.log_kind = 'vault'),
       'org_log_entries', (select count(*) from app.log_entries e
                            where e.author_account = v_me and e.log_kind = 'org'),
       'vault_heads', (select count(*) from app.vault_heads h where h.author_account = v_me),
       'item_revisions', (select count(*) from app.item_blobs b where b.author_account = v_me),
       'account_envelopes', (select count(*) from app.envelopes e where e.account_id = v_me),
       'vault_envelopes_sent', (select count(*) from app.vault_envelopes e where e.sender_account = v_me)),
    'access', (select jsonb_build_object(
                 'truncated', count(*) > 10000,
                 'records', coalesce(jsonb_agg(jsonb_build_object('at', r.at, 'account_id', r.account_id,
                              'authority_id', r.authority_id, 'machine_id', r.machine_id, 'vault_id', r.vault_id,
                              'kind', r.kind, 'object_id', r.object_id, 'number', r.number, 'via', r.via)
                              order by r.id desc) filter (where r.n <= 10000), '[]'))
                 from (select l.*, row_number() over (order by l.id desc) as n
                         from app.access_log l where l.owner_account = v_me) r),
    'audit', (select jsonb_build_object(
                'truncated', count(*) > 10000,
                'events', coalesce(jsonb_agg(jsonb_build_object('at', r.at, 'table', r.table_name, 'op', r.op)
                            order by r.id desc) filter (where r.n <= 10000), '[]'))
                from (select l.id, l.at, l.table_name, l.op, row_number() over (order by l.id desc) as n
                        from app.audit_log l where l.actor = v_me) r))
  into v_doc;
  return v_doc;
end
$$;
-- +goose StatementEnd

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
