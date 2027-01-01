package store_test

import (
	"context"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// Each query lists violations of a database security rule; every one must return no rows.
var invariants = []struct{ name, sql string }{
	{"nothing lives outside schema app (an unqualified create lands in public)", `
		select n.nspname || '.' || c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
		 where n.nspname not in ('app', 'pg_catalog', 'information_schema', 'pg_toast')
		   and not (n.nspname = 'public' and c.relname like 'goose\_db\_version%') -- goose's own bookkeeping
		union all
		select n.nspname || '.' || p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
		 where n.nspname not in ('app', 'pg_catalog', 'information_schema')`},
	{"every table has RLS enabled and forced", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p')
		   and not (c.relrowsecurity and c.relforcerowsecurity)`},
	{"only the proof nonce cache is unlogged (everything else survives a crash)", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p') and c.relpersistence = 'u'
		   and c.relname <> 'proof_nonces'`},
	{"every view runs with the caller's rights", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind = 'v'
		   and not coalesce(c.reloptions @> '{security_invoker=true}', false)`},
	{"SECURITY DEFINER only on the allowlist, always with a fixed search_path", `
		select p.proname from pg_proc p
		 where p.pronamespace = 'app'::regnamespace and p.prosecdef
		   and (p.proname <> all (array[
		          -- identity and access helpers: read tables past the policies that call them
		          'current_account_id', 'vault_role', 'recovery_account', 'current_machine', 'machine_account',
		          'machine_vault', 'org_role', 'may_read_account', 'readable_vaults',
		          -- triggers: audit rows, owner membership, continuity checks independent of read rights
		          'audit', 'vault_add_owner', 'org_add_owner', 'check_log_chain', 'check_head_chain', 'check_item_rev',
		          -- requests without an account identity: sign-in, account creation, recovery, pairing
		          'create_account', 'resolve_account', 'create_challenge', 'take_challenge', 'signin_authority',
		          'login_credentials', 'record_credential_use', 'create_session', 'session_by_token',
		          'begin_recovery', 'create_pairing', 'take_rendezvous_response', 'use_nonce',
		          'signin_machine', 'create_machine_session', 'create_machine_request',
		          -- membership mirror changes with their own checks (vault and org admins, invitations)
		          'set_vault_member', 'set_org_member', 'create_org_invite', 'redeem_org_invite',
		          -- the only, audited ways to ciphertext columns
		          'fetch_item_blobs', 'fetch_envelopes', 'fetch_recovery_envelopes', 'fetch_machine_envelopes',
		          'fetch_vault_envelopes',
		          -- share links (spec/08): create and revoke with their own checks, the recipient's anonymous open
		          -- (the only way to the ciphertext, audited) and the bounded purge
		          'create_share_link', 'revoke_share_link', 'open_share_link', 'purge_share_links',
		          -- request links (spec/18 §7): create, revoke and delete with their own checks, the owner's audited
		          -- inbox (the only way to state and ciphertexts), the submitter's anonymous open and submit with their
		          -- shared access check, the bounded purge and the deletion trigger
		          'create_request_link', 'revoke_request_link', 'delete_request_submission', 'request_inbox',
		          'open_request_link', 'submit_request_link', 'request_access', 'purge_request_links',
		          'request_links_forget', 'request_submission_push',
		          -- account deletion, export and audit per fetch (spec/05 §15): the diversion of fetch rows into
		          -- the access log, the bounded purge of both logs and its record, the vault admins' view, the caller's export, the deletion
		          -- blockers and the erasure (the runtime role reaches it only for its own account)
		          'divert_fetch', 'purge_logs', 'record_audit_purge', 'vault_audit', 'export_account', 'my_deletion_blockers',
		          'erase_account', 'delete_own_account',
		          -- passkey credentials (spec/05 SK-4): the trigger that refuses a second one for an authority
		          'check_credential_authority',
		          -- triggers: the history of memberships (whose account logs a vault or org log can name)
		          'remember_vault_member', 'remember_org_member',
		          -- other accounts' logs (spec/05 SH-2, SH-2a, SH-2b): the cut-offs, how much is readable, the only read
		          'former_peer_upto', 'peer_log_upto', 'fetch_peer_log',
		          -- attachments and purge (spec/04 §4.1, TR-5): uploads and commits with ownership, order and quota
		          -- checks, the audited chunk read, the bounded cleanup of open uploads, the item purge
		          'put_attachment_chunk', 'commit_attachment', 'fetch_attachment_chunk', 'purge_attachments',
		          'purge_item',
		          -- item revisions (spec/04 IQ-1): the only way to store one, with the access check and the quota, and
		          -- the trigger that keeps the counters
		          'put_item_blobs', 'count_item_blobs',
		          -- emergency access (spec/12 §8): setups, requests, vetoes and releases with their own checks, the
		          -- gate and link helpers the sign-in, recovery and log policies call, the deletion trigger
		          'emergency_open', 'emergency_linked', 'account_log_readable', 'create_emergency_setup', 'delete_emergency_setup',
		          'list_emergency_shares', 'create_emergency_request', 'list_emergency_requests',
		          'veto_emergency_request', 'put_emergency_release', 'list_emergency_releases', 'emergency_forget',
		          -- org proposal relay (spec/13 §2): writes with their own admin checks and limits, the bounded purge,
		          -- the clean-up when a member leaves
		          'put_org_proposal', 'put_org_approval', 'delete_org_proposal', 'purge_org_proposals',
		          'org_member_left_relay',
		          -- access requests (spec/15 §4): store and delete with their own checks and limits, the bounded purge,
		          -- the clean-up when an account is deleted
		          'put_access_request', 'delete_access_request', 'purge_access_requests', 'access_requests_forget',
		          -- push notifications (spec/17): the trigger that marks the readers' subscriptions pending and its
		          -- helper, registration of the session's own device, and the notifier's claim and outcome (both
		          -- only without an account or machine identity)
		          'push_on_write', 'push_queue_accounts', 'register_push', 'unregister_push', 'claim_push',
		          'push_result',
		          -- email confirmation (spec/18 §10): the shared access check of share links, the code requests and
		          -- the request-link code check with their own checks and limits, the internal queue insert, the
		          -- bounded purge, the mailer's claim and outcome (both only without an account or machine identity,
		          -- executable only by app_mailer), the deletion trigger
		          'share_access', 'send_share_link_code', 'send_request_link_code', 'request_code', 'queue_mail',
		          'purge_mail_jobs', 'claim_mail', 'mail_result', 'mail_jobs_forget',
		          -- transparency log (spec/20): the trigger that logs account-log entries, the public reads of the
		          -- head, the leaf hashes and the records (no leaf), the store of a checked record, the signer's take of
		          -- the operator's confirmation (LK-3b)
		          'tlog_append', 'tlog_head', 'tlog_leaf_hashes', 'tlog_records_of', 'tlog_put_record',
		          'tlog_take_resume',
		          -- agent requests (spec/23 §3.1): the machine's store and decision fetch, the account's list and
		          -- decision with their own checks and limits, the bounded purge, the ping and the revocation trigger
		          'create_agent_request', 'get_agent_decision', 'list_agent_requests', 'put_agent_decision',
		          'purge_agent_requests', 'agent_request_push', 'agent_requests_forget',
		          -- IdP policy (spec/24 IP-11…IP-15): the gate helpers the role functions and policies call (the
		          -- access-request gate included), the ungated membership reads of the exemptions, the
		          -- mirror, link, login and subject writes with their own checks
		          'idp_open', 'vault_idp_open', 'vault_idp_gated', 'org_member_role', 'vault_idp_org', 'vault_idp_member',
		          'set_org_idp', 'clear_org_idp', 'link_vault_org', 'put_idp_login', 'reset_idp_subject',
		          -- pairing windows and stateless challenges (spec/05 PR-11, SV-2a): the window of the session's own
		          -- account, its close when a pairing completes (the runtime role may not delete), the challenge keys
		          -- (sensitive column) and the single-use record of accepted challenges
		          'open_pairing_window', 'close_pairing_window', 'challenge_keys', 'use_challenge',
		          -- machine windows (spec/05 MA-7): the window of the session's own account and its close when a
		          -- machine request is answered
		          'open_machine_window', 'close_machine_window'])
		        -- one name, one function: an overload could hide a second, unreviewed body
		        or (select count(*) from pg_proc o where o.pronamespace = p.pronamespace and o.proname = p.proname) > 1
		        or not exists (select 1 from unnest(p.proconfig) c where c like 'search_path=%'))`},
	{"every function in app has a fixed search_path", `
		select p.proname from pg_proc p
		 where p.pronamespace = 'app'::regnamespace
		   and not exists (select 1 from unnest(p.proconfig) c where c like 'search_path=%')`},
	{"no function in app is executable by PUBLIC", `
		select p.proname from pg_proc p
		 where p.pronamespace = 'app'::regnamespace and has_function_privilege('public', p.oid, 'execute')`},
	{"every table is audited or deliberately exempt", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p')
		   -- exempt: privileges (catalog, changed only by reviewed migrations); auth_challenges (single-use,
		   -- minutes, no state: the resulting session is audited); recovery_fetches (itself an append-only access
		   -- record); proof_nonces (one row per request for two minutes, no state); audit_log (the log itself);
		   -- access_log (itself the append-only record of every fetch); attachment_chunks (each upload updates its
		   -- audited attachment row, deletion only with the audited attachment, reads audited by
		   -- fetch_attachment_chunk; a row trigger would jsonb-encode 1 MiB per chunk); push_delivery (delivery
		   -- bookkeeping of a push subscription: no content, changes on every write and ping; the subscription
		   -- itself is audited); tlog_leaves and tlog_tree (spec/20: append-only derivations of the audited
		   -- account-log entries, written only by their trigger); used_challenges (spec/05 SV-2a: one tag per
		   -- accepted sign-in for minutes, no state: the resulting session is audited); item_usage_vaults and
		   -- item_usage_accounts (sums of the audited item_blobs, kept by their trigger)
		   and c.relname <> all (array['privileges', 'auth_challenges', 'recovery_fetches', 'proof_nonces', 'audit_log',
		                               'access_log', 'attachment_chunks', 'push_delivery', 'tlog_leaves', 'tlog_tree',
		                               'used_challenges', 'item_usage_vaults', 'item_usage_accounts'])
		   -- enabled row triggers calling app.audit() that together cover insert (4), delete (8), update (16)
		   and coalesce((select bit_or(t.tgtype & 28) from pg_trigger t
		                  where t.tgrelid = c.oid and not t.tgisinternal and t.tgenabled in ('O', 'A')
		                    and t.tgfoid = 'app.audit'::regproc and (t.tgtype & 1) = 1), 0) <> 28`},
	{"audit log rejects update, delete and truncate except through its guard", `
		select op from (values ('update', 16), ('delete', 8), ('truncate', 32)) v (op, bit)
		 where not exists (select 1 from pg_trigger t
		                    where t.tgrelid = 'app.audit_log'::regclass and t.tgenabled in ('O', 'A')
		                      and t.tgfoid = 'app.guard_audit_log'::regproc and (t.tgtype & v.bit) <> 0)`},
	{"access log rejects update, delete and truncate except through its guard", `
		select op from (values ('update', 16), ('delete', 8), ('truncate', 32)) v (op, bit)
		 where not exists (select 1 from pg_trigger t
		                    where t.tgrelid = 'app.access_log'::regclass and t.tgenabled in ('O', 'A')
		                      and t.tgfoid = 'app.guard_access_log'::regproc and (t.tgtype & v.bit) <> 0)`},
	{"fetch rows of the audit log are diverted into the access log", `
		select 'divert_fetch' where not exists (select 1 from pg_trigger t
		                    where t.tgrelid = 'app.audit_log'::regclass and t.tgenabled in ('O', 'A')
		                      and t.tgfoid = 'app.divert_fetch'::regproc and (t.tgtype & 2) <> 0 and (t.tgtype & 4) <> 0)`},
	{"runtime role is not privileged", `
		select rolname from pg_roles
		 where rolname = 'app_rw' and (rolsuper or rolbypassrls or rolcreaterole or rolcreatedb)`},
	{"runtime role owns nothing", `
		select c.relname from pg_class c join pg_roles r on r.oid = c.relowner where r.rolname = 'app_rw'
		union all
		select n.nspname from pg_namespace n join pg_roles r on r.oid = n.nspowner where r.rolname = 'app_rw'
		union all
		select p.proname from pg_proc p join pg_roles r on r.oid = p.proowner where r.rolname = 'app_rw'`},
	{"runtime role cannot touch the audit and access logs, retention, membership history, former co-members, vault history, role positions, invites, challenges and their keys, recovery fetches, nonces, pairing and machine windows or push delivery directly", `
		select t from unnest(array['app.audit_log', 'app.invites', 'app.auth_challenges', 'app.recovery_fetches',
		                           'app.proof_nonces', 'app.access_log', 'app.retention', 'app.past_members',
		                           'app.former_peers', 'app.former_vault_members', 'app.vault_role_positions',
		                           'app.push_delivery',
		                           'app.challenge_keys', 'app.used_challenges', 'app.pairing_windows',
		                           'app.machine_windows']) t
		 where has_table_privilege('app_rw', t, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
		    or has_any_column_privilege('app_rw', t, 'SELECT,INSERT,UPDATE')`},
	{"runtime role reads the schema version and nothing else of goose's table", `
		select a.attname from pg_attribute a
		 where a.attrelid = 'public.goose_db_version'::regclass and a.attnum > 0
		   and (has_column_privilege('app_rw', a.attrelid, a.attnum, 'SELECT') <> (a.attname = 'version_id')
		        or has_column_privilege('app_rw', a.attrelid, a.attnum, 'INSERT,UPDATE'))
		union all
		select 'delete' where has_table_privilege('app_rw', 'public.goose_db_version', 'DELETE,TRUNCATE')`},
	{"runtime role never deletes or truncates", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p')
		   and has_table_privilege('app_rw', c.oid, 'DELETE,TRUNCATE')`},
	{"runtime role updates only reviewed tables (revocation, counters, rendezvous responses, newest gossip)", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p')
		   and has_any_column_privilege('app_rw', c.oid, 'UPDATE')
		   and c.relname <> all (array['authorities', 'webauthn_credentials', 'sessions', 'pairing_sessions', 'gossip',
		                               'machines'])`},
	{"logs, heads and blobs are append-only for the runtime role", `
		select t from unnest(array['app.log_entries', 'app.vault_heads', 'app.item_blobs', 'app.envelopes',
		                           'app.machine_envelopes', 'app.vault_envelopes']) t
		 where has_any_column_privilege('app_rw', t, 'UPDATE')`},
	{"session tokens are only reachable by hash, and the session key is not readable", `
		select 'sessions.' || a.attname from pg_attribute a
		 where a.attrelid = 'app.sessions'::regclass and a.attname in ('session_key')
		   and has_column_privilege('app_rw', a.attrelid, a.attnum, 'SELECT')
		union all
		select 'pairing_sessions.' || a.attname from pg_attribute a
		 where a.attrelid = 'app.pairing_sessions'::regclass and a.attname in ('response', 'poll_token_hash')
		   and has_column_privilege('app_rw', a.attrelid, a.attnum, 'SELECT')`},
	{"every table app_rw may update has a version column", `
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p')
		   and has_any_column_privilege('app_rw', c.oid, 'UPDATE')
		   and not exists (select 1 from pg_attribute a
		                    where a.attrelid = c.oid and a.attname = 'version' and not a.attisdropped
		                      and a.atttypid = 'bigint'::regtype)`},
	{"no column marked 'sensitive:' is selectable by app_rw (read through an audited definer function)", `
		select c.relname || '.' || a.attname from pg_attribute a join pg_class c on c.oid = a.attrelid
		 where c.relnamespace = 'app'::regnamespace and a.attnum > 0 and not a.attisdropped
		   and col_description(c.oid, a.attnum) like 'sensitive:%'
		   and has_column_privilege('app_rw', c.oid, a.attnum, 'SELECT')`},
	{"known ciphertext columns stay marked sensitive", `
		select v.t || '.' || v.c from (values ('item_blobs', 'blob'), ('envelopes', 'payload'),
		                                   ('machine_envelopes', 'payload'), ('vault_envelopes', 'payload'),
		                                   ('share_links', 'blob'), ('share_links', 'verifier'),
		                                   ('request_links', 'blob'), ('request_links', 'verifier'),
		                                   ('request_links', 'state'), ('request_submissions', 'ct'),
		                                   ('attachment_chunks', 'chunk'), ('push_subscriptions', 'endpoint'),
		                                   ('push_subscriptions', 'p256dh'), ('push_subscriptions', 'auth'),
		                                   ('share_links', 'mail'), ('share_links', 'code_hash'),
		                                   ('request_links', 'mail'), ('request_links', 'code_hash'),
		                                   ('mail_jobs', 'sealed'), ('mail_jobs', 'mail_key'), ('mail_jobs', 'code'),
		                                   ('agent_requests', 'envelope'), ('agent_requests', 'hint'),
		                                   ('agent_requests', 'decision')) v (t, c)
		 where not exists (select 1 from pg_attribute a
		                    where a.attrelid = ('app.' || v.t)::regclass and a.attname = v.c
		                      and col_description(a.attrelid, a.attnum) like 'sensitive:%')`},
	{"the mailer role is unprivileged, owns nothing and executes exactly the claim and the outcome (spec/18 MC-10)", `
		select rolname from pg_roles
		 where rolname = 'app_mailer' and (rolsuper or rolbypassrls or rolcreaterole or rolcreatedb)
		union all
		select c.relname from pg_class c join pg_roles r on r.oid = c.relowner where r.rolname = 'app_mailer'
		union all
		select c.relname from pg_class c
		 where c.relnamespace = 'app'::regnamespace and c.relkind in ('r', 'p', 'v')
		   and (has_table_privilege('app_mailer', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
		        or has_any_column_privilege('app_mailer', c.oid, 'SELECT,INSERT,UPDATE'))
		union all
		select p.proname from pg_proc p
		 where p.pronamespace = 'app'::regnamespace and has_function_privilege('app_mailer', p.oid, 'execute')
		   and p.proname <> all (array['claim_mail', 'mail_result'])
		union all
		select f from unnest(array['claim_mail', 'mail_result']) f
		 where has_function_privilege('app_rw', ('app.' || f || case f when 'claim_mail' then '(integer)'
		                                                             else '(bigint, text)' end)::regprocedure, 'execute')`},
	{"runtime role has statement, lock and idle-in-transaction timeouts (testdb/roles.sql; production too)", `
		select s from unnest(array['statement_timeout', 'lock_timeout', 'idle_in_transaction_session_timeout']) s
		 where not exists (select 1 from pg_db_role_setting d, unnest(d.setconfig) c
		                    where d.setrole = 'app_rw'::regrole
		                      and d.setdatabase in (0, (select oid from pg_database where datname = current_database()))
		                      and split_part(c, '=', 1) = s and split_part(c, '=', 2) not in ('', '0'))`},
}

func TestDatabaseInvariants(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	for _, inv := range invariants {
		t.Run(inv.name, func(t *testing.T) {
			rows, err := db.Admin.Query(ctx, inv.sql)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					t.Fatal(err)
				}
				t.Errorf("violation: %s", name)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
		})
	}

	// Even a superuser cannot rewrite history (short of disabling the triggers).
	if _, err := db.Admin.Exec(ctx, "insert into app.audit_log (table_name, op) values ('test', 'TEST')"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"update app.audit_log set op = 'X'", "delete from app.audit_log", "truncate app.audit_log"} {
		if _, err := db.Admin.Exec(ctx, stmt); err == nil {
			t.Errorf("%s succeeded on the append-only audit log", stmt)
		}
	}
	// Rows past the retention may go, and the deletion leaves its record, by hand as well (AU-7).
	if _, err := db.Admin.Exec(ctx, `insert into app.audit_log (at, table_name, op)
	                                 select now() - interval '366 days', 'test', 'OLD' from generate_series(1, 2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Admin.Exec(ctx, "delete from app.audit_log where op = 'OLD'"); err != nil {
		t.Errorf("audit rows past the retention: %v", err)
	}
	var gone int
	if err := db.Admin.QueryRow(ctx, "select (detail ->> 'rows')::int from app.audit_log where op = 'PURGE'").Scan(&gone); err != nil || gone != 2 {
		t.Errorf("record of the deletion: %d rows, %v", gone, err)
	}
	// The access log as well, except for records past the retention.
	if _, err := db.Admin.Exec(ctx, `insert into app.access_log (at, kind) values (now() - interval '91 days', 'old'),
	                                   (now(), 'new')`); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"update app.access_log set kind = 'x'", "delete from app.access_log", "truncate app.access_log"} {
		if _, err := db.Admin.Exec(ctx, stmt); err == nil {
			t.Errorf("%s succeeded on the append-only access log", stmt)
		}
	}
	if _, err := db.Admin.Exec(ctx, "delete from app.access_log where kind = 'old'"); err != nil {
		t.Errorf("record past the retention: %v", err)
	}
}
