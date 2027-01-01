# Symbolon server

API server of Symbolon (Apache-2.0, see `../LICENSE`). Phase 1 skeleton after the go-rls-template (konzept §10, §12;
umsetzungsplan AP 1.1).

**Trust model.** Clients treat this server as an adversary (spec/00). It stores opaque byte strings (log entries,
heads, item blobs, envelopes, pairing messages) and enforces only who may read or write which of them. It does no
cryptographic validation of content: only sizes, sequence continuity (seq n needs seq n − 1 with the stated hash;
item rev n needs rev n − 1) and uniqueness (one write per log position, head position, item revision and id).
Clients validate signatures, chains, heads and envelopes and detect a server that lies. The only signatures the
server verifies are sign-in signatures and request proofs, which decide access, never content.

The server serves no HTML: the only routes are the Connect services and `GET /healthz`. No cookies, no CORS.
`symbolon-server healthcheck` asks a running server's `/healthz` and exits 0 on 200 (container health check; the
image has no shell). `symbolon-server version` prints the build (version and commit from `scripts/build-release.sh`,
`internal/version`); the server logs it at start (`starting symbolon-server version=… commit=…`) and
`symbolon-admin status` prints its own. `/healthz` answers only `ok`: it is reachable from outside, and the build
would tell a scanner which known flaws apply, which nothing else the server answers reveals.

## Layout

| Path | Content |
|---|---|
| `cmd/symbolon-server` | the server; routes are mounted only here (`routes`) |
| `cmd/symbolon-mailer` | the optional mailer of the email confirmation (spec/18 §10): queue as `app_mailer`, SMTP with TLS required |
| `internal/mailer` | its logic: sealed address, limits per address and hour, the fixed template, the SMTP client |
| `cmd/symbolon-admin` | `migrate`, `invite` (single-use account invite), `status` (build, schema version and counts), `account disable`/`enable` (spec/05 SV-5, `operator_set_account_disabled()`), `delete-account` (spec/05 §15.1 AD-7), `audit-retention` (AU-3, AU-7) |
| `internal/api` | Connect handlers; `NewHandler` is the only way to mount them (rate limit → privilege → validation) |
| `internal/auth` | sessions, request proofs, sign-in messages, WebAuthn (RP ID from `SYMBOLON_RP_ID`, default `symbolon.space`), privilege interceptor |
| `internal/store` | the only database access (depguard); RLS identity per transaction; typed errors |
| `internal/translog` | the transparency log (spec/20 §3): tree cache, proofs, co-signers' records, the one signer behind the consistency lock, pushes to witnesses |
| `internal/ratelimit` | token buckets per client address (IPv6: per /64), trusted-proxy handling |
| `internal/telemetry` | request ids, access log, redacting logger (no OpenTelemetry yet) |
| `internal/admin` | logic of `symbolon-admin` |
| `internal/testdb` | fresh migrated database per test; skips without `SYMBOLON_TEST_DATABASE_URL` |
| `migrations` | goose migrations (embedded); applied ones never change |
| `../api` | the contract (`symbolon/authz/v1`, `symbolon/v1`), buf config, generated code in `api/gen` (committed), `api/tools` pinning `buf`. Apache-2.0, outside `server/`, so clients (`core/client`) share it |
| `internal/e2e` | end-to-end tests: core/sync engines and core/machine through `core/client` over TLS against this server and Postgres (account, pairing, recovery, machines incl. cache) |
| `deploy` | container image (`Containerfile`), Podman Quadlet units, hardened systemd units, `pg-tls.sh` (one-shot CA for the database certificate), `symbolon-admin-podman.sh` (admin wrapper for Quadlet); operations in `docs/betrieb.md` |

## Running

Production deployment (Quadlet or systemd, secrets, backups, upgrades, release verification): `docs/betrieb.md`.

Roles (created by the operator, never by migrations): `app_owner` owns the schema and runs migrations and
`symbolon-admin`; `app_rw` is the runtime role, `nosuperuser nobypassrls nocreatedb nocreaterole`, owns nothing,
with `statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout` set (see
`internal/testdb/roles.sql` for the shape; production uses real secrets). Both connect with
`sslmode=verify-full`; `SYMBOLON_INSECURE_DB=true` lifts that for local development only.

```
SYMBOLON_MIGRATE_DATABASE_URL=postgres://app_owner:…@db/symbolon?sslmode=verify-full symbolon-admin migrate
SYMBOLON_MIGRATE_DATABASE_URL=… symbolon-admin invite        # prints a token once, valid 24 h
SYMBOLON_DATABASE_URL=postgres://app_rw:…@db/symbolon?sslmode=verify-full \
SYMBOLON_ORIGIN=https://vault.example.org symbolon-server
```

Server environment: `SYMBOLON_DATABASE_URL` and `SYMBOLON_ORIGIN` (required; the origin is bound into every
sign-in signature), `SYMBOLON_LISTEN_ADDR` (default `127.0.0.1:8080`, TLS terminates at the reverse proxy),
`SYMBOLON_RP_ID` (passkey RP ID, default `symbolon.space`; checked at start, spec/02 §13),
`SYMBOLON_WEBAUTHN_ORIGINS` (default `https://<SYMBOLON_RP_ID>`), `SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS`
(`android:apk-key-hash:…`), `SYMBOLON_TRUSTED_PROXIES` (CIDRs whose `X-Forwarded-For` is honoured),
`SYMBOLON_PUSH_ORIGINS` (push origins for content-free notifications, spec/17; unset: none. These and the
checkpoints for witnesses with a push URL are the server's only outbound connections), `SYMBOLON_PUSH_ALLOW_PRIVATE` (`true` lets the notifier reach a push server at a
private address, e.g. ntfy behind the same reverse proxy; docs/betrieb.md), `SYMBOLON_PUSH_CA` (PEM bundle that
replaces the system roots for the push client only, a push server behind an internal CA; spec/17 NT-21),
`SYMBOLON_SHARE_DIR` (built pages; enables share links), `SYMBOLON_REQUEST_LINKS=on` (enables request links,
needs `SYMBOLON_SHARE_DIR`; default off), `SYMBOLON_MAIL_CONFIRM=on` (links with email confirmation and the code
requests, spec/18 §10; needs `SYMBOLON_SHARE_DIR` and the separate `symbolon-mailer`; default off),
`SYMBOLON_ATTACHMENT_VAULT_QUOTA` and `SYMBOLON_ATTACHMENT_ACCOUNT_QUOTA` (bytes; defaults 2 GiB and 8 GiB),
`SYMBOLON_ITEM_VAULT_QUOTA` and `SYMBOLON_ITEM_ACCOUNT_QUOTA` (bytes of item revisions, spec/04 IQ-1; defaults 1 GiB
and 4 GiB),
`SYMBOLON_TLOG_SEED_FILE`, `SYMBOLON_TLOG_LOCK_DIR`, `SYMBOLON_TLOG_GENERATION` (default 1) and
`SYMBOLON_TLOG_PUSH_INTERVAL` (default and least 15m) for the log key that signs checkpoints of the transparency log,
`SYMBOLON_WITNESSES` (its co-signers, at most 8, comma separated: verifier keys and an optional push URL, separated by
spaces; spec/20 §3) and `SYMBOLON_IDP_ISSUERS` (file with the OIDC issuers and their JWK sets for the IdP policy, read at start;
spec/24). Explanations for operators: docs/betrieb.md.

`symbolon-mailer` (optional, own process and container) sends the codes: it connects as the role `app_mailer`
(login only; the migration grants it `app.claim_mail` and `app.mail_result`, nothing else) and to one submission
server with TLS required. Its variables are documented in `cmd/symbolon-mailer/main.go` and docs/betrieb.md.

`contrib/postgres-replication/` holds an **unsupported example** of synchronous streaming replication to a second
host (guard `symbolon-replguard`, Quadlet units, helper script; manual failover). It is a starting point only: not
part of the releases or the image, no compatibility promise, not covered by the security reviews or the formal
models. Its README has the details and the disclaimer; its tests run with the other server tests.

## Tests

Unit tests run everywhere; integration tests need a disposable Postgres and skip cleanly without one:

```
make server-checks   # everything below on a throwaway container of the CI's Postgres (needs podman)

export SYMBOLON_TEST_DATABASE_URL='postgres://postgres:…@127.0.0.1:…/postgres?sslmode=disable'   # or an own one
go test -race ./server/...
make cover-server    # statement coverage of server/ as a whole, gate 85 %
make generate-api    # buf lint + regenerate api/gen
```

Each test gets its own database (`internal/testdb`). CI runs the same in the job `server-db` with a Postgres
service container. Executable specifications:

- `internal/store/invariants_test.go`: RLS enabled and forced on every table; every table audited or exempt with a
  reason; audit log append-only even for the owner and superuser, except after the retention (AU-7); `app_rw` owns nothing, is unprivileged, never
  deletes, cannot touch audit log, invites, challenges or recovery fetches, and cannot select ciphertext columns
  (marked `sensitive:`); SECURITY DEFINER only on an allowlist with fixed `search_path`; timeouts on `app_rw`.
- `internal/api/contract_test.go`: every RPC declares a privilege (deny by default), public RPCs are allowlisted
  with a reason, every request field has a protovalidate rule, every list response is bounded, validation runs
  after authorization.
- `internal/api/matrix_test.go`: the access matrix below.

## Server sessions (spec/05 §17)

Specified in spec/05 §17 (rules SV-1…SV-8) and spec/01 §6.1 (session signatures, vectors `session-sig.json`).

- **Session key:** the client generates a fresh Ed25519 session key per session (`crypto.GenerateSessionKey`). A
  sign-in certifies its public key; every request is then signed with it (64-byte signature, about 150 bytes of
  header), not with the hybrid authority key.
- **Sign-in message** (`Sign` under label `server-signin`): `{v: 1, server: origin, account, authority,
  challenge, session_key}`.
  - Authority sign-in: random 32-byte challenge (5 minutes, single use, no existence oracle); the registered
    authority signs. A recovery authority certifies the session key of the new device it signs in for.
  - WebAuthn login: the challenge is `H(LABEL("webauthn-login") ‖ nonce ‖ session_key)`, so the assertion certifies
    the key. Responses carrying PRF results are refused before parsing.
  - Account creation: challenge `H(LABEL("invite") ‖ invite token)`; the first device authority signs.
- **Token:** 32 random bytes in `Authorization: Symbolon <token>`; the database stores `H(LABEL("session-token") ‖
  token)` and the session public key. Lifetime 24 hours (at most 7 days); ends on revocation, account lock or
  sign-out.
- **Request proof** (`SessionSign` under `server-request`): `Symbolon-Proof: base64url(CBOR{time, nonce(16), sig})`
  over `{v: 1, procedure, token hash, time, nonce, H(LABEL("request-body") ‖ body)}`; accepted from 60 s in the past
  to 30 s in the future. The signature is checked before the time: a valid proof outside the window is refused with
  `Unauthenticated` and the detail `ProofTimeRejected{server_time}` (spec/05 SV-11) and logged as
  `request proof outside the time window`; every other refusal is the generic `Unauthenticated`.
- **Replay:** nonces go to `app.proof_nonces` (unlogged, expiry capped at 2 minutes, bounded cleanup in
  `app.use_nonce`), shared by all instances, so restarts and further instances cannot be used to replay. Residual:
  the table is emptied by a database crash (unlogged), which reopens the window once for at most 90 s.

## Schema (migrations/)

Schema `app`, every table with RLS `ENABLE` + `FORCE`, owner policies for `app_owner`, explicit policies and
column grants for `app_rw`. Transaction identity: `app.account_id` and `app.privileges` (transaction-local, set by
`internal/store`); write policies check both, so a read-only session is refused by the database as well. A machine
session (spec/05 §10 MA-4) has no account identity: `app.account_id` stays empty and `app.machine_id` names the
machine (`app.current_machine()`, `app.machine_account()`, `app.machine_vault()`); only the machine branches of the
policies on `log_entries`, `vault_heads`, `machine_grants` and the fetch functions admit it, with privilege
`machine.read`.

| Table | Content | `app_rw` |
|---|---|---|
| `privileges` | catalog: `account.read`, `account.write`, `vault.read`, `vault.write` | select |
| `accounts` | id, handle (unique, `^[a-z0-9][a-z0-9._-]{2,63}$`), disabled_at, deleted_at (tombstone: handle replaced by `deleted.<random>`) | own row; created only by `create_account()`, erased only by `erase_account()` (`delete_own_account()` after a signed request, `symbolon-admin delete-account`); disabled and enabled only by `operator_set_account_disabled()` (owner, `symbolon-admin account`), which ends the account's sessions and never enables a deleted account; while disabled, the account's share and request links answer as unknown links (`share_access()`, `request_access()`, spec/08 SL-20, spec/18 RL-21) and its waiting code mails are not claimed |
| `invites` | hash of single-use invite tokens | none (definer function, admin) |
| `authorities` | account, id, kind, kid, bundle, removed_at | own account: select, insert, update |
| `webauthn_credentials` | credential id, public key JSON, optional authority id | own account; login via definer functions |
| `sessions` | token hash, account, method, authority/credential, Ed25519 session key, privileges, expiry; deleted 30 days after the expiry (`purge_logs()`) | own account: select (no key), revoke |
| `auth_challenges` | challenges of signed-in sessions (WebAuthn registration, account deletion), 5 min, ≤ 32 open per account | none (definer functions) |
| `challenge_keys` | MAC keys of the stateless sign-in challenges (spec/05 SV-2a): made by the server, a new one a day after the newest, removed after a day and 10 min | none (`challenge_keys()`) |
| `used_challenges` | tags of accepted stateless challenges until they expire (≤ 10 min) | none (`use_challenge()`) |
| `pairing_windows` | per account: the open pairing window (spec/05 PR-11), 10 min, closed by a completed pairing | none (`open_pairing_window()` for the own account with `account.write`; read by `create_pairing()`) |
| `machine_windows` | per account: the open machine window (spec/05 MA-7), 10 min, closed by an answered machine request | none (`open_machine_window()` for the own account with `account.write`; read by `create_machine_request()`) |
| `log_entries` | (kind, log id, seq) PK, prev_hash, entry_hash, entry ≤ 1 MiB; for a vault-log entry that names a head its number and hash (`bound_seq`, −1: the empty chain; `bound_hash`), as the client states them; trigger: continuity, and the head chain ends exactly there (spec/04 SY-10) | own account log; other accounts' logs for co-members of a vault or org and for authors in the caller's vaults and orgs (`may_read_account()`), for former co-members and for the members of a vault the account has left only the prefix up to the end of the sharing or of that membership, the larger of the two (`former_peer_upto()`, spec/05 SH-2a, SH-2b); these logs only through `fetch_peer_log()`; vault logs: read members, append admins; org logs: read members, append owners and admins |
| `vaults`, `vault_members` | vault owner; server-side role (read/write/admin), a mirror the clients set from their grants and revokes | members read; creator becomes admin; changes only through `set_vault_member()` (vault admins; a new member must share an org with the admin; an admin remains) |
| `vault_heads` | (vault, seq) PK, prev_hash, head_hash, head record ≤ 64 KiB (spec/04 SY-5: signed head and changed triples), `log_seq`: the log position the head names, as the client states it; trigger: continuity, and no contradiction to an entry that names a head (SY-10). Both chains of a vault are written under one advisory lock (`vault-chain:<id>`), after the author's account row | read members, append write/admin |
| `item_blobs` | (vault, item, rev, blob_hash) PK with blob_hash = SHA-256(blob) generated (spec/04 SY-6: a race loser sits next to the referenced blob, nothing is replaced), blob ≤ 1 MiB + 64 KiB; rev trigger | metadata for members; blob only via `fetch_item_blobs()`, by (item, rev, blob_hash); stored only via `put_item_blobs()` |
| `item_usage_vaults`, `item_usage_accounts` | bytes of the item revisions per vault and per author (spec/04 IQ-1), kept by a trigger on `item_blobs` | none (only the quota check) |
| `envelopes` | account, id, recipient tag, log_seq, payload ≤ 320 KiB, cursor | own account metadata; payload only via fetch functions |
| `pairing_sessions` | pairing, confirmation and machine-request rendezvous, 10 min, one request, one response, poll-token hash | own account; pairing and machine-request creation and response pickup via definer functions |
| `machines` | machine id, owner account, kid, bundle, revoked_at (spec/05 §10) | own account: select, insert, revoke |
| `machine_grants` | (vault, machine): server-side read access of a machine | vault admins insert (own machines); the machine reads its own |
| `machine_envelopes` | TK envelopes for machines, log_seq, payload ≤ 320 KiB, cursor | vault admins insert; payload only via `fetch_machine_envelopes()` |
| `orgs`, `org_members` | org owner; server-side org role (owner/admin/member), a mirror the clients set (spec/05 §8 SH-1) | members read; the creator becomes owner; changes only through `set_org_member()` and `redeem_org_invite()` |
| `org_invites` | org invitations: hash of the secret the inviter hands over out of band, 7 days, once, ≤ 32 open per org | admins read (no hash); created and redeemed through definer functions |
| `vault_envelopes` | TK envelopes addressed to member accounts of a vault, log_seq hint, payload ≤ 320 KiB, cursor | vault admins insert for members; payload only via `fetch_vault_envelopes()` (recipient only) |
| `gossip` | newest gossip record (spec/07 XC-1, opaque, ≤ 128 KiB) per (account, registered authority), replaced on upload | own account: select, insert, update |
| `recovery_fetches` | one row per unauthenticated recovery fetch: rate limit (10 per account and hour) and the transaction that may read the material | none (definer functions) |
| `proof_nonces` | unlogged; nonces of accepted request proofs until the proof window has passed | none (`use_nonce()`) |
| `share_links` | external share links (spec/08): meta, ciphertext ≤ 64 KiB + 61, verifier hash, expiry, view limit, view times, failed attempts, revocation; ciphertext deleted with the last view, on revocation, lock or expiry | owner: select without meta, ciphertext and verifier; create, revoke and the anonymous open only through definer functions (`create_share_link()`, `revoke_share_link()`, `open_share_link()`, `purge_share_links()`) |
| `attachments` | per (vault, attachment): uploader, item hint, chunk count, bytes, created, committed (spec/04 AT-7) | none; only through definer functions (`put_attachment_chunk()`, `commit_attachment()`, `purge_item()`, `purge_attachments()`) |
| `attachment_chunks` | chunk ciphertexts of `2^k + 73` bytes (12 ≤ k ≤ 20), one per index; deleted with their attachment; no row trigger (each upload updates the audited attachment row) | none; read only through `fetch_attachment_chunk()` (audited per chunk) |
| `audit_log` | append-only except after the retention, every deletion leaves a `PURGE` row (spec/05 AU-7): trigger rows (key columns and changed column names, never values); `FETCH` rows of the fetch functions are diverted into `access_log` | none |
| `access_log` | one record per fetched item revision, attachment chunk and envelope (spec/05 §15.3 AU-1): time, account, authority or machine, vault, object; append-only except after the retention (`retention`) and for an erased account | none (`vault_audit()` for vault admins, `export_account()`, `purge_logs()`) |
| `retention` | one row: retention of the access log (default 90 days) and of the audit log (365), `symbolon-admin audit-retention` | none |
| `past_members` | every vault and org an account has ever been a member of (triggers on the mirror): their logs can name it, so its account log stays when it is deleted and their members keep reading it (spec/05 §15.1 AD-5) | none |
| `former_peers` | (reader, account) pairs that stopped sharing any vault and any org (triggers on the mirror): the reader keeps reading the account's log up to `upto`, its length at that moment (spec/05 SH-2a, OI-59); appends to an account log and the recording are serialised by advisory locks; rows of a deleted account go (AD-5 alone) | none (`former_peer_upto()` for `fetch_peer_log()`) |
| `former_vault_members` | (vault, account) pairs whose mirror membership ended while other members remained (trigger on `vault_members`): every current member of the vault reads the account's log up to `upto`, its length at that moment (spec/05 SH-2b, OI-80); recorded under the same locks as `former_peers`; deleted with the vault; rows of a deleted account go (AD-5 alone) | none (`former_peer_upto()` for `fetch_peer_log()`) |
| `vault_role_positions` | (vault, account) → position in the vault log that the last accepted change of the mirror role came from, also for removed accounts (spec/05 RV-9, OI-337); `set_vault_member()` refuses an older one; deleted with the vault, and on the account's deletion | none |
| `agent_requests` | agent requests (spec/23 §3.1): id, account, machine, SC envelope ≤ 16 KiB, hint (1097 bytes or none, spec/23 AG-29; read only by `claim_push()`), server time, expiry (10 minutes), decision envelope ≤ 128 KiB and its time; ≤ 4 open per machine, ≤ 32 per account; deleted after the expiry by the next request or the hourly purge, with the machine's revocation and the account's erasure; a new row pings the account (spec/17 NT-1) | none: `create_agent_request()`, `get_agent_decision()` (machine sessions with agent.request), `list_agent_requests()`, `put_agent_decision()` (the account) |
| `access_requests` | access and break-glass requests (spec/15 §4): vault, id, requester, opaque signed wire ≤ 16 KiB, server time, expiry (capped at 8 days, kept one day after); ≤ 8 live per requester, ≤ 32 per vault; only an account sharing an org with an admin of the vault stores one, through the IdP gate (spec/24 IP-14: a requester that the gate of the vault's linked org refuses stores, reads and deletes none); go with the vault and the requester's deletion | the vault's admins and the requester select live rows; stored and deleted through `put_access_request()`, `delete_access_request()` |
| `push_subscriptions` | push subscription per device authority (spec/17 NT-7): endpoint ≤ 1000 bytes, `p256dh`, `auth` (all three sensitive), ≤ 32 per account; deleted with the authority's removal, the account and on "gone" or 16 failed pings | own account: id, authority and times only; registered and deleted through `register_push()`, `unregister_push()` |
| `push_delivery` | delivery state per subscription: pending mark (set by triggers on the writes of NT-1, except for the writing device), last ping, deferral, failures; not audited (no content, changes on every write) | none (`claim_push()` and `push_result()`, only without an account or machine identity) |
| `mail_jobs` | queue of the email confirmation (spec/18 §10): owner, link kind and id, sealed address (317 bytes), address key, code (all three sensitive, wiped when the mailer reports or after 10 minutes), claim and outcome; rows kept 24 hours for the per-owner limit; `share_links` and `request_links` carry the sealed address, the code hash and the code counters | none (the code requests `send_share_link_code()`, `send_request_link_code()`; the role `app_mailer` only `claim_mail()` and `mail_result()`, only without an account or machine identity) |

## RPCs

| Service | RPC | Privilege |
|---|---|---|
| AuthService | CreateAccount, GetRelyingParty, ResolveAccount, BeginAuthoritySignIn, FinishAuthoritySignIn, BeginWebAuthnLogin, FinishWebAuthnLogin | public |
| | ListAuthorities | account.read |
| | BeginWebAuthnRegistration, FinishWebAuthnRegistration, RegisterAuthority, RevokeAuthority, RevokeCredential | account.write |
| | SignOut | authenticated |
| AccountService | AppendAccountLogEntry, PutEnvelope, PutGossip | account.write |
| | GetAccountLog, GetEnvelopes, GetGossip | account.read |
| | FetchRecoveryMaterial | public (rate limited) |
| VaultService | CreateVault, AppendVaultLogEntry, PutHead, PutItemBlobs, PurgeItem | vault.write |
| | GetVaultLog, GetHeads, GetItemBlobs | vault.read |
| AttachmentService | PutAttachmentChunk, CommitAttachment | vault.write |
| | GetAttachmentChunk | vault.read |
| PairingService | CreatePairing (only while the account's pairing window is open, spec/05 PR-11), TakePairingResponse | public |
| | OpenPairingWindow, GetPairingRequest, CompletePairing, CreateConfirmation, GetConfirmationRequest, CompleteConfirmation, TakeConfirmationResponse | account.write |
| SharingService | GetPeerAccountLog | account.read |
| | ListVaults, ListVaultMembers, GetVaultEnvelopes, GetOrgLog, ListOrgs, ListOrgInvites | vault.read |
| | SetVaultMember, PutVaultEnvelope, CreateOrg, AppendOrgLogEntry, SetOrgMember, CreateOrgInvite, RedeemOrgInvite | vault.write |
| OrgRelayService (org owners and admins, spec/13 §2) | PutOrgProposal, PutOrgApproval, DeleteOrgProposal | vault.write |
| | ListOrgProposals | vault.read |
| AccessService (spec/15 §4: accounts sharing an org with an admin of the vault store, its admins list) | PutAccessRequest, DeleteAccessRequest | vault.write |
| | ListAccessRequests, ListOwnAccessRequests | vault.read |
| AgentService (spec/23 §3.1: machines of the account store requests, its devices list and decide) | CreateAgentRequest, GetAgentDecision | agent.request (machine sessions only) |
| | ListAgentRequests | account.read |
| | PutAgentDecision | account.write |
| ShareLinkService (only with `SYMBOLON_SHARE_DIR`) | CreateShareLink, RevokeShareLink | account.write |
| | ListShareLinks | account.read |
| | OpenShareLink | public (own rate limit, 10 failures lock a share; with email the current code, 5 wrong codes lock) |
| | SendShareLinkCode | public (share-link rate limit; only with `SYMBOLON_MAIL_CONFIRM=on`; limits of spec/18 MC-8, MC-12) |
| RequestLinkService (only with `SYMBOLON_REQUEST_LINKS=on` and `SYMBOLON_SHARE_DIR`) | CreateRequestLink, DeleteRequestSubmission, RevokeRequestLink | account.write |
| | ListRequestLinks, GetRequestInbox | account.read |
| | OpenRequestLink, SubmitRequestLink | public (share-link rate limit, 10 failures lock a request; with email the current code) |
| | SendRequestLinkCode | public (as SendShareLinkCode) |
| EmergencyService | CreateEmergencySetup, DeleteEmergencySetup, CreateEmergencyRequest, VetoEmergencyRequest, PutEmergencyRelease | account.write |
| | ListEmergencyShares, ListEmergencyRequests, ListEmergencyReleases | account.read |
| IdPService (spec/24: org members; mirror, links and resets by owners and admins through the gate) | SetOrgIdP, ClearOrgIdP, LinkVaultOrg, ResetIdPSubject | vault.write |
| | GetOrgIdP, PresentIdPAssertion (device-authority sessions only) | vault.read |
| SyncService (spec/04 SY-11, SY-12) | Read, Write: several of the reads and writes listed in `sync.proto`, each with the checks of its own RPC | authenticated |
| PrivacyService | BeginAccountDeletion, DeleteAccount (plus a fresh authority signature, spec/05 §15.1 AD-1) | account.write |
| | ExportAccountData | account.read |
| | GetVaultAudit (vault admins only) | vault.read |
| PushService (spec/17; registering needs a device session and `SYMBOLON_PUSH_ORIGINS`) | RegisterPush, UnregisterPush | account.write |
| | GetPushConfig | account.read |
| TransparencyService (spec/20) | GetTreeHead, GetConsistencyProof, AddCosignature (co-signers of `SYMBOLON_WITNESSES` only) | public (no leaf, no tag, no entry hash) |
| | GetTreeLeaves | account.read |
| MachineService | CreateMachineRequest (only while the account's machine window is open, spec/05 MA-7), TakeMachineResponse, BeginMachineSignIn, FinishMachineSignIn | public |
| | OpenMachineWindow, ListMachineRequests, CompleteMachineRequest, RegisterMachine, RevokeMachine | account.write |
| | ListMachines | account.read |
| | GrantMachine, PutMachineEnvelope | vault.write |
| | ListMachineGrants, GetMachineEnvelopes, GetOwnerLog, GetGrantedVaultLog, GetGrantedHeads, GetGrantedItemBlobs | machine.read (machine sessions only) |

Errors are generic (`toConnect`); details go to the log with the request id. A lost race for a position answers
`ABORTED` (refetch and rebase, SY-3), a gap or wrong prev hash `FAILED_PRECONDITION`, a taken id `ALREADY_EXISTS`.

## Access matrix

Executable specification: `internal/api/matrix_test.go` runs every row against the real stack and fails when an RPC
has no row. Cells: `allow`, `deny` (PermissionDenied), `sign-in` (Unauthenticated), `absent` (NotFound: the row is
invisible to the caller). Persona `machine` is a machine session of a machine of the owner that is granted the
owner's vault (spec/05 §10 MA-4): it may call only the public RPCs, SignOut, the `machine.read` RPCs and the
`agent.request` RPCs (spec/23 AG-2).

| Action | anonymous | owner | readonly | reader | writer | stranger | machine |
|---|---|---|---|---|---|---|---|
| CreateAccount with an invite | allow | allow | allow | allow | allow | allow | allow |
| GetRelyingParty | allow | allow | allow | allow | allow | allow | allow |
| ResolveAccount of the owner | allow | allow | allow | allow | allow | allow | allow |
| BeginAuthoritySignIn | allow | allow | allow | allow | allow | allow | allow |
| FinishAuthoritySignIn as the owner's device | allow | allow | allow | allow | allow | allow | allow |
| BeginWebAuthnLogin to the owner's account | allow | allow | allow | allow | allow | allow | allow |
| FinishWebAuthnLogin to the owner's account | allow | allow | allow | allow | allow | allow | allow |
| BeginWebAuthnRegistration for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| FinishWebAuthnRegistration for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| RegisterAuthority for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| RevokeAuthority of an own authority | sign-in | allow | deny | allow | allow | allow | deny |
| RevokeCredential of an own login-only credential | sign-in | allow | deny | allow | allow | allow | deny |
| ListAuthorities of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| SignOut | sign-in | allow | allow | allow | allow | allow | allow |
| Read of several answers (each as its own RPC) | sign-in | allow | allow | allow | allow | allow | allow |
| Write of several changes (each as its own RPC) | sign-in | allow | deny | allow | allow | allow | deny |
| AppendAccountLogEntry to the own log | sign-in | allow | deny | allow | allow | allow | deny |
| GetAccountLog of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| PutEnvelope for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| GetEnvelopes of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| FetchRecoveryMaterial of the owner | allow | allow | allow | allow | allow | allow | allow |
| PutGossip for an own authority | sign-in | allow | deny | allow | allow | allow | deny |
| GetGossip of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| CreateVault | sign-in | allow | deny | allow | allow | allow | deny |
| AppendVaultLogEntry to the owner's vault | sign-in | allow | deny | deny | deny | deny | deny |
| GetVaultLog of the owner's vault | sign-in | allow | allow | allow | allow | deny | deny |
| PutHead to the owner's vault | sign-in | allow | deny | deny | allow | deny | deny |
| GetHeads of the owner's vault | sign-in | allow | allow | allow | allow | deny | deny |
| PutItemBlobs to the owner's vault | sign-in | allow | deny | deny | allow | deny | deny |
| GetItemBlobs of the owner's vault | sign-in | allow | allow | allow | allow | deny | deny |
| PurgeItem of an item of the owner's vault | sign-in | allow | deny | deny | allow | deny | deny |
| PutAttachmentChunk of a new attachment in the owner's vault | sign-in | allow | deny | deny | allow | deny | deny |
| CommitAttachment of the owner's upload | sign-in | allow | deny | deny | absent | deny | deny |
| GetAttachmentChunk of a committed attachment of the owner's vault | sign-in | allow | allow | allow | allow | deny | deny |
| OpenPairingWindow of the own account | sign-in | allow | deny | allow | allow | allow | deny |
| CreatePairing for the owner's account | allow | allow | allow | allow | allow | allow | allow |
| GetPairingRequest of the owner's pairing | sign-in | allow | deny | absent | absent | absent | deny |
| CompletePairing of the owner's pairing | sign-in | allow | deny | absent | absent | absent | deny |
| TakePairingResponse with the poll token | allow | allow | allow | allow | allow | allow | allow |
| CreateConfirmation for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| GetConfirmationRequest of the owner's confirmation | sign-in | allow | deny | absent | absent | absent | deny |
| CompleteConfirmation of the owner's confirmation | sign-in | allow | deny | absent | absent | absent | deny |
| TakeConfirmationResponse of the owner's confirmation | sign-in | allow | deny | absent | absent | absent | deny |
| OpenMachineWindow of the own account | sign-in | allow | deny | allow | allow | allow | deny |
| CreateMachineRequest for the owner's account | allow | allow | allow | allow | allow | allow | allow |
| ListMachineRequests of the own account | sign-in | allow | deny | allow | allow | allow | deny |
| CompleteMachineRequest of the owner's request | sign-in | allow | deny | absent | absent | absent | deny |
| TakeMachineResponse with the poll token | allow | allow | allow | allow | allow | allow | allow |
| RegisterMachine for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| ListMachines of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| RevokeMachine of an owner's machine | sign-in | allow | deny | absent | absent | absent | deny |
| GrantMachine of an owner's machine to the owner's vault | sign-in | allow | deny | deny | deny | deny | deny |
| PutMachineEnvelope for a granted machine of the owner's vault | sign-in | allow | deny | deny | deny | deny | deny |
| BeginMachineSignIn | allow | allow | allow | allow | allow | allow | allow |
| FinishMachineSignIn as the owner's machine | allow | allow | allow | allow | allow | allow | allow |
| ListMachineGrants | sign-in | deny | deny | deny | deny | deny | allow |
| GetMachineEnvelopes of a granted vault | sign-in | deny | deny | deny | deny | deny | allow |
| GetOwnerLog | sign-in | deny | deny | deny | deny | deny | allow |
| GetGrantedVaultLog of a granted vault | sign-in | deny | deny | deny | deny | deny | allow |
| GetGrantedHeads of a granted vault | sign-in | deny | deny | deny | deny | deny | allow |
| GetGrantedItemBlobs of a granted vault | sign-in | deny | deny | deny | deny | deny | allow |
| GetPeerAccountLog of the reader's account | sign-in | allow | allow | allow | allow | absent | deny |
| ListVaults | sign-in | allow | allow | allow | allow | allow | deny |
| ListOrgs | sign-in | allow | allow | allow | allow | allow | deny |
| ListVaultMembers of the owner's vault | sign-in | allow | allow | deny | deny | deny | deny |
| SetVaultMember of the reader in the owner's vault | sign-in | allow | deny | deny | deny | deny | deny |
| PutVaultEnvelope for the reader of the owner's vault | sign-in | allow | deny | deny | deny | deny | deny |
| GetVaultEnvelopes of the owner's vault | sign-in | allow | allow | allow | allow | deny | deny |
| CreateOrg | sign-in | allow | deny | allow | allow | allow | deny |
| AppendOrgLogEntry to the owner's org | sign-in | allow | deny | deny | deny | deny | deny |
| GetOrgLog of the owner's org | sign-in | allow | allow | allow | allow | deny | deny |
| SetOrgMember of the reader in the owner's org | sign-in | allow | deny | deny | deny | deny | deny |
| CreateOrgInvite for the owner's org | sign-in | allow | deny | deny | deny | deny | deny |
| ListOrgInvites of the owner's org | sign-in | allow | allow | allow | allow | deny | deny |
| RedeemOrgInvite of an owner's invitation | sign-in | allow | deny | allow | allow | allow | deny |
| PutOrgProposal for the owner's org | sign-in | allow | deny | deny | deny | deny | deny |
| PutOrgApproval of the owner's proposal | sign-in | allow | deny | deny | deny | deny | deny |
| ListOrgProposals of the owner's org | sign-in | allow | allow | deny | deny | deny | deny |
| DeleteOrgProposal of an owner's proposal | sign-in | allow | deny | deny | deny | deny | deny |
| GetOrgIdP of an org of the owner | sign-in | allow | allow | allow | allow | deny | deny |
| SetOrgIdP of a fresh org of the owner | sign-in | allow | deny | deny | deny | deny | deny |
| ClearOrgIdP of a fresh mirrored org with the owner's login | sign-in | allow | deny | deny | deny | deny | deny |
| ResetIdPSubject of the reader in a fresh org of the owner | sign-in | allow | deny | deny | deny | deny | deny |
| LinkVaultOrg of the owner's vault to an org of the owner | sign-in | allow | deny | deny | deny | deny | deny |
| PresentIdPAssertion for a fresh mirrored org | sign-in | allow | allow | allow | allow | deny | deny |
| PutAccessRequest for the owner's vault | sign-in | allow | deny | allow | allow | deny | deny |
| ListAccessRequests of the owner's vault | sign-in | allow | allow | deny | deny | deny | deny |
| ListOwnAccessRequests | sign-in | allow | allow | allow | allow | allow | deny |
| DeleteAccessRequest of a reader's request | sign-in | allow | deny | allow | absent | absent | deny |
| CreateAgentRequest of a machine | sign-in | deny | deny | deny | deny | deny | allow |
| GetAgentDecision of the machine's request | sign-in | deny | deny | deny | deny | deny | allow |
| ListAgentRequests | sign-in | allow | allow | allow | allow | allow | deny |
| PutAgentDecision of a request of the owner's machine | sign-in | allow | deny | absent | absent | absent | deny |
| CreateShareLink for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| ListShareLinks of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| RevokeShareLink of an owner's share link | sign-in | allow | deny | absent | absent | absent | deny |
| OpenShareLink of an owner's share link with its access secret | allow | allow | allow | allow | allow | allow | allow |
| SendShareLinkCode for an owner's share link with email | allow | allow | allow | allow | allow | allow | allow |
| CreateRequestLink for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| ListRequestLinks of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| GetRequestInbox of an owner's request link | sign-in | allow | allow | absent | absent | absent | deny |
| DeleteRequestSubmission of an owner's submission | sign-in | allow | deny | absent | absent | absent | deny |
| RevokeRequestLink of an owner's request link | sign-in | allow | deny | absent | absent | absent | deny |
| OpenRequestLink of an owner's request link with its access secret | allow | allow | allow | allow | allow | allow | allow |
| SubmitRequestLink to an owner's request link with its access secret | allow | allow | allow | allow | allow | allow | allow |
| SendRequestLinkCode for an owner's request link with email | allow | allow | allow | allow | allow | allow | allow |
| CreateEmergencySetup for an own emergency authority | sign-in | allow | deny | allow | allow | allow | deny |
| DeleteEmergencySetup of an own setup | sign-in | allow | deny | allow | allow | allow | deny |
| ListEmergencyShares | sign-in | allow | allow | allow | allow | allow | deny |
| CreateEmergencyRequest for the owner's setup | sign-in | absent | deny | allow | allow | absent | deny |
| ListEmergencyRequests | sign-in | allow | allow | allow | allow | allow | deny |
| VetoEmergencyRequest of a request against the owner's setup | sign-in | allow | deny | absent | absent | absent | deny |
| PutEmergencyRelease for the reader's request after the waiting period | sign-in | absent | deny | absent | allow | absent | deny |
| ListEmergencyReleases of the reader's request | sign-in | absent | absent | allow | absent | absent | deny |
| BeginAccountDeletion for the own account | sign-in | allow | deny | allow | allow | allow | deny |
| DeleteAccount with an unknown challenge | sign-in | deny | deny | deny | deny | deny | deny |
| ExportAccountData of the own account | sign-in | allow | allow | allow | allow | allow | deny |
| GetVaultAudit of the owner's vault | sign-in | allow | allow | deny | deny | deny | deny |
| GetPushConfig | sign-in | allow | allow | allow | allow | allow | deny |
| RegisterPush for the own device | sign-in | allow | deny | allow | allow | allow | deny |
| UnregisterPush for the own device | sign-in | allow | deny | allow | allow | allow | deny |
| GetTreeHead | allow | allow | allow | allow | allow | allow | allow |
| GetConsistencyProof from 1 to 1 | allow | allow | allow | allow | allow | allow | allow |
| AddCosignature of an allowed witness | allow | allow | allow | allow | allow | allow | allow |
| GetTreeLeaves 0 to 1 | sign-in | allow | allow | allow | allow | allow | deny |

## Open points

- **Authority registration is a client claim** (spec/02 LC-1, LC-2). `RegisterAuthority` stores a bundle the
  server cannot match with the account log; clients flag authorities and credentials the log does not list.
- **Sharing (spec/05 §8.1):** vault and org membership is a mirror that clients set from the entries
  they append; the server cannot check it against the logs and does not try. Linking needs consent: org membership
  starts only with a redeemed invitation, and a vault admin adds only accounts that share an org with it whose IdP
  gate admits the admin (spec/24 IP-14). Every org member can read every other member's account
  log (public keys, encrypted names; OI-44). Org RPCs use the vault privileges. Machines read only their owner's account log (spec/05 §10 MA-6, OI-42).
- **Machine registration is a client claim** like authority registration: the server cannot check the fingerprint
  comparison (MA-1); machines check their grants against the vault log.
- **Denial of service by design limits (OI-39, decided 2026-12-21):** sign-in begins store nothing (stateless MAC
  challenges, spec/05 SV-2a), and pairing requests are taken only while a device of the account holds the pairing
  window open (PR-11, 8 per window, reopening starts afresh), machine requests only while a device holds the
  account's machine window open (MA-7, OI-301, the same limits). Still exhaustible by anyone who knows the account
  id: the 10 recovery fetches per hour; per-address limits mitigate (an IPv6 address counts with its whole /64).
- **Not yet built:** OpenTelemetry, server-sent events for new heads (SY-2), step-up for authority changes
  (account deletion and the retention of the access log exist since AP 2.9, spec/05 §15). Container image, Quadlet and systemd sandbox, squawk and the release
  pipeline: `docs/betrieb.md`.
