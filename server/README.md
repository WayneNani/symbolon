# Symbolon server

API server of Symbolon (AGPL-3.0, see `LICENSE`). Phase 1 skeleton after the go-rls-template (konzept §10, §12;
umsetzungsplan AP 1.1).

**Trust model.** Clients treat this server as an adversary (spec/00). It stores opaque byte strings (log entries,
heads, item blobs, envelopes, pairing messages) and enforces only who may read or write which of them. It does no
cryptographic validation of content: only sizes, sequence continuity (seq n needs seq n − 1 with the stated hash;
item rev n needs rev n − 1) and uniqueness (one write per log position, head position, item revision and id).
Clients validate signatures, chains, heads and envelopes and detect a server that lies. The only signatures the
server verifies are sign-in signatures and request proofs, which decide access, never content.

The server serves no HTML: the only routes are the Connect services and `GET /healthz`. No cookies, no CORS.

## Layout

| Path | Content |
|---|---|
| `cmd/symbolon-server` | the server; routes are mounted only here (`routes`) |
| `cmd/symbolon-admin` | `migrate`, `invite` (single-use account invite), `status` (counts only) |
| `internal/api` | Connect handlers; `NewHandler` is the only way to mount them (rate limit → privilege → validation) |
| `internal/auth` | sessions, request proofs, sign-in messages, WebAuthn (RP ID `symbolon.tools`), privilege interceptor |
| `internal/store` | the only database access (depguard); RLS identity per transaction; typed errors |
| `internal/ratelimit` | token buckets per client address, trusted-proxy handling |
| `internal/telemetry` | request ids, access log, redacting logger (no OpenTelemetry yet) |
| `internal/admin` | logic of `symbolon-admin` |
| `internal/testdb` | fresh migrated database per test; skips without `SYMBOLON_TEST_DATABASE_URL` |
| `migrations` | goose migrations (embedded); applied ones never change |
| `proto` | contract (`symbolon/authz/v1`, `symbolon/v1`), buf config, generated code in `proto/gen` (committed) |
| `tools` | separate module pinning `buf` |

## Running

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
`SYMBOLON_WEBAUTHN_ORIGINS` (default `https://symbolon.tools`), `SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS`
(`android:apk-key-hash:…`), `SYMBOLON_TRUSTED_PROXIES` (CIDRs whose `X-Forwarded-For` is honoured).

## Tests

Unit tests run everywhere; integration tests need a disposable Postgres and skip cleanly without one:

```
podman run -d --name symbolon-pg-test -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=… docker.io/library/postgres:17
export SYMBOLON_TEST_DATABASE_URL='postgres://postgres:…@127.0.0.1:55432/postgres?sslmode=disable'
make race            # or: go test -race ./server/...
make cover-server    # statement coverage of server/ as a whole, gate 85 %
make generate-server # buf lint + regenerate proto/gen
podman rm -f symbolon-pg-test
```

Each test gets its own database (`internal/testdb`). CI runs the same in the job `server-db` with a Postgres
service container. Executable specifications:

- `internal/store/invariants_test.go`: RLS enabled and forced on every table; every table audited or exempt with a
  reason; audit log append-only even for the owner and superuser; `app_rw` owns nothing, is unprivileged, never
  deletes, cannot touch audit log, invites, challenges or recovery fetches, and cannot select ciphertext columns
  (marked `sensitive:`); SECURITY DEFINER only on an allowlist with fixed `search_path`; timeouts on `app_rw`.
- `internal/api/contract_test.go`: every RPC declares a privilege (deny by default), public RPCs are allowlisted
  with a reason, every request field has a protovalidate rule, every list response is bounded, validation runs
  after authorization.
- `internal/api/matrix_test.go`: the access matrix below.

## Session binding (proposal for OI-9)

All encodings are deterministic CBOR (`core/cbor`), signatures are the hybrid signatures of `core/crypto`
(`Sign(bundle, label, msg)`), `H` is SHA-256 with labels as in spec/01.

- **Sign-in message** (label `server-signin`): `{v: 1, server: origin, account: id, authority: id or empty,
  challenge: bytes, session: kid}`. `session` is the kid of the bundle the session is bound to (normally the
  device authority). `server` binds the signature to this server's origin.
  - Authority sign-in: `BeginAuthoritySignIn` returns a random 32-byte challenge (5 minutes, single use). The
    registered authority signs the message; if the session bundle is a different bundle (a recovery authority
    signing in for a new device), that bundle signs the same message too.
  - WebAuthn login: the WebAuthn challenge is `H(LABEL("webauthn-login") ‖ nonce ‖ session_kid)`, so the
    assertion itself binds the session key; the session bundle additionally signs the sign-in message with
    `authority` empty (proof of possession).
  - Account creation: the challenge is `H(LABEL("invite") ‖ invite token)`; the first device signs.
- **Session token**: 32 random bytes, base64url, sent as `Authorization: Symbolon <token>`; the database stores
  only `H(LABEL("session-token") ‖ token)`. Lifetime 24 hours (capped at 7 days in the database), no refresh:
  clients sign in again, which is cheap for device authorities. A session ends when its authority or credential is
  revoked, the account is disabled or the client signs out.
- **Request proof** (label `server-request`), header `Symbolon-Proof: base64url(CBOR{time, nonce(16), sig})`
  where `sig` covers `{v: 1, procedure: URL path, token: H(token), time, nonce, body: H(LABEL("request-body") ‖
  body as sent)}`. Accepted from 60 s in the past to 30 s in the future; nonces are remembered per process for the
  window. A stolen token is useless without the device key; a captured proof is valid only for the identical
  request. Residual: after a restart, or across several instances, a captured proof can be replayed once within
  60 s (identical request only). Cost: an ML-DSA-65 signature (≈ 4.6 KiB header) and verification per request.
- **WebAuthn**: RP ID `symbolon.tools` for every server (spec/02 §13), user handle = account id, user
  verification required, no attestation. Responses whose `clientExtensionResults` contain PRF results are refused
  before parsing: PRF output is the authority secret and must never reach the server; clients strip it. A sign
  counter that goes backwards fails the login.

## Schema (migrations/00001_init.sql)

Schema `app`, every table with RLS `ENABLE` + `FORCE`, owner policies for `app_owner`, explicit policies and
column grants for `app_rw`. Transaction identity: `app.account_id` and `app.privileges` (transaction-local, set by
`internal/store`); write policies check both, so a read-only session is refused by the database as well.

| Table | Content | `app_rw` |
|---|---|---|
| `privileges` | catalog: `account.read`, `account.write`, `vault.read`, `vault.write` | select |
| `accounts` | id, handle (unique, `^[a-z0-9][a-z0-9._-]{2,63}$`), disabled_at | own row; created only by `create_account()` |
| `invites` | hash of single-use invite tokens | none (definer function, admin) |
| `authorities` | account, id, kind, kid, bundle, removed_at | own account: select, insert, update |
| `webauthn_credentials` | credential id, public key JSON, optional authority id | own account; login via definer functions |
| `sessions` | token hash, account, method, authority/credential, bundle, privileges, expiry | own account: select (no bundle), revoke |
| `auth_challenges` | sign-in challenges, 5 min, ≤ 32 open per account | none (definer functions) |
| `log_entries` | (kind, log id, seq) PK, prev_hash, entry_hash, entry ≤ 1 MiB; continuity trigger | own account log; vault logs: read members, append admins |
| `vaults`, `vault_members` | vault owner; server-side role (read/write/admin) | members read; creator becomes admin |
| `vault_heads` | (vault, seq) PK, prev_hash, head_hash, head ≤ 64 KiB; continuity trigger | read members, append write/admin |
| `item_blobs` | (vault, item, rev) PK, blob ≤ 1 MiB + 64 KiB; rev trigger | metadata for members; blob only via `fetch_item_blobs()` |
| `envelopes` | account, id, recipient tag, log_seq, payload ≤ 320 KiB, cursor | own account metadata; payload only via fetch functions |
| `pairing_sessions` | pairing and confirmation rendezvous, 10 min, one request, one response, poll-token hash | own account; pairing creation and response pickup via definer functions |
| `recovery_fetches` | one row per unauthenticated recovery fetch: rate limit (10 per account and hour) and the transaction that may read the material | none (definer functions) |
| `audit_log` | append-only: trigger rows (key columns and changed column names, never values) and one `FETCH` row per returned blob and envelope | none |

## RPCs

| Service | RPC | Privilege |
|---|---|---|
| AuthService | CreateAccount, ResolveAccount, BeginAuthoritySignIn, FinishAuthoritySignIn, BeginWebAuthnLogin, FinishWebAuthnLogin | public |
| | BeginWebAuthnRegistration, FinishWebAuthnRegistration, RegisterAuthority, RevokeAuthority | account.write |
| | SignOut | authenticated |
| AccountService | AppendAccountLogEntry, PutEnvelope | account.write |
| | GetAccountLog, GetEnvelopes | account.read |
| | FetchRecoveryMaterial | public (rate limited) |
| VaultService | CreateVault, AppendVaultLogEntry, PutHead, PutItemBlob | vault.write |
| | GetVaultLog, GetHeads, GetItemBlobs | vault.read |
| PairingService | CreatePairing, TakePairingResponse | public |
| | GetPairingRequest, CompletePairing, CreateConfirmation, GetConfirmationRequest, CompleteConfirmation, TakeConfirmationResponse | account.write |

Errors are generic (`toConnect`); details go to the log with the request id. A lost race for a position answers
`ABORTED` (refetch and rebase, SY-3), a gap or wrong prev hash `FAILED_PRECONDITION`, a taken id `ALREADY_EXISTS`.

## Access matrix

Executable specification: `internal/api/matrix_test.go` runs every row against the real stack and fails when an RPC
has no row. Cells: `allow`, `deny` (PermissionDenied), `sign-in` (Unauthenticated), `absent` (NotFound: the row is
invisible to the caller).

| Action | anonymous | owner | readonly | reader | writer | stranger |
|---|---|---|---|---|---|---|
| CreateAccount with an invite | allow | allow | allow | allow | allow | allow |
| ResolveAccount of the owner | allow | allow | allow | allow | allow | allow |
| BeginAuthoritySignIn | allow | allow | allow | allow | allow | allow |
| FinishAuthoritySignIn as the owner's device | allow | allow | allow | allow | allow | allow |
| BeginWebAuthnLogin to the owner's account | allow | allow | allow | allow | allow | allow |
| FinishWebAuthnLogin to the owner's account | allow | allow | allow | allow | allow | allow |
| BeginWebAuthnRegistration for the own account | sign-in | allow | deny | allow | allow | allow |
| FinishWebAuthnRegistration for the own account | sign-in | allow | deny | allow | allow | allow |
| RegisterAuthority for the own account | sign-in | allow | deny | allow | allow | allow |
| RevokeAuthority of an own authority | sign-in | allow | deny | allow | allow | allow |
| SignOut | sign-in | allow | allow | allow | allow | allow |
| AppendAccountLogEntry to the own log | sign-in | allow | deny | allow | allow | allow |
| GetAccountLog of the own account | sign-in | allow | allow | allow | allow | allow |
| PutEnvelope for the own account | sign-in | allow | deny | allow | allow | allow |
| GetEnvelopes of the own account | sign-in | allow | allow | allow | allow | allow |
| FetchRecoveryMaterial of the owner | allow | allow | allow | allow | allow | allow |
| CreateVault | sign-in | allow | deny | allow | allow | allow |
| AppendVaultLogEntry to the owner's vault | sign-in | allow | deny | deny | deny | deny |
| GetVaultLog of the owner's vault | sign-in | allow | allow | allow | allow | deny |
| PutHead to the owner's vault | sign-in | allow | deny | deny | allow | deny |
| GetHeads of the owner's vault | sign-in | allow | allow | allow | allow | deny |
| PutItemBlob to the owner's vault | sign-in | allow | deny | deny | allow | deny |
| GetItemBlobs of the owner's vault | sign-in | allow | allow | allow | allow | deny |
| CreatePairing for the owner's account | allow | allow | allow | allow | allow | allow |
| GetPairingRequest of the owner's pairing | sign-in | allow | deny | absent | absent | absent |
| CompletePairing of the owner's pairing | sign-in | allow | deny | absent | absent | absent |
| TakePairingResponse with the poll token | allow | allow | allow | allow | allow | allow |
| CreateConfirmation for the own account | sign-in | allow | deny | allow | allow | allow |
| GetConfirmationRequest of the owner's confirmation | sign-in | allow | deny | absent | absent | absent |
| CompleteConfirmation of the owner's confirmation | sign-in | allow | deny | absent | absent | absent |
| TakeConfirmationResponse of the owner's confirmation | sign-in | allow | deny | absent | absent | absent |

## Open points

- **OI-9:** the session-binding formats above (labels `server-signin`, `server-request`, the WebAuthn challenge
  derivation, the hash labels `session-token`, `poll-token`, `invite`, `request-body`, `webauthn-login`) must go
  into spec/05 and the label registry; test vectors follow from them.
- **Authority registration is a client claim.** `RegisterAuthority` stores a bundle the server cannot match with
  the account log (it does not parse entries). A session of the account can register any authority for its own
  account; clients detect authorities the log does not list (spec/02 §3.5 asks the server to accept only logged
  credentials: not implementable without parsing logs).
- **Sharing (phase 2):** org logs are accepted by the schema but no policy admits them yet; vault membership
  changes, envelopes to other accounts (grants), account-log reads by co-members and machines (spec/05 §10) need
  RPCs and policies.
- **Denial of service by design limits:** anyone who knows an account id can occupy its 32 open sign-in
  challenges, its 8 open pairings and its 10 recovery fetches per hour. Per-address limits mitigate; a per-account
  limit that cannot be exhausted by others needs a different design (proof of work, or pairing ids that only the
  device can register).
- **Replay cache per process**; a shared one (database) would close the restart window at one write per request.
- **Not yet built:** OpenTelemetry, server-sent events for new heads (SY-2), gossip, deletion and retention
  (OI-5), step-up for authority changes, squawk for migrations, container image and systemd sandbox (AP 1.8).
