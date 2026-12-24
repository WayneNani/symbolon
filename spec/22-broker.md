# 22 Broker: short-lived credentials for CI jobs (phase 4, AP 4.1)

Draft 1. A CI job proves who it is with the **OIDC ID token** of its platform (GitHub Actions, Forgejo Actions) and
receives short-lived credentials in exchange: values of vault items, **dynamic Postgres users** that are dropped after
their lifetime, and **SSH certificates** signed by a CA key that the broker holds. The broker, **`symbolon-broker`**,
is an optional, separate program on its own host (konzept §1.1 item 2, §8.4: "Dienst mit Schlüsseln, eigenes
Programm, eigene VM, nicht installiert"). Towards Symbolon it is an ordinary **machine** (05 §10): a human approved
its identity, it reads the vaults granted to it, validates everything the server sends and decrypts locally. Its
**policy** is itself a vault item, so the server can neither read nor forge it (§3). Nothing in Symbolon's formats,
protocols or server changes: the broker is a client.

Rules are numbered BR-1… . Implementation: `internal/broker` (tokens, keys, policy, issuance, HTTP service),
`internal/broker/pgroles` (Postgres driver of the dynamic users), `internal/broker/job` (the job side), `core/crypto`
(`jose.go`: JWK keys and JWS verification; `scram.go`: SCRAM-SHA-256 verifiers; `sshcert.go`: SSH certificates),
`cmd/symbolon-broker` (binary), `cmd/symbolon` (`symbolon broker run|export`), `packaging/broker/` (image and systemd
unit), user documentation `docs/broker.md`, model M15 (`spec/formal/m15-broker.pv`).

## 1. Parties, goals and the trust concentration

| Party | Is | May |
|---|---|---|
| Symbolon server | the adversary of 00 | everything of 00 towards the broker's machine (withhold, roll back, fork, forge); it sees the machine's sign-ins and fetches (05 MA-4). It is not on the path between job and broker |
| `symbolon-broker` | a machine of the vault owner on a dedicated host | read the vaults granted to it, verify ID tokens, issue what the policy allows |
| CI platform (OIDC issuer) | trusted for the claims it signs | sign ID tokens for any job it runs: for **every** repository on the platform, including the attacker's own (GitHub's issuer is shared by all of github.com) |
| CI job | holds a token for its own claims | obtain the credentials of the roles its claims match (BR-14) |
| Attacker | any network position between job, broker, platform and the Symbolon server; jobs in its own repositories on the same platform; pushes to branches of the honest repository that the policy does not trust; tokens that leaked after use (logs) | nothing else, unless it controls the broker host (§1.1) |
| Targets | Postgres servers, SSH servers that trust the broker's CA | accept what the broker issued |

Goals:

- **BG1** (authorisation): a credential is issued only for a token that the configured issuer signed for the broker's
  audience, that is within its lifetime, that was not used before, and whose claims match a role of the current
  policy; the job receives exactly that role's credentials (M15 A1, A2).
- **BG2** (server): the server learns nothing it does not learn from any machine, cannot read the policy or the
  secrets the broker uses and cannot widen the policy: every policy and every value comes from a vault log, head
  chain and blobs the machine validated (MS-1…MS-5). It can delay a change (withhold, freeze; HD-9) and deny service.
- **BG3** (short life): dynamic credentials expire on their own (`VALID UNTIL`, certificate validity) and dynamic
  Postgres users are dropped after their lifetime, also after a crash of the broker (BR-26).
- **BG4** (audit): every issuance and every refusal is written to a hash-chained local audit log, without values,
  tokens or passwords (BR-33).
- **BG5** (attack surface): one HTTPS endpoint, no listing, no metadata, no keys from tokens, no network fetch that a
  token can direct; a small binary on a host of its own.

Non-goals: writing to Symbolon (machines are read-only, MK-3), PKI (X.509) certificates (OI-221), other identity
providers than the two CI platforms (the issuer table is generic, but only these are tested), credentials for
people.

### 1.1 Trust concentration (deliberate)

The broker breaks end-to-end encryption by design, like every integration that hands secrets to workloads that hold
no Symbolon key (konzept §8.4). It is a **deliberate concentration of trust**:

- It holds the machine key and, while it runs, the plaintext of every value in its vaults: the **SSH CA private
  key**, the **Postgres admin credential** of each target, the static secrets and the policy.
- Whoever controls the broker host can therefore issue **anything** those keys allow, not only what the policy
  allows: certificates for every principal the CA is trusted for, Postgres roles within the admin's privileges, every
  static secret. The policy, the TTLs and the rate limits bind the honest broker only.

The blast radius is bounded **outside** the broker (docs/broker.md): one broker vault per environment that holds only
what the broker needs (MA-6 makes it owner-only anyway); a dedicated SSH CA per broker whose public key the targets
trust only for the principals of the broker's roles (`AuthorizedPrincipalsFile`, never a host-wide
`TrustedUserCAKeys` for root); a Postgres admin role with `CREATEROLE` (no superuser), `ADMIN OPTION` only on the
template roles, which on PostgreSQL 16 and later limits it to the roles it created; a host of its own (a VM with TPM
where available, konzept §8.4), no other services, SSH access only for its operators. Detection: the audit chain
(BR-33) shipped off the host, the server's audit of the machine's fetches (MA-4). Recovery after a compromise:
`revoke` + `rotate` the broker's vaults and `RevokeMachine` (MA-5), a new CA key (the targets' trusted CA list), a
new Postgres admin password, dropping leftover roles with the prefix (BR-24).

### 1.2 Integration choice

| Option | Decision |
|---|---|
| **Broker as a machine of Symbolon, own program and host** | **Chosen** (konzept §8.4). E2E stays intact for everything else; the server stays dumb. |
| Server-side OIDC and dynamic secrets in the Symbolon server | Rejected: the server would need plaintext (breaks the core goal) and keys; every installation would carry the attack surface. |
| Job-held machine identity per repository (a long-lived machine key as a CI secret) | Possible today without the broker (05 §10), but it is a long-lived secret in the CI system; Gate G4 asks for CI jobs without long-lived secrets. |
| Third-party JWT library | Rejected: the verification is small and the surface of general JOSE libraries (algorithm negotiation, embedded keys, `crit`) is the attack surface §4 removes. Standard library only, keys and signatures in `core/crypto`. |

## 2. The broker as a machine

- BR-1 (identity): `symbolon-broker` is a machine of 05 §10 with every rule of MK-1…MK-4, MA-1…MA-7 and MS-1…MS-5.
  The machine key is generated **on the broker host** (`symbolon machine init` with `SYMBOLON_HOME` set to the
  broker's data directory), approved by a human on a device of the owner with the fingerprint comparison
  (`symbolon machine approve`, MK-2, MA-1) and accepted under local vault names (`symbolon machine accept --name`).
  The broker opens that directory (`platform-secret` and `machine/`) and never writes Symbolon data; the machine
  state advances on every fetch.
- BR-2 (vaults): the policy, the SSH CA key, the Postgres admin credentials and the static secrets are items of
  vaults granted to the machine (owner-only, MA-6). Operators SHOULD use one vault per broker and environment.
  References use the grammar `symbolon://<vault>/<item>[/<field>]` of 21 KE-7 (vault: the local grant name; item: the
  exact title or `id:` plus 8…32 hex digits; field: a label or kind) and resolve like `symbolon read` (21 KE-9): more
  than one matching item is an error, never the first one found.
- BR-3 (fetching): every read goes through the machine (MS-3): live first, the encrypted cache only when the server
  is unreachable (`machine.ErrUnreachable`) and the entry is younger than its TTL. A vault fetched **live** is reused
  from memory for a short window (default 15 s, 0…300 s), so that a burst of issuances costs one fetch; a cache hit
  is never reused. Fetches are serialised and bounded by 30 s each. Any validation failure (rollback, fork, forged
  data, trust anchor) yields no value and refuses the issuance (502).
- BR-4 (revocation): taking the broker's access away is `revoke` + `rotate` in its vaults and `RevokeMachine` at the
  server (MA-5). A revoked machine cannot sign in; that is not "unreachable", so the broker fails closed at once
  (except for the window of BR-3).

## 3. The policy

- BR-5 (source): the policy is the value (`machine.Secret.Value`) of one vault item named by the local configuration
  (`policy`, a reference of BR-2), JSON of at most 64 KiB (the field limit of 04 IT-1). Its integrity and its history
  come from the vault: only writers of the vault (the owner's devices, MA-6) can change it, every revision is signed
  and kept (04 HI-1), and the server can neither read nor forge it (BG2). A signed configuration file was rejected: it
  needs a second trust anchor on the broker host, and an attacker with write access to that host has the machine key
  anyway (§1.1).
- BR-6 (refresh and age): the broker fetches the policy at start and every 60 s (configurable 10 s…1 h). It issues
  only while it holds a valid policy that was fetched **live** at most `policy_max_age` ago (default 1 h, at least the
  refresh interval, at most 30 days, the longest machine cache TTL); after that every issuance is 503 until a live
  fetch succeeds. A policy served from the machine cache keeps the age of its last live fetch. Consequence: an
  attacker who cuts the broker off the Symbolon server delays a narrowing of the policy by at most `policy_max_age`; a
  server that answers but freezes the vault delays it indefinitely (HD-9; stop the service or revoke the machine,
  BR-4).
- BR-7 (invalid policy): a policy that fails to parse or to validate (BR-8…BR-13) **replaces** the current one with
  "nothing is allowed" (fail closed; a typo in a narrowing must not keep the wider old policy) and is logged with the
  reason; the next valid revision restores service. An item that is missing or not exactly one match is the same.
- BR-8 (format): strict JSON: unknown members, duplicate member names (at any level), trailing data, wrong types and
  values outside the limits are errors. Durations are Go duration strings (`"15m"`). Top level:
  `{"v": 1, "audience": A, "issuers": […], "postgres": […], "ssh_cas": […], "roles": […], "agent_roles": […]}`
  (`agent_roles` optional, §5a).
- BR-9 (audience): `audience` is one string of 1…256 printable ASCII characters (the broker's URL is recommended)
  and is the only audience the broker accepts (BR-18).
- BR-10 (issuers): at most 8, each `{"name", "issuer", "jwks_url" | "jwks", "ca", "algorithms", "max_lifetime"}`:
  `name` matches `[a-z0-9][a-z0-9-]{0,31}` and is unique; `issuer` is an `https://` URL without user info, query or
  fragment, unique, compared byte for byte with the token's `iss`; exactly one of `jwks_url` (an `https://` URL on
  the **same host and port** as `issuer`, fetched by the broker, BR-20) and `jwks` (a pinned JWK set inline, BR-21);
  `ca` optional, a reference of BR-2 to a PEM bundle that replaces the system roots for this issuer's JWKS fetches
  (self-hosted Forgejo); `algorithms` a non-empty subset of `["RS256", "ES256"]` (default `["RS256"]`);
  `max_lifetime` the longest accepted `exp − iat`, 1 min…6 h (default 1 h).
- BR-11 (Postgres targets): at most 16, each `{"name", "host", "port", "database", "admin", "tls", "ca",
  "max_roles"}`: `admin` a reference of BR-2 to a login item (field `username`, value = password); `tls` is
  `"verify-full"` (default) or `"disable"`, which is accepted only for a loopback `host` (tests); `ca` an optional
  PEM reference; `max_roles` the most live dynamic users of this target (1…1000, default 20). Identifiers
  (`database`, template roles) match `[a-z_][a-z0-9_]{0,62}`. The former member `owner` (a role that received the
  objects of dropped dynamic users) is a policy error with its own reason (BR-25), so that a policy written for it
  stops issuing before its objects would be dropped.
- BR-12 (SSH CAs): at most 8, each `{"name", "key"}` with `key` a reference of BR-2 to an ssh-key item: the private
  key (field kind `ssh-private-key`) and, if it is passphrase-protected, the item's `passphrase` field (09 SA-3
  limits apply). Ed25519, ECDSA P-256/384/521 and RSA (3072…8192 bits, signatures `rsa-sha2-512`) are accepted.
- BR-13 (roles): at most 256, each `{"name", "issuer", "claims", "secrets", "postgres", "ssh", "max_per_hour"}`:
  `name` matches `[a-z0-9][a-z0-9-]{0,62}` and is unique; `issuer` names one issuer (a role binds exactly one
  issuer; M15 S7); `claims` is the matcher of BR-14; at least one of `secrets`, `postgres`, `ssh`;
  `max_per_hour` 1…10 000 (default 120). `secrets` is a list of at most 64 `{"env", "ref"}` with `env` matching
  `[A-Z_][A-Z0-9_]{0,127}`, unique, not reserved (BR-37). `postgres` is `{"target", "roles", "ttl",
  "connection_limit"}` with 1…16 template roles, `ttl` 1 min…12 h (default 15 min), `connection_limit` 1…100
  (default 5). `ssh` is `{"ca", "type", "principals", "ttl", "source_addresses", "force_command", "extensions"}` with
  `type` `"user"` (default) or `"host"`, 1…32 principals of 1…128 printable ASCII characters without spaces or
  commas, `ttl` 1 min…12 h (default 10 min), `source_addresses` an optional list of up to 32 CIDR blocks,
  `force_command` an optional command of at most 1024 printable characters, `extensions` a subset of
  `["permit-pty", "permit-port-forwarding", "permit-user-rc"]` (user certificates only; agent and X11 forwarding are
  never granted). A static secret whose reference is the item of an SSH CA key or of a Postgres admin credential,
  or whose value is a field of kind `ssh-private-key`, is a policy error: the broker's own keys are never issuable.
  The broker compares the items at every issuance, because a role can name the item of an own key by its id. While one
  of its own keys (BR-38 lists more) does not resolve (the item is missing, renamed or ambiguous, or its vault cannot
  be fetched), it cannot compare and issues **no** static secret; the error in its log names the reference.
- BR-14 (claim matcher): `claims` maps claim names (`[a-z_][a-z0-9_]{0,62}`, not one of `iss`, `aud`, `exp`, `nbf`,
  `iat`, `jti`) to non-empty lists of at most 64 patterns. A pattern is an exact value or a value ending in one `*`
  (any suffix, also empty); `*` elsewhere is a policy error. A role matches a token when **every** listed claim is
  present and its value matches **one** of its patterns. A claim value is a JSON string, an integer (compared in
  decimal without sign, fraction or exponent) or a boolean (`"true"`, `"false"`); any other type, a missing claim
  or a value longer than 1024 bytes never matches. Every role MUST constrain `repository` with patterns that are
  exact `owner/name` or `owner/*` (owner non-empty, no `*` inside), and MUST constrain `ref` or `environment`
  (M15 S2, S6): the platform signs tokens for every repository and branch it runs. The bare pattern `*` in `ref` or
  `environment` is a policy error: it matches every branch, and every environment a workflow names (GitHub creates
  a referenced environment on first use), so it would satisfy the rule without constraining anything.

## 4. Verifying the ID token

The token comes in `Authorization: Bearer <JWT>` (BR-30). The steps run in this order; any failure is 401 with no
detail for the client and the reason in the log (BR-33). The verifier uses `core/oidc` for strict JSON, JWK sets
(BR-20), the shape and header (BR-15, BR-16), the audience (BR-18) and the time rules it shares with spec/24 IP-10
(BR-19 without `max_lifetime` and the restart fence): one parser for both verifiers (OI-254). Keys and signatures
are in `core/crypto`.

- BR-15 (shape): at most 8 KiB; exactly three segments separated by `.`; each segment is unpadded base64url and
  decodes **strictly** (no padding, no other alphabet, no non-zero trailing bits), so every byte string has exactly
  one accepted encoding; the header decodes to at most 1 KiB, the payload to at most 6 KiB, the signature to at most
  1024 bytes.
- BR-16 (header): a JSON object (strict: duplicate members rejected) with the members `alg` (required), `kid`
  (required, 1…256 bytes), `typ` (optional, `"JWT"`) and `x5t` (optional, ignored) and **no other**. In particular
  `jku`, `jwk`, `x5u`, `x5c`, `crit`, `b64`, `zip` and `enc` are rejected: the broker never takes a key, a URL or a
  processing instruction from a token (M15 S5). `alg` must be `RS256` or `ES256` and in the issuer's `algorithms`;
  `none`, `HS*`, `PS*` and everything else are rejected, so a symmetric key or a public key used as an HMAC secret
  never verifies anything.
- BR-17 (issuer and key): the payload is a JSON object (strict) whose `iss` is a string equal to the `issuer` of
  exactly one configured issuer; the key is the one with the header's `kid` in **that issuer's** set (kids of other
  issuers are never consulted); the key's algorithm (from its `kty`/`crv`, BR-20) must equal the header's `alg`
  (no key confusion: an RSA key never verifies ES256 and vice versa). An unknown kid triggers a refresh of a fetched
  set (BR-20) and is 401 if it is still unknown. Then the signature is verified over the ASCII bytes
  `header "." payload` (RS256: RSASSA-PKCS1-v1_5 with SHA-256; ES256: the 64-byte `r ‖ s` of RFC 7518 §3.4 with
  SHA-256). Claims are interpreted only after the signature verified.
- BR-18 (audience): `aud` is a string equal to the policy's `audience`, or an array of exactly one such string. A
  token with several audiences is rejected: it was meant for other relying parties too (M15 S1).
- BR-19 (time): with the clock skew `L` = 60 s: `exp` and `iat` are required integers, `nbf` an optional integer;
  `now < exp + L`, `iat ≤ now + L`, `nbf ≤ now + L` if present, `iat < exp`, `exp − iat ≤ max_lifetime`. Tokens
  issued before the broker's **restart fence** (`iat < start + L`, where `start` is the process start) are rejected,
  because the replay cache (BR-22) lives in memory; a job retries with a fresh token (M15 S3).
- BR-20 (fetched key sets): `jwks_url` is fetched over HTTPS (TLS 1.2 or later; system roots or the issuer's `ca`),
  without proxies, redirects or cookies, within 10 s, with a body of at most 64 KiB, on first use and every hour,
  and on an unknown kid at most once per 60 s per issuer. Fetches are serialised per issuer: a host that does not
  answer delays neither tokens of other issuers nor tokens of its own issuer whose `kid` a set younger than an hour
  holds, and a fetch does not end with the request that started it. A set is a JSON object (strict) with `keys`, at most 32 keys;
  a key with `use` other than `sig`, another `kty`, another curve or an `alg` other than RS256/ES256 is skipped; a
  key without `kid` is skipped; an RSA key needs `e` = 65537 and a modulus of 2048…8192 bits, an EC key P-256 and a
  point on the curve; a malformed key of a supported type, a key of a supported type with a member of a private key
  (`d`, for RSA also `p`, `q`, `dp`, `dq`, `qi`, `oth`: the platform published its signing key, so anyone can sign
  tokens with it) or a duplicate `kid` rejects the whole set. A failed
  refresh keeps the last good set for at most 24 h; after that the issuer's tokens are 503. The key set is
  authenticated only by TLS to the issuer's host; inline keys (BR-21) remove that dependency.
- BR-21 (pinned key sets): `jwks` holds the key set inline with the rules of BR-20 and is never fetched; a rotation
  at the platform needs a policy change.
- BR-22 (replay): the replay key of a token is SHA-256 of its signing input (`header "." payload`); with BR-15's
  unique encoding it identifies the signed content regardless of the signature's encoding (ES256 signatures are
  malleable) and works without `jti` (Forgejo does not send one). After the token, the role (BR-23) and the request's
  public key (BR-28) were checked and **before** the role's rate limit (BR-32) and anything is issued, the key is
  inserted atomically; a key that is present is 401 (one token, one exchange; M15 A2, S4). So a replayed token never
  counts against a role's limit, and an exchange that fails after this point uses its token up (the job requests a
  new one). Entries live until `exp + L`; at most 65 536 entries, a full cache is 503 (never evicts a live entry).

## 5. Issuance

- BR-23 (role and request): the request names one role (BR-30). It must exist, name the token's issuer and match its
  claims (BR-14); otherwise 403 (an unknown role and a non-matching one look the same). Then the role's rate limit
  (BR-32) applies. A role's credentials are issued together: if one part fails, the request fails (502 or 503) and
  dynamic parts already created expire on their own (BR-26).
- BR-24 (Postgres user): the broker connects to the target with the admin credential (BR-11; TLS `verify-full`),
  checks the template roles (BR-27) and creates in one transaction
  `CREATE ROLE "symbolon_broker_<16 hex>" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  INHERIT CONNECTION LIMIT <n> PASSWORD '<SCRAM-SHA-256 verifier>' VALID UNTIL '<expiry, UTC>' IN ROLE <templates>`
  and `COMMENT ON ROLE … IS 'symbolon-broker <issuance id>'`. The name has 64 random bits; the password has 256
  random bits (43 characters base64url); the broker sends only the SCRAM verifier (4096 iterations, 16-byte salt),
  so the plaintext password never reaches the server's statement log. Statement parameters are impossible for
  utility statements; every embedded value is either validated against BR-11's identifier grammar or produced by the
  broker from a fixed alphabet, which is checked before the statement is built. The prefix `symbolon_broker_` is
  reserved for the broker; operators must not create such roles. A target with `max_roles` live dynamic users is
  503. The admin connection sets `search_path` to `pg_catalog, pg_temp` in its startup parameters, and every
  function, operator and catalog relation in the broker's statements is schema-qualified (`pg_catalog.starts_with`,
  `OPERATOR(pg_catalog.=)`, `pg_catalog.pg_roles`): a job whose template has `CREATE` on a schema of the default
  path could otherwise plant a better-matching overload (`public.starts_with(name, text)` beats
  `pg_catalog.starts_with(text, text)` for a `name` argument) that runs with the admin's privileges at the next
  count, check or reap.
- BR-25 (minimal rights): a dynamic user has no attribute beyond `LOGIN` and `INHERIT` and gets its rights only by
  membership in the template roles, which the operator created (`NOLOGIN`, the grants the job needs). When it is
  dropped, `DROP OWNED BY` removes the objects it owns and its grants; nothing is reassigned. A job's objects are
  untrusted: handed to another role (`REASSIGN OWNED`), a `SECURITY DEFINER` function or a view the job planted
  would run with that role's rights for every later caller, so a job of a read-only template could act as the
  application's owner. A receiving role free of privileges does not exist: Postgres gives an object to a new owner
  only if that role has `CREATE` on the object's schema (for a non-superuser admin). Objects that must outlive the
  job (migrations) are created as the application's owner: the template is a member of the owner with `SET` and
  without `INHERIT`, and the job runs `SET ROLE owner` (an explicit grant of the owner's rights to that template,
  docs/broker.md). `DROP OWNED BY` acts on the target database only (docs/broker.md: revoke `CONNECT` from
  `PUBLIC` on the other databases).
- BR-26 (expiry and drop): `VALID UNTIL` stops new logins at the expiry. A reaper runs at start and every 30 s per
  target: for every role with the prefix whose `rolvaliduntil` is before the database's `now()` it terminates the
  role's sessions (`pg_terminate_backend`), drops its objects and grants (BR-25) and drops the role. The prefix
  and `VALID UNTIL` in the database are the ledger, so roles of a crashed broker are dropped by the next one. A role
  whose drop fails stays expired (no login) and is retried and logged. Bound: an issued password works for logins
  until its expiry; open sessions end within 30 s after it plus the reaper's run time.
- BR-27 (template check): before the first issuance per target and policy revision, each template role must exist,
  be `NOLOGIN`, and neither it nor any role it is a member of (transitively, whatever the `INHERIT` and `SET` options
  of the grants) may have `SUPERUSER`, `CREATEROLE`, `CREATEDB`, `REPLICATION` or `BYPASSRLS` or be a built-in role
  (any role named `pg_*`, a prefix Postgres reserves for them). Otherwise the
  role's issuances are 502 and the reason is logged. The built-in roles are refused without an allow-list:
  `pg_execute_server_program`, `pg_read_server_files` and `pg_write_server_files` give a shell or file access as the
  database's OS user, `pg_read_all_data`, `pg_write_all_data` and `pg_maintain` reach every table, `pg_signal_backend`
  other sessions, and the monitoring roles (`pg_monitor`, `pg_read_all_settings`, `pg_read_all_stats`,
  `pg_stat_scan_tables`) the server's configuration and every session's queries. A template grants what the job
  needs through ordinary privileges (`GRANT SELECT ON …`); a job that needs a built-in role gets a static secret.
- BR-28 (SSH certificate): the request carries the job's public key (an `authorized_keys` line of 09 SA-2 types;
  the private key never leaves the job). The broker signs an OpenSSH certificate of the role's `type` with: a
  random 64-bit serial; key id `symbolon-broker:<issuance id>:<role>`; the role's principals; `valid after` = now −
  60 s; `valid before` = now + ttl; critical options `source-address` and `force-command` from the role (user
  certificates only); the role's extensions (none by default). The certificate is never longer valid than its ttl;
  there is no revocation list (OI-222), the short life is the revocation. A role with `ssh` and a request without a
  public key is 400.
- BR-29 (static secrets): the role's references resolve as BR-2 and are returned with their `env` names. A static
  secret is a long-lived value: the response is short-lived, the value is not. It stays valid until it is rotated in
  the vault and at its consumer; only the dynamic kinds are time-limited (docs/broker.md recommends dynamic kinds and
  per-environment items for CI).

## 5a. Tokens for AI agents

The broker also mints short-lived HTTP API tokens (Forgejo, GitHub Apps, OAuth 2.0, Proxmox VE, Cloudflare) and SSH
user certificates for AI agents (23 AG-17…AG-22). There is no ID token: the
authorisation is a **grant** that a device of the owner signcrypted to the broker's machine bundle after a human
approved the agent's request. The broker trusts the account identity of the current epoch, which it learns from the
owner's account log through its pinned trust anchor (05 MS-1…MS-5), as every machine does.

- BR-38 (agent roles): `agent_roles` is a list of at most 64 `{"name", "ttl", "max_per_hour"` and exactly one of
  `"forgejo"`, `"github_app"`, `"oauth2"`, `"ssh"`, `"proxmox"`, `"cloudflare"}`: `name` as BR-13, unique among the agent roles; `ttl` the longest life of
  a token, 1 min…1 h (default 15 min); `max_per_hour` 1…10 000 (default 60).
  - `forgejo` `{"url", "user", "password", "scopes", "ca"}`: the base URL (`https://`, BR-10 rules; `http://` only on a
    loopback host), the login of a bot user, `password` a reference of BR-2 whose value is its password (Forgejo
    creates and deletes tokens only with basic authentication), 1…16 token scopes `[a-z:-]{1,64}`
    (`read:repository`, `write:issue`), `ca` an optional PEM reference.
  - `github_app` `{"api", "app_id", "installation_id", "key", "repositories", "permissions"}`: the API base
    (`https://api.github.com` or a GitHub Enterprise API, `https://`), the app and installation ids (> 0), `key` a
    reference of BR-2 to the app's RSA private key (PEM, 2048…8192 bits), optional repository names (0…100,
    `[A-Za-z0-9._-]{1,100}`) and permissions (`{name: "read" | "write" | "admin"}`, names `[a-z_]{1,64}`) that narrow
    the installation token.
  - `oauth2` `{"token_url", "grant", "client_id", "client_secret", "refresh_token", "scopes", "audience", "ca"}`: a
    token endpoint (`https://`), `grant` `"client_credentials"` (default; RFC 6749 §4.4) or `"refresh_token"`
    (RFC 6749 §6, e.g. Home Assistant), `client_id` 1…256 printable ASCII characters, `client_secret` a reference of
    BR-2 (required for `client_credentials`, optional for `refresh_token`: a public client sends its `client_id`
    in the body instead), `refresh_token` a reference of BR-2 to the refresh token (exactly for `refresh_token`),
    0…32 scopes, an optional `audience` parameter, `ca` an optional PEM reference.
  - `proxmox` `{"url", "user", "password", "ca"}`: a Proxmox VE API base URL (Forgejo's rules), the user id
    `name@realm` of a bot user (at most 64 bytes; the name visible ASCII without `:`, `/`, `!`, `=` and `@`, the
    realm `[A-Za-z][A-Za-z0-9.\-_]+`), `password` a reference of BR-2 to its password (PVE creates tokens only in a
    ticket session; the user must not need a second factor), `ca` an optional PEM reference (PVE's own CA). The
    tokens are created without privilege separation: they carry exactly the ACLs of the bot user, which is the
    restriction (a user of its own with only the roles and paths agents need). Per-token ACLs are not offered: the
    bot user would need `Permissions.Modify` on those paths and could grant itself anything there.
  - `cloudflare` `{"api", "token", "account_id", "policies", "request_ips"}`: the API base (`https://`, default
    `https://api.cloudflare.com/client/v4`), `token` a reference of BR-2 to a parent token that may create tokens
    (API Tokens Write), `account_id` optional (32 lowercase hex digits: account tokens of that account; without it
    user tokens), `policies` 1…16 `{"effect": "allow", "permission_groups": [{"id"}], "resources": {key: "*"}}`
    with 1…64 permission group ids and 1…64 resources, each id 32 lowercase hex digits and each resource key
    `com.cloudflare.api.account.<id>` or `com.cloudflare.api.account.zone.<id>` (no wildcard over accounts or
    zones, no nested resources; the keys are the only member names of the policy outside `[a-z0-9_]`),
    `request_ips` 0…32 CIDR blocks in canonical form (the token's `condition.request_ip.in`).
  - `ssh` `{"ca", "principals", "source_addresses", "force_command", "extensions", "hosts"}`: an OpenSSH user
    certificate for the key of the agent's request (23 AG-20). `ca` names an SSH CA of BR-12; `principals`,
    `source_addresses`, `force_command` and `extensions` follow BR-13 `ssh` for a user certificate (agent and X11
    forwarding are never granted; `type` and `ttl` are not members here: the type is always `user`, the life the
    role's `ttl`). `hosts` lists 1…64 `{"name", "keys", "ca"}`: `name` a host of 23 AG-3 (the host the human
    approves), unique; `keys` 1…8 authorized_keys lines (key type and base64, no options) of the host's keys or,
    with `"ca": true`, of the CA that signs its host certificates. The broker hands them to the agent side, whose
    SSH agent signs only for a server that proves one of them (23 PX-16). A role without the host of the grant
    refuses it (BR-41).

  The references (also a public client's optional secret and a refresh token) are the broker's own keys (BR-13):
  no static secret of a CI role may name them.
- BR-39 (endpoint): `POST /v1/agent` with `Content-Type: application/cbor` and the canonical CBOR body
  `{v: 1, agent: id, request: id, grant: bytes}` of at most 64 KiB (23 AG-19); no bearer token. The global bucket
  (BR-32) applies before the body is read. The answer is 200 with `{v: 1, bundle: bytes, token: bytes}` as canonical
  CBOR (`application/cbor`, `Cache-Control: no-store`), errors are JSON as BR-31.
- BR-40 (grant): the broker syncs the owner's account log through its machine (live; unreachable is 503), opens the
  grant with its machine keys against the identity of the current epoch and exactly `ctx_grant` with its own machine
  id and the posted agent and request ids, decodes it strictly (exactly 8192 padded bytes), requires the same ids, a
  valid agent bundle, an active device authority as `approver`, valid handle, host, mode, role and rules, and
  `at ≤ now + 120 s`, `now < until ≤ at + 3600 s` at its own clock. Any failure is 401.
- BR-41 (role, limit, replay): the grant's role must be an agent role of the current policy (BR-6; otherwise 403)
  of the grant's kind: a role `ssh` exactly for a grant with `ssh_key` (23 AG-18, AG-20; otherwise 400, a request
  that does not fit the role, not an authorisation question), and for `ssh` the grant's host must be one of the
  role's `hosts` (otherwise 403). Then the role's `max_per_hour` applies (429). The replay key `SHA-256("agent-grant" ‖ request id)` is inserted into
  the replay cache (BR-22) until `until + L` before anything is minted: one token per grant (401 when present). The
  Because that cache lives in memory, a grant from before the broker's restart fence is refused with 401 `restarted`
  before its role is looked up: `at ≤ start + 120 s`, where `start` is the process start and 120 s is how far the
  approving device's clock may run ahead (BR-40), so no grant that an earlier process could have redeemed passes (the
  rule of BR-19 for ID tokens). The agent side reports it in plain words (23 AG-19); the human has to approve again,
  at the earliest two minutes after the restart (a persistent cache would lift this, OI-223). The
  order is deliberate: a request refused by the limit does not use up its grant (the agent can retry within the
  window), at the price that a replayed grant counts against the limit; agent roles have their own counters.
- BR-42 (minting): the adapter mints a token with ttl = min(the role's `ttl`, `until − now`). Forgejo: `POST
  /api/v1/users/{user}/tokens` with the scopes and the name `symbolon-broker-<16 hex>-<expiry in Unix seconds>`;
  GitHub: an RS256 app JWT (60 s back-dated, 9 min) for `POST /app/installations/{id}/access_tokens` with the
  repositories and permissions; OAuth 2.0: `grant_type=client_credentials` with `client_secret_basic`, or
  `grant_type=refresh_token` with the refresh token and `client_secret_basic` (with a secret) or `client_id` in the
  body (without), a token without `expires_in` is refused; an answer of the refresh token grant whose
  `refresh_token` differs from the one sent (rotation) is used, its new refresh token is dropped unread (the broker
  does not write to the vault) and the issuance is audited with `rotated` (BR-44; OI-225); Proxmox VE: a ticket
  (`POST /api2/json/access/ticket`; an answer with `NeedTFA` is refused), then `POST
  /api2/json/access/users/{user}/token/{id}` with `expire` (the end in Unix seconds, enforced by PVE) and
  `privsep=0`, the id `sb-<16 hex>-<expiry in Unix seconds>`, the answer's `full-tokenid` must be `{user}!{id}`
  and its `value` a UUID; the token value is the whole header value `PVEAPIToken={user}!{id}={uuid}`;
  Cloudflare: `POST /accounts/{id}/tokens` or `POST /user/tokens` with the parent token, the policies, the
  `request_ip` condition, `not_before` now − 60 s, `expires_on` the end (RFC 3339, enforced by Cloudflare) and the
  name of the Forgejo grammar; the answer needs `success: true`, a 32-hex `id`, the name sent, `expires_on` equal to
  the end and a value of 16…1024 bytes of the bearer-token alphabet (RFC 6750). Every adapter uses TLS 1.2 or later,
  no proxy, no redirects, 30 s, at most 64 KiB of JSON. SSH (no service): a user certificate of the role's CA for exactly the grant's `ssh_key` (never a key from
  the posted body; M18b S6), serial 64 random bits, key id `symbolon-broker:agent:<request id in hex>:<role>`, the
  role's principals, valid after now − 60 s and before now + ttl, the role's `source-address` and `force-command`
  critical options and extensions (`sshcert.go` of BR-28); the token value is the canonical CBOR
  `SSHToken = {v: 1, cert: bytes (the certificate's wire blob), hosts: [SSHHostRule]}` with the host keys of the
  role for the grant's host (`SSHHostRule` = `{key: bytes, ?ca: true}` as 09 SA-5). A value over 8192 bytes (a
  role with very many principals, addresses and RSA host keys) is refused before minting (502); `check-policy` does
  not compute it. SSH certificates cannot be revoked by the broker (OI-222): they end at `valid before`. The token
  (1…8192 bytes) is sealed with `ctx_token` from the broker's machine keys to the grant's agent bundle, padded to
  9216 bytes, with `expires` = the end the service reports (for SSH the certificate's end), at most now + ttl.
- BR-43 (revocation): Forgejo and Cloudflare tokens are deleted by a reaper at start and every 30 s: every token
  of the bot user (Cloudflare: of the account or of the parent token's user, up to 20 pages of 50) whose name has
  the exact form of BR-42 and whose encoded expiry has passed (the name is the ledger, so tokens of a crashed broker
  are deleted by the next one); names of another form are never touched. Proxmox VE tokens likewise by their id,
  but the reaper of a Proxmox role logs in only at its first run in a process and after the end of the latest
  token the process minted (or tried to mint) for the role, as PVE writes every login to its cluster log and
  enforces `expire` itself. A Proxmox or Cloudflare token whose answer is lost is deleted by the next run after its
  end. GitHub App and OAuth 2.0 tokens are not revoked: they end at the service's expiry (23 L7).
- BR-44 (audit): every request to `/v1/agent` writes one audit line (BR-33) with kind `agent`, the outcome and reason,
  the agent's machine id, the request id, the role, handle, host and mode, the approving device and, for an
  issuance, the token's non-secret reference (Forgejo: its name; GitHub: the installation; OAuth 2.0: the client id;
  Proxmox VE: the full token id `{user}!{id}`; Cloudflare: `{name}/{id}`; SSH: the key id) and its end, for a
  refresh token grant whose answer rotated the refresh token `rotated: true`, for SSH also `ssh` with the serial, the principals, the SHA256 fingerprint of the
  certified key and `valid_before`; never the grant, the token, the certificate or an adapter credential.

## 6. The service

- BR-30 (endpoint): `POST /v1/agent` (BR-39) and `POST /v1/exchange` with `Authorization: Bearer <JWT>` and a JSON body (strict, at most 16 KiB)
  `{"role": R, "ssh_public_key": K}` (`ssh_public_key` optional) and nothing else. Every other path is 404, every
  other method 405; there is no listing of roles, issuers or claims. Health endpoints are on a second, plain-HTTP
  listener that accepts only a loopback address (`/healthz`, `/readyz`; ready while a valid, fresh policy is
  loaded).
- BR-31 (responses): status codes 200, 400 `bad_request`, 401 `unauthorized` (a grant from
  before the restart fence: `restarted`, BR-41), 403 `forbidden`, 404 `not_found`, 405
  `method_not_allowed`, 429 `rate_limited`, 502 `bad_gateway` (vault validation failed, Postgres or template
  failure), 503 `unavailable` (no fresh policy, no key set, replay cache full, target full, server unreachable
  without cache). Error bodies are `{"error": code}`. The success body is
  `{"v": 1, "id", "role", "secrets": [{"env", "value"}], "postgres": {"host", "port", "database", "user",
  "password", "sslmode", "expires_at"}, "ssh": {"certificate", "serial", "principals", "valid_before"}}` with only
  the parts of the role. Every response carries `Cache-Control: no-store`, `Content-Type: application/json` and
  `X-Content-Type-Options: nosniff`; no `Server` header, no CORS, no cookies, no redirects.
- BR-32 (limits): a global token bucket of 20 requests per second with a burst of 40 **before** the token is parsed
  (429); per role at most `max_per_hour` issuances in any sliding hour (429, counted after BR-22, so replays do not
  exhaust it); request headers at most 16 KiB within 5 s, the request within 10 s, the response within 60 s; the TLS
  listener uses TLS 1.3 with a certificate from files that are re-read when they change; plain HTTP only on a loopback
  address (tests).
- BR-33 (audit): every exchange request (`POST /v1/exchange`) ends in one JSON line on the audit log (a file opened
  with `O_APPEND`, mode 0600, and stderr): time, outcome, reason code, the issuer name, the role, the token's replay
  key (hex; not the token), and the claims `sub`, `repository`, `repository_id`, `ref`, `environment`, `workflow_ref`,
  `job_workflow_ref`, `event_name`, `run_id`, `run_attempt`, `actor`, `sha` (each at most 256 bytes, control
  characters replaced); for an issuance its id, the static secret references (never values), the Postgres role name
  and expiry, the SSH serial, principals, key fingerprint and validity. Each line carries `prev`, the SHA-256 of the
  previous line (the first line of a process: of the last line of the file, if any), so edits and deletions inside a
  shipped log are detectable. Never in a log: a token, a value, a password, a verifier, a private key.
- BR-34 (server-side record): the Symbolon server records the machine's fetches (05 MA-4) but not issuances; a
  write path for machine audit records is OI-220.

## 7. The job side

- BR-35 (token request): `symbolon broker run|export` reads `ACTIONS_ID_TOKEN_REQUEST_URL` and
  `ACTIONS_ID_TOKEN_REQUEST_TOKEN` (GitHub: `permissions: id-token: write`; Forgejo: `enable-openid-connect: true`),
  requests `<url>&audience=<audience>` (the audience defaults to the broker URL) with the request token as bearer,
  and takes the `value` of the JSON response (at most 16 KiB). The request URL must be `https`, or `http` on a
  loopback host (tests).
- BR-36 (exchange): the job connects to the broker over HTTPS only (system roots or `--ca`), without redirects,
  and checks the response strictly (BR-31; unknown members are errors). With `--ssh DIR` it generates an Ed25519
  key pair in memory, sends the public key and writes `id_ed25519` (0600) and `id_ed25519-cert.pub` into `DIR`
  (created 0700).
- BR-37 (environment): `run -- cmd` starts the command with the static secrets under their `env` names and the
  Postgres user as `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGSSLMODE`; `export` appends the same
  to the file of `$GITHUB_ENV` (both platforms) with a random heredoc delimiter per value (a value that contains the
  delimiter is refused) and prints `::add-mask::` for every line of every value first. Names outside BR-13's
  grammar and **reserved** names are refused on both sides (the broker's policy check and the job), so a broker
  cannot set `PATH`, `LD_*`, `DYLD_*`, `HOME`, `SHELL`, `IFS`, `ENV`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHON*`,
  `PERL5*`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `GIT_*`, `SSH_*`, `GITHUB_*`, `ACTIONS_*`, `RUNNER_*`, `FORGEJO_*`,
  `GITEA_*`, `CI`, `SYMBOLON_*` or `PG*` (the latter are the Postgres outputs). `run` is preferred: the values live
  only in the child's environment.

## 7a. Formal model

M15 (`spec/formal/m15-broker.pv`, README §M15) models one honest issuer shared with the attacker (GitHub), an issuer
of the attacker that the broker also trusts for another role, the honest job, the broker with pinned keys, the
audience, the time check, the policy and the replay cache (an atomic test-and-insert, as a ProVerif restriction), and
TLS between job and broker. Results: A1 (only the honest job's valid token for the broker's audience yields a
credential, and only for the role its claims match), A2 (one token, one issuance), C1 (the honest job's credential
stays secret) and the reachability R1 are proved; the sanity attacks S1 (no audience check), S2 (no repository
check), S3 (no time check), S4 (no replay cache), S5 (the key from the token), S6 (no ref check) and S7 (a role not
bound to an issuer) are found.

## 8. Threats

| # | Threat | Mitigation | Test |
|---|---|---|---|
| B1 | A forged token: `alg: none`, HS256 with the issuer's public key as secret, a key in the header (`jwk`, `jku`, `x5c`), a kid of another issuer, an RSA kid with ES256, a bad signature | BR-15…BR-17, BR-20; M15 S5 | `TestVerifyAttacks`, `FuzzVerify`, `FuzzParseKeySet` (internal/broker), `TestParseJWKRSA`, `TestVerifyJWS` (core/crypto), `TestRule_BR_ForgedTokens` |
| B2 | A valid token of another repository or branch on the same platform (shared issuer) | BR-14, BR-23; M15 S2, S6 | `TestPolicyMatch`, `TestExchangeForbidden`, `TestRule_BR_ForgedTokens` |
| B3 | A token meant for another relying party | BR-18; M15 S1 | `TestVerifyAttacks` (audience) |
| B4 | An expired, not yet valid or overlong token; a token from before a restart | BR-19; M15 S3 | `TestVerifyTime` |
| B5 | A leaked token replayed within its lifetime | BR-22; M15 A2, S4 | `TestReplay`, `TestExchangeReplay` |
| B6 | The server forges, widens, rolls back or withholds the policy or the CA key | BG2, BR-3, BR-5…BR-7; withholding: HD-9 limit | `TestRule_BR_MaliciousServer` (harness), `TestPolicySource` |
| B7 | A typo in a narrowing policy keeps a wider policy | BR-7 | `TestPolicySource` |
| B8 | SQL injection through role names, claims or templates | BR-11, BR-24 (no claim text in SQL) | `TestStatements`, `TestLifecycle` (pgroles) |
| B9 | A dynamic user outlives its TTL (open sessions, crash of the broker) | BR-26 | `TestLifecycle`, `TestReapAfterCrash` |
| B10 | A template role that grants superuser rights, or a built-in role such as `pg_execute_server_program` (shell as the database's OS user) | BR-27 | `TestTemplateCheck` |
| B11 | An SSH certificate wider than the policy (principals, forwarding, validity) | BR-28 | `TestExchange`, `TestSSHCertificate`, `TestSSHCertificateInteropSSHKeygen` (`ssh-keygen -L`) |
| B12 | The broker's own keys issued as static secrets | BR-13 | `TestPolicyOwnKeys`, `TestOwnKeysUnresolved` |
| B13 | A broker that sets `LD_PRELOAD` or `PATH` in the job | BR-37 | `TestEnvAllowed`, `TestDecodeResponse` (internal/broker), `TestExchange` (job) |
| B14 | Request floods, kid floods (JWKS refresh storms) | BR-20, BR-32 | `TestRateLimit`, `TestRateLimitBeforeParsing`, `TestKeySetRefreshLimit` |
| B15 | Values, tokens or passwords in logs | BR-33 | `TestAuditWithoutSecrets` |
| B16 | A compromised CI job | its role's credentials for their TTL, within the rate limit; nothing else (BR-14, BR-32) | – |
| B17 | A compromised broker host | inherent (§1.1): bounded by the CA's trust at the targets, the admin role's privileges and the vault's contents; detection and recovery as §1.1 | – |
| B18 | TLS interception of the JWKS fetch (mis-issued certificate) | inherent for `jwks_url`; `ca` or pinned keys (BR-21) | – |
| B19 | A CI job with `CREATE` on a schema plants a function or operator overload that the broker's admin would call | BR-24 (`search_path`, qualified statements) | `TestSearchPathHijack`, `TestQueriesQualified` (pgroles) |
| B20 | A CI job plants a `SECURITY DEFINER` function or a view that a later owner would lend its rights to | BR-25 (dropped with the user, never reassigned) | `TestNoReassign`, `TestLifecycle` (pgroles), `TestPolicyErrors` (`owner`) |
| B22 | A forged, replayed or redirected agent grant (another broker, another agent, after its window) | BR-40, BR-41; 23 AG-18, AG-19; M18 | `TestOpenGrantRejects` (core/agent), `TestAgentExchange`, `TestAgentHandler`, `TestGrantReplayKey`, `TestAgentRestart` (a grant redeemed before a restart) |
| B23 | A long-lived adapter credential (bot password, app key, client secret, refresh token, Proxmox password, Cloudflare parent token) issued or logged | BR-38 (own keys), BR-44 | `TestPolicyOwnKeys`, `TestAgentPolicyErrors`, `TestAgentAudit`, `TestAgentCredentials` |
| B24 | A Forgejo token outlives its window (crash of the broker) | BR-43 | `TestForgejoReap` (internal/broker/tokens), `TestReapTokens`, `TestAgentExchange` |
| B21 | A role whose `ref` or `environment` constraint is the bare `*` | BR-14 | `TestPolicyErrors` (`ref *`, `environment *`) |
| B25 | The network or the agent process substitutes the SSH key to be certified (its own key instead of the one the human saw) | BR-42: the key comes from the grant only; 23 AG-21; M18b K1, S6 | `TestAgentSSH`, `TestAgentSSHRefusals` (internal/broker), `TestOpenSSHToken` (core/agent), `TestRule_AG_SSHKeySubstitution` |
| B26 | An agent SSH certificate for a host the role does not name, or wider than the role (forwarding, other principals) | BR-38 `ssh`, BR-41, BR-42 | `TestAgentPolicyErrors`, `TestAgentSSHRefusals`, `TestSSHEndToEnd` (internal/agentproxy, `ssh-keygen -L`) |
| B27 | A Proxmox VE or Cloudflare token outlives its window (crash of the broker, a lost answer, a service that ignores the expiry) | BR-42: the service enforces `expire`/`expires_on`, Cloudflare's answer must echo it; BR-43 reaper; names of another form untouched | `TestProxmoxReap`, `TestCloudflareReap`, `TestCloudflareIssueRefusals` (internal/broker/tokens), `TestReapProxmoxCloudflare`, `TestReapSchedule` |
| B28 | A Cloudflare token wider than intended: all zones or accounts, another user's resources, a policy that the strict reader lets through | BR-38: ids only, no wildcard, no nested resources, only `allow`; the parent token itself is as powerful as its user or account (B17) | `TestCheckCloudflarePolicies`, `TestAgentPolicyErrors` |
| B29 | A Proxmox token with the rights of another user or with own ACLs; a bot user with a second factor whose half ticket is used | BR-38, BR-42: `privsep=0` on the configured user only, `full-tokenid` checked, `NeedTFA` refused | `TestProxmoxIssueRefusals`, `TestValidProxmoxUser` |
| B30 | A refresh token or a rotated refresh token in the audit log, or an IdP with refresh token rotation and reuse detection revokes the grant | BR-44 (`rotated` only, never a token); rotation with reuse detection is not supported (OI-225) | `TestOAuth2Refresh` (internal/broker/tokens), `TestAgentMintTokens` |
| B31 | A JWK set that publishes the private key of its signing key (anyone can sign tokens with it) | BR-20, BR-21: the whole set is refused | `TestParseKeySet` (core/oidc), `TestRule_BR_PublishedSigningKey`, the differential test `tools/josediff` |
