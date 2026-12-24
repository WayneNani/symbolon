# 21 Kubernetes: provider for the External Secrets Operator (phase 4, AP 4.5)

Draft 1. A Kubernetes cluster obtains secrets from Symbolon through the **External Secrets Operator** (ESO) and its
generic **webhook provider**. A small program, **`symbolon-eso`**, runs in the cluster as a Symbolon **machine**
(05 §10, 02 §8, 07 §6): it holds a machine identity that a human approved, fetches and verifies the vaults granted to
it like any machine, decrypts locally and answers ESO's HTTP requests for single values. ESO then writes ordinary
Kubernetes Secrets, which the workloads consume as usual. Nothing in Symbolon's formats, protocols or server changes:
`symbolon-eso` is a client.

Rules are numbered KE-1… . Implementation: `internal/eso` (logic), `cmd/symbolon-eso` (binary),
`packaging/kubernetes/` (image and manifests), user documentation in `docs/kubernetes.md`.

## 1. Parties, goals and the trust boundary

| Party | Is | May |
|---|---|---|
| Symbolon server | the adversary of 00 | everything of 00: withhold, roll back, fork, forge; it sees the machine's sign-ins and fetches (05 AU-1) |
| `symbolon-eso` | a machine of the vault owner, run in the cluster | read the vaults granted to its machine (MK-3, MA-6) and hand single values to authenticated callers on its allow-list |
| ESO controller | trusted part of the cluster; holds the webhook token(s) | ask `symbolon-eso` for the references its stores name; write Kubernetes Secrets in the namespaces it serves |
| Namespace users | may create `ExternalSecret` objects against a store they may use | obtain every reference the store's client is allowed (KE-8) |
| Cluster administrators, readers of Secrets, node root, etcd | inside the cluster's trust domain | read the decrypted values and the machine key (§1.1) |
| Other workloads and the cluster network | untrusted | connect to the Service, observe unencrypted pod traffic |

Goals:

- **KG1** (server): the server learns nothing it does not learn from any machine (05 §10) and cannot make
  `symbolon-eso` hand out a value that the vault's writers did not write: every value comes from a vault log, head
  chain and blobs that the machine validated from its pinned trust anchor (MS-1…MS-5). A response that fails
  validation yields no value at all (KE-11).
- **KG2** (callers): only an authenticated caller receives a value, only for references on its allow-list, one value
  per request; there is no listing, no search and no metadata endpoint.
- **KG3** (logs): no value, token or token hash appears in a log line, an error body or a status text.
- **KG4** (availability): workloads keep starting while the Symbolon server is down, because the Kubernetes Secrets
  already exist; refreshes are answered from the encrypted machine cache within its TTL (MS-3) and fail closed after
  it, which makes ESO keep the existing Secrets.
- **KG5** (attack surface): a separate small binary without the CLI's device, pairing or interactive code; no access
  to the Kubernetes API; one HTTP endpoint behind TLS, a bearer token and a NetworkPolicy; distroless image,
  non-root, read-only root file system; health endpoints only on loopback.

Non-goals: writing to Symbolon (machines are read-only, MK-3; ESO's `PushSecret` is not supported), `dataFrom`
(extracting or finding many secrets in one request), versioned references (`…@3`), a workload identity per pod or
service account (konzept §8.4: that needs the broker of AP 4.1), and shared vaults (MA-6).

### 1.1 Trust boundary (inherent)

End-to-end encryption ends at `symbolon-eso`. Its purpose is to put the plaintext into Kubernetes Secrets, so the
plaintext exists in the memory of `symbolon-eso` and of the ESO controller, in etcd (as Secrets; encrypted at rest
only if the cluster is configured so), on the nodes that run the consuming pods, and in the machine cache (encrypted
under `K_state`, whose key is derivable from the seed Secret, KE-2). Everyone who can read one of these can read the
values: cluster administrators, subjects with `get`/`list` on Secrets in the namespaces of `symbolon-eso` or of the
target Secrets, root on those nodes, and readers of etcd or its backups. A reader of the seed Secret (KE-2) obtains
the machine key and with it every vault granted to the machine, live from the server, until the owner revokes the
machine and rotates the vault (05 §9, MA-5). This is inherent to any integration that delivers Kubernetes Secrets and
is the same boundary as a machine's data directory on a host (07 §2.2). What the design keeps is KG1: the Symbolon
server, its operator and its backups still learn nothing, and they cannot inject or substitute values.

Consequences for operators (docs/kubernetes.md): one machine per cluster and environment, a secrets vault per
cluster and environment that holds only what that cluster needs (the machine's grants bound what a compromised
cluster loses), Secrets encrypted at rest with a KMS provider where available, and RBAC that keeps `get secrets` in
the `symbolon-eso` namespace to the cluster administrators.

### 1.2 Integration choice

| Option | Decision |
|---|---|
| **ESO webhook provider + `symbolon-eso`** | **Chosen.** ESO already holds the right to write Secrets; `symbolon-eso` needs no Kubernetes API access at all, and Symbolon's verification code stays in Symbolon's own binary. |
| Native ESO provider in ESO's code base | Out of scope: Symbolon's core (cryptography, log validation) would be linked into the ESO controller, which runs with cluster-wide Secret write access, and its releases would be coupled to ESO's. |
| Own controller (watches custom resources, writes Secrets) | Rejected for v1: it needs Kubernetes API write access to Secrets in `symbolon-eso`, i.e. the machine key and that right in one process. |
| CSI driver or sidecar per pod | Rejected: the machine key (or a token for it) in every consuming namespace. |

## 2. The machine in the cluster

- KE-1 (identity): `symbolon-eso` is a machine of 05 §10 with every rule of MK-1…MK-4, MA-1…MA-7 and MS-1…MS-5. It is
  created with the CLI on an administrator's workstation (`symbolon machine init` with the owner's trust anchor and the
  cache TTL), approved by a human on a device of the owner with the fingerprint comparison (`symbolon machine
  approve`, MK-2, MA-1) and accepted under local vault names (`symbolon machine accept --name`). The CLI's data
  directory SHOULD be on a tmpfs; its three files become the **seed Secret** (KE-2) and the directory is deleted
  afterwards. The local vault names are the `<vault>` of the references (KE-7).
- KE-2 (seed Secret): the seed is one Kubernetes Secret in the namespace of `symbolon-eso` with the keys
  `platform-secret` (32 bytes), `machine-identity` and `machine-state` (the CLI's files `platform-secret`,
  `machine/machine-identity`, `machine/machine-state`). It is mounted read-only into the `symbolon-eso` pod only
  (file mode 0440 with the pod's `fsGroup` as group, the only user in the pod), never exposed as environment
  variables. `KEK_machine` is derived from `platform-secret` as in
  the CLI's software key store (02 §7, 07 §2.2); because both are in the same Secret, the wrap binds the files to
  each other but protects nothing against a reader of the Secret. Operators SHOULD enable encryption at rest of
  Secrets with a KMS provider. Sealing the platform secret with a KMS or TPM is OI-210.
- KE-3 (writable state): the machine state advances on every fetch (HWMs, heads, the cache, MS-2…MS-5), so
  `symbolon-eso` works in a writable directory (an `emptyDir`, or a persistent volume). At start it reads the seed
  files (sizes bounded before reading) and compares `machine-identity` and `machine-state` byte for byte with the
  copies it stored when it last seeded the directory (`seed-identity`, `seed-state`). If both are equal it keeps the
  advanced state. Otherwise (first start, a new machine, new grants accepted by the operator) it removes every file of
  the directory and writes the seed and its copies. Consequence: with an `emptyDir`, the rollback protection (MS-4)
  and the cache restart from the seed when the pod is rescheduled (a server that rolls back below the seed is still
  detected); with a persistent volume they survive.
- KE-4 (revocation and new keys): taking the cluster's access away is `revoke` + `rotate` in the vault log and
  `RevokeMachine` at the server (MA-5, 05 §9); the cache then stays usable only while the server is unreachable and
  only until its TTL. A new machine key is a new machine (KE-1 again, a new seed Secret; KE-3 reseeds). Rotating the
  machine key without downtime is OI-211.

## 3. The webhook

- KE-5 (one endpoint): `symbolon-eso` answers `GET /v1/secret?ref=<reference>` and nothing else. Every other path is
  answered with 400 (never 404, KE-11), every other method on that path with 405. A request with a body, with a
  query that has any parameter other than exactly one `ref`, or with a query that does not decode, is 400.
- KE-6 (authentication): every request carries `Authorization: Bearer <token>`. A token is 43…256 characters from the
  base64url or hex alphabet plus `+`, `/`, `=` and is generated with at least 256 bits of entropy (docs/kubernetes.md).
  The configuration holds only `SHA-256(token)` per client (lowercase hex); `symbolon-eso` compares the hash of the
  presented token with every configured client in constant time and without early exit. A missing, malformed or
  unknown token is 401 with no further detail. The listener uses TLS 1.3 with a certificate from files that are
  re-read when they change; plain HTTP is refused unless the listen address is a loopback address (tests). ESO's
  webhook provider cannot present client certificates, so mutual TLS is not offered; the bearer token, TLS and the
  NetworkPolicy (KE-16) together authenticate the caller.
- KE-7 (reference grammar): a reference is `symbolon://<vault>/<item>` or `symbolon://<vault>/<item>/<field>`, at
  most 397 bytes (the prefix and three names, checked before splitting), after the query was decoded once.
  `<vault>` and `<field>` match `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`; `<item>` matches the same or is `id:` followed
  by 8…32 lowercase hex digits (an item-id prefix). Anything else is 400: empty or extra segments, a trailing slash,
  `@` (versions), spaces, `%`, non-ASCII or control characters. This is a strict subset of the CLI's references
  (docs/cli.md); an item whose title does not fit is referenced by `id:`. The grammar keeps the reference safe to place unescaped into ESO's URL template.
- KE-8 (allow-list): each configured client has a name and a list of rules in the same grammar, where the item may
  also be `*`: `symbolon://<vault>/*` allows every reference into that vault, `symbolon://<vault>/<item>` allows the
  item without a field and with any field, `symbolon://<vault>/<item>/<field>` allows exactly that field. Names
  compare exactly (case-sensitive); an `id:` rule matches only a reference with the same `id:` text. The check runs
  on the reference's syntax, after authentication and **before** any fetch; a reference no rule allows is 403. The
  machine's grants bound the reachable vaults independently of the configuration.
- KE-9 (resolution, as `symbolon read`): `<vault>` is the local name of an accepted grant (MS-5); a name without
  grant is 403. `<item>` selects the item by exact title, or with `id:` by item-id prefix; more than one match is 409
  (never the first one found). With `<field>` the first field with that label, else the first field of that kind; without
  `<field>` the item's value (`machine.Secret.Value`: the field labelled `value`, else the first field of the value
  kinds). A value equal to a field of kind `ssh-private-key` is 403 unless the client is configured with
  `private_keys: true` (in a cluster nobody can confirm, unlike S19 in the CLI).
- KE-10 (fetching and the cache): every resolution goes through the machine (MS-3): live first, the encrypted cache
  only when the server is unreachable (`machine.ErrUnreachable`) and the entry is younger than its TTL (set by
  `machine init --ttl`, default 72 h, at most 30 days). In addition a vault that was fetched **live** is reused from
  memory for a short window (default 15 s, configurable 0…300 s) so that one reconciliation of an `ExternalSecret`
  with many keys costs one fetch; the server's audit (05 AU-1) therefore records at least one machine fetch per vault
  and window in which ESO asked. Cache hits are never reused from memory. Fetches are serialised (the machine state is one
  file) and each is bounded by 30 s.
- KE-11 (status codes): ESO treats 404 as "the secret was deleted" and applies the `ExternalSecret`'s deletion
  policy, and keeps the existing Secret on every other error. So:

  | Status | When | Body |
  |---|---|---|
  | 200 | the value | `{"value": "<value>"}` |
  | 400 | KE-5, KE-7 | `{"error": "bad_request"}` |
  | 401 | KE-6 | `{"error": "unauthorized"}` |
  | 403 | not on the allow-list, no grant for the vault name or a revoked one (07 MS-7), private key | `{"error": "forbidden"}` |
  | 404 | **only** when the vault was verified (live or from the cache) and the item or field is not in it | `{"error": "not_found"}` |
  | 405 | KE-5 | `{"error": "method_not_allowed"}` |
  | 409 | more than one item matches | `{"error": "ambiguous"}` |
  | 429 | rate limit (KE-13) | `{"error": "rate_limited"}` |
  | 502 | the server's answer failed validation (rollback, fork, trust anchor, forged or missing data: any error other than "unreachable") | `{"error": "bad_gateway"}` |
  | 503 | unreachable without a usable cache entry (`ErrNoCache`, `ErrExpired`), not ready, shutting down | `{"error": "unavailable"}` |

  Bodies are JSON with fixed codes; never a value, a token, an item name or an internal error text.
- KE-12 (headers): every response carries `Content-Type: application/json`, `Cache-Control: no-store` and
  `X-Content-Type-Options: nosniff`, plus what Go's `net/http` adds (`Content-Length`, `Date`). No `Server` header,
  no CORS, no cookies, no redirects.
- KE-13 (limits): request headers at most 8 KiB, read within 5 s, the whole request within 10 s, the response within
  40 s; a global token bucket of 20 requests per second with a burst of 40, applied **before** authentication (429);
  at most 32 clients and 256 rules per client; a configuration file of at most 256 KiB, decoded strictly (unknown keys,
  duplicate client names or token hashes, invalid rules are fatal at start).
- KE-14 (logs): JSON lines on stderr. At start: the listen addresses, the client names with their rule counts, the
  vault names of the machine's grants; never token hashes. Per request one line: the client name (or `-`), the status,
  the error code, the reference only if it passed KE-7 (never raw input), whether the machine cache served it, and the
  duration. The HTTP server's own error lines, which can name client addresses, are replaced by a fixed text.
- KE-15 (health): liveness and readiness are served on a second, plain-HTTP listener that accepts only a loopback
  address (default `127.0.0.1:8081`): `/healthz` is 200 while the process runs, `/readyz` is 200 once the machine was
  seeded and opened and until shutdown begins. Readiness does not depend on the Symbolon server, so the cache stays
  reachable while the server is down (KG4). The pod uses exec probes (`symbolon-eso healthcheck live|ready`), so no
  probe port is reachable from the network.
- KE-16 (deployment): one replica (the machine state is one writable directory); the image is distroless/static with
  `symbolon-eso` only, uid and gid 65532, read-only root file system, all capabilities dropped, no privilege
  escalation, seccomp `RuntimeDefault`; a ServiceAccount without any Role or binding and
  `automountServiceAccountToken: false`; a Service of type ClusterIP; a NetworkPolicy that admits ingress to the
  webhook port only from the ESO controller's pods in its namespace and egress only to DNS and to the Symbolon server
  on 443. On SIGTERM readiness turns off and the server shuts down gracefully within 10 s.

## 4. ESO configuration

A `ClusterSecretStore` (or a namespaced `SecretStore`) of ESO's webhook provider points at the Service with a
literal host, places the reference unescaped into the query (KE-7), reads the token from a Secret labelled
`external-secrets.io/type: webhook` and extracts `$.value`. The CA bundle of `symbolon-eso`'s certificate is given
as `caBundle` or `caProvider`. An `ExternalSecret` names references as `remoteRef.key`. Examples:
`packaging/kubernetes/examples/`.

One client of KE-8 per store: a `ClusterSecretStore` should be limited to the namespaces that may use it (ESO's
`conditions`), because every namespace allowed to use a store can read everything its client is allowed. Separate
namespaced stores with separate tokens give separate allow-lists.

## 5. Threats

| # | Threat | Mitigation | Test |
|---|---|---|---|
| K1 | The server serves a rolled-back, forked or forged vault, or the owner's account log with another key | the machine's validation (MS-1, MS-4, 05 §10); no value, 502 (KE-11) | `TestRule_KE_MaliciousServer` (harness), `TestMaliciousServer` (internal/eso) |
| K2 | The server is unreachable | the cache within its TTL, then 503; ESO keeps the Secrets (KE-10, KE-11) | `TestRule_KE_MaliciousServer`, `TestOffline` |
| K3 | Another workload calls the webhook | NetworkPolicy; 401 without a token (KE-6, KE-16) | `TestAuth` |
| K4 | A leaked token | only the references of its client (KE-8); a new token replaces the hash | `TestAllowList` |
| K5 | Hostile references (traversal, injection into the URL template, oversized, encoding tricks) | KE-5, KE-7; fuzzed | `FuzzParseRef`, `TestParseRef`, `TestRequestShape` |
| K6 | A misconfigured URL makes ESO delete Secrets | 404 only for a verified absence; unknown paths are 400 (KE-11) | `TestStatusCodes` |
| K7 | Values or tokens in logs | KE-14 | `TestLogsWithoutSecrets` |
| K8 | Request floods | rate limit before authentication, serialised fetches, the reuse window (KE-10, KE-13) | `TestRateLimit` |
| K9 | A reader of the seed Secret, node root, etcd | inherent (§1.1); KMS at rest, RBAC, revoke and rotate (KE-4) | – |
| K10 | A changed seed (new grants or a new machine) is ignored, or an old state is kept with a new identity | KE-3 | `TestSeed` |
