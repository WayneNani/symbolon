# Engineering rules

Binding for every change, human or agent. The design rationale is in `docs/konzept.md` (German), the normative
specification in `spec/`.

## Layout (single Go module `github.com/WayneNani/symbolon`, Go 1.27)

| Path | Content |
|---|---|
| `core/crypto` | The only place that imports crypto primitives: CAEAD, Wrap, Sign, signcryption, HPKE, KDF, labels, recovery codes, identifiers, safety numbers |
| `core/cbor` | Strict deterministic CBOR (encode and decode) for everything signed or used as AD |
| `core/logs` | Signed hash-chained logs: entry format, validation, replay, state (account, org, group, vault) |
| `core/items` | Item blobs, padding, vault heads, Merkle tree |
| `core/sync` | Client-side sync state, freshness (rollback/fork detection) |
| `core/sharelink` | External share links (spec/08): link format, key schedule, meta and content, Create/Opener (strict package) |
| `core/health` | Password health (spec/10): strength estimate, reuse via keyed hashes, Pwned Passwords range parser and encrypted cache, TOTP/passkey site list (strict package, no I/O; the range request is an injected fetcher) |
| `core/requestlink` | Request links (spec/18): link format with the pin, key schedule, terms and sealed form, the requester's state wrapped under AK, the Go submitter, the inbox (strict package, no I/O; HPKE suite 1 in `core/crypto`) |
| `core/linkkey` | What share links and request links have in common: the fragment with id, link key and mode, the key schedule with the optional password, the verifier, the padding (strict package, no I/O) |
| `core/mailconfirm` | Email confirmation of share and request links (spec/18 §10): address rule, the sealed address of fixed length under the link's address key, one-time codes and their hash (strict package, no I/O) |
| `core/emergency` | Emergency access (spec/12): share envelopes, activation requests, the trustee's release decision with the waiting period on its own clock and the veto, release envelopes, combination (strict package, no I/O) |
| `core/sshagent` | Read-only SSH agent (spec/09): protocol, session bindings, rules per request, lock, lifetime, confirmation cache (strict package, no operating-system code) |
| `core/autofill` | Matching of item URLs against the app or web page of an autofill request (spec/04 §1.2 AF-1…AF-7): exact host, port and scheme rules, `androidapp://` ids (strict package, no I/O) |
| `core/browserext` | Protocol of the browser extension's channel (spec/14): outer and inner messages (strict JSON), callers, sessions with counters, pairing of both sides, rate limits (strict package, no I/O; golden file shared with `extension/`) |
| `core/importer` | Import and export of foreign formats (spec/11): KDBX, 1pux, Bitwarden, CSV, CXF, PuTTY parsers with limits before allocation, the worker stream and its validation (strict package, no I/O; runs only in the import worker) |
| `core/icons` | Website icons (spec/19): icon host of an item URL with Punycode and internal names excluded, the padded CBOR request and response of the icon service, the client's image check and the canonical PNG encoder (shared with the service), the encrypted icon file with the device's switch (strict package, no I/O) |
| `core/tuf` | TUF client for updates (spec/16): metadata parsing and canonical JSON, signature thresholds (SSHSIG itself, FIDO2 flags included, is in `core/crypto/sshsig.go`), the refresh workflow with rotation, rollback, freeze and mix-and-match checks over an injected mirror and store, release selection and the release signature on `SHA256SUMS` (strict package, no I/O) |
| `core/webauthn` | Passkeys of websites, the authenticator side (spec/29): strict reading of the page's WebAuthn options, RP ID against the origin (the only user of the public suffix list), client data, authenticator data, registration and assertion responses; the keys are in `core/crypto/passkey.go` (strict package, no I/O) |
| `core/rpid` | WebAuthn RP IDs (spec/02 §13 RI-1): the format check shared by the clients and the server (lowercase host name, at least two labels, no IP literal), the default `symbolon.space` and the origin `https://<RP ID>` (strict package, no I/O) |
| `core/autotype` | Auto-Type (spec/25): the strict sequence grammar without text (TY-4), the check of typed values and their keysyms (TY-6, TY-7), a run over an injected keyboard and window with the focus check before every key and the abort rules (strict package, no I/O; the RemoteDesktop portal client is `desktop/internal/portal`) |
| `core/tlog` | Transparency log (spec/20): RFC 9162 tree, frontier, inclusion and consistency proofs, leaves with the account tag, the strict parser of C2SP checkpoints, verifier keys, the counting of co-signers (the signatures are in `core/crypto/note.go`), the witness's append-only decision, the client's view with per-account sequences and conflicts (strict package, no I/O) |
| `internal/witness`, `cmd/symbolon-witness` | The optional witness (spec/20 §4): polls one server's public transparency API, verifies the log key and consistency, stores only its seed and newest co-signed checkpoint, co-signs with Ed25519 and ML-DSA-44 |
| `internal/update` | Updates of the client binaries (spec/16 §6): HTTPS mirrors, trusted state on disk, verified downloads, atomic replacement with self-test and rollback, the desktop app's consent flow; the shipped root in `internal/update/trust/root.json` |
| `internal/tufrepo`, `cmd/symbolon-tuf` | Repository tooling of the updates (docs/release.md): roots and targets for offline signing with `ssh-keygen -Y sign`, signatures, publication of snapshot and timestamp, client check of a site; builds only on roots and targets that verify from the shipped root and shows the changes before a signature (spec/16 UP-17); `internal/tuftest` builds repositories for tests |
| `internal/erasetest` | Test only: with `GOEXPERIMENT=runtimesecret`, `crypto.Erase` erases the stack it used (spec/01 §14 MH-4); outside `core/` because it reads stack memory through `unsafe` |
| `internal/version` | Version and commit of a release build (set by `scripts/build-release.sh` for every binary that links it: CLI, `symbolon-nm`, server, admin) |
| `internal/sandbox` | Confinement of the import worker (spec/11 IE-2, IE-3): namespaces, empty root, capabilities, no-new-privs, Landlock, rlimits; system calls per platform file |
| `internal/agentsock` | Agent transport (spec/09 SA-10, SA-21): socket path and permissions, stale sockets, peer UID check, process hardening, accept loop, probe for a running Symbolon agent; system calls in `internal/agentsock/sysdep`, one file per platform |
| `internal/atomicfile` | Replaces a file so that the change survives a power failure (file synced, renamed, directory synced); used by the witness before it co-signs (spec/20 WI-2), by the server before it signs a checkpoint (LK-3a) and by the repository tooling of the updates (MC/DC ≥ 90 %) |
| `internal/filelock` | Advisory lock on a file between processes (spec/07 CS-4a): `flock`, on Windows `LockFileEx`; used by `sync.FileStore` and the signer of the transparency log (spec/20 LK-3) (MC/DC ≥ 90 %) |
| `internal/sshlocal` | Device-local files of the SSH agent (spec/09 SA-7, SA-20, spec/07 CS-11) and the key of a setting, shared by the CLI and the desktop app |
| `internal/devicelayer` | Account maintenance shared by the CLI and the desktop and Android apps (OI-73): writing items and imports, moving and copying items to another vault (04 §5.1), the clients' records (04 IT-15), sealing local files, IdP logins, rotation journal, upload with server-side revocation, pending rotation, re-anchoring and resumed anchors, sharing follow-ups, org pins, the choice of the account log, the relay guard of approvals, and the apps' offline copy with its replay (OI-74) |
| `internal/pwned` | Client of the Pwned Passwords range API (spec/10 §5.1, HE-16, HE-17), shared by the CLI and the desktop app: one host over HTTPS, no proxy, no redirects, only the prefix |
| `internal/ctap` | CTAP2 client of the native clients (spec/05 §2.1): CTAPHID over USB HID, FIDO report descriptors, the CTAP2 commands with limits on everything the key sends, user verification with built-in UV or a PIN token (protocols 1 and 2; primitives in `core/crypto/ctap.go`), registration and assertion with `hmac-secret`, the WebAuthn client data and responses for the account's pinned RP ID (`ctap.RP`, spec/02 §13); pure Go instead of `libfido2` (docs/entscheidungen.md); `internal/ctap/hidraw` opens the keys (the only platform code: `/dev/hidraw*` on Linux, IOKit through cgo on macOS); `internal/ctap/ctaptest` is the software security key of the tests |
| `internal/machinehost` | What the machine services share (`internal/eso`, `internal/broker`, `internal/agentproxy`): the serialised source of a machine's vaults with its reuse window, bounded operator files, the machine of a CLI data directory, the API (TLS 1.3) and health listeners with their shutdown |
| `internal/eso`, `cmd/symbolon-eso` | Kubernetes provider (spec/21): a machine behind the External Secrets Operator's webhook provider: seed and writable state, the single endpoint with bearer token, allow-list and strict references; image and manifests in `packaging/kubernetes/` |
| `internal/broker`, `cmd/symbolon-broker` | Broker (spec/22): a machine on a host of its own that exchanges OIDC ID tokens of CI jobs for short-lived credentials: the policy as a vault item, strict JWT/JWK verification (keys and signatures in `core/crypto/jose.go`), key sets, replay cache, claim matching, static secrets, SSH certificates (`core/crypto/sshcert.go`), the HTTPS endpoint with rate limits and the hash-chained audit log; `internal/broker/pgroles` creates and reaps dynamic Postgres users (the only pgx user outside `server/`, `make condcov-server`); `internal/broker/job` is the CI job's side (`symbolon broker run|export`); image and systemd unit in `packaging/broker/` |
| `core/agent` | AI agents (spec/23): the agent's request and its signcrypted envelope to the account identity, the device's checks against the agent record (AG-9), the signed decision for the pinned agent bundle, the agent side's check against its own pending request, record lookup and the released value (strict package, no I/O) |
| `internal/agentclient` | The agent side of approval per use (spec/23 AG-7, AG-12), shared by `symbolon agent request` and `symbolon-proxy`: owner log through the machine's trust anchor, request, polling, decision check |
| `internal/agentproxy`, `cmd/symbolon-proxy` | The egress proxy of an agent's sandbox (spec/23 §6): loopback HTTP forward proxy with a per-start token, deny by default, placeholders only in allowed headers, one approval per (handle, host) and window, HTTPS upstream with the system roots, redaction of echoes, logs without values |
| `testing/harness/headcases` | Table of decisions about the two chains of a vault (spec/04 SY-10) and the log position of a role (spec/05 RV-9), run against memserver and, in `server/internal/e2e`, against the real server |
| `testing/harness/machineworld` | Test fixture of the machine services: memserver, admin with a secrets vault, a machine that reads it |
| `testing/harness/agentworld` | Test fixture of agent approvals: memserver, owner device, agent identities |
| `internal/nmhost` | Native-messaging host of the extension (`cmd/symbolon-nm`, spec/14 §2): framing with limits, schema check of both directions, relay to the app's socket |
| `core/oidc` | OpenID Connect parts of the org policy "IdP required" (spec/24): issuer, client id and group syntax, nonce bound to the session key, subject binding, PKCE, strict JSON, JWK sets and ID-token verification (keys and signatures in `core/crypto/jose.go`), discovery and token responses (strict package, no I/O) |
| `internal/idpflow` | Native IdP login of the CLI (spec/24 IP-5…IP-8, RFC 8252): discovery, authorization code with PKCE and a loopback redirect on 127.0.0.1, token request, the client's own token check; `internal/idpflow/idptest` is the fake OpenID provider of the tests |
| `internal/directory` | Directory suggestions (spec/24 §6): a minimal SCIM 2.0 read client (one group and its users, HTTPS only, bounded, strict JSON) and the user-name list of LLDAP exports |
| `core/client` | Connect client of the server: implements `sync.Transport`, sign-in and request proofs (spec/05 §17), TLS only |
| `api/` | Wire contract shared by server and clients: protos (`api/symbolon`), buf config, generated Go code in `api/gen` (committed, `make generate-api`), `api/tools` pinning buf |
| `testing/harness` | Malicious-server test harness and attack scenarios (spec/06) |
| `internal/testvectors` | Generator for `spec/test-vectors/*.json` |
| `testing/conformance` | Independent recomputation of the test vectors with the standard library only (R1-9, no Symbolon imports) |
| `server/` | API server |
| `cmd/symbolon` | CLI |
| `internal/vaultapp` | Logic of the desktop and mobile apps without Wails, gomobile or cgo: device record, pairing, unlock and lock, sync, the narrow bindings (`Bindings`, golden-tested), the two-step autofill surface (`Autofill`), the passkeys of websites (`Passkeys`, spec/29), clipboard clearing (`docs/desktop.md`) |
| `mobile/` | gomobile surface of the core for the mobile apps (AP 3.1, `docs/android.md`): a thin layer over `internal/vaultapp` with results as JSON, golden tests of the exports and of the JSON (`mobile/testdata`), gobco ≥ 95 %; bound to an `.aar` by `make android-aar` from the module `android/gobind` |
| `internal/keystore` | Key stores of the platform secret (spec/07 §2.4): Secret Service logic over a small interface, explicit file fallback, the Secure Enclave store of macOS over `EnclaveAPI` (spec/07 §2.4b); `internal/keystore/tpmstore` is the TPM2 store of the CLI and the desktop app (spec/07 §2.4a: sealed object file, PIN, dictionary-attack errors) |
| `internal/tpm2` | TPM 2.0 client of the TPM2 key store (spec/07 KS-17…KS-24, OI-72), a thin layer over go-tpm: templates, policy, salted sessions with parameter encryption (go-tpm checks the response HMACs), checks of the storage key and the loaded object, retries, error mapping, `/dev/tpmrm0`; `internal/tpm2/relay` passes only the commands of the key store to the Flatpak (KS-25); `internal/tpm2/swtpm` runs swtpm for the tests (only with `SYMBOLON_TEST_SWTPM`, depguard: tests only) |
| `desktop/` | Desktop app (own Go module, cgo, Wails v2): shell, D-Bus adapters (Secret Service, logind, the RemoteDesktop portal of Auto-Type in `desktop/internal/portal`), the Secure Enclave through CryptoKit (`desktop/internal/enclave`, Swift, macOS only), CSP headers; built by `make desktop` in a container, checked by `make desktop-check` |
| `ui/` | Shared React UI of the desktop app and the browser extension (own npm package, see `ui/README.md`) |
| `extension/` | Browser extension (MV3, own npm package, no runtime dependency; `docs/extension.md`, `make extension`; same supply-chain rules as `ui/`) |
| `tools/stryker` | Mutation testing of the TypeScript packages (own npm package and lockfile, never shipped; `scripts/stryker.sh`; same supply-chain rules as `ui/`) |
| `share/` | Recipient page of share links and submitter page of request links (own npm package with two entry points, development dependencies only, no runtime dependency; rules and reproducible build in spec/08 §6, §7 and spec/18 §8, `make share-page`, `make share-verify`; same supply-chain rules as `ui/`) |

Everything outside `server/` is Apache-2.0, including `api/`. depguard keeps `server/` out of every import outside
it, restricts `api/` and Connect to `core/client`, `server/` and commands, and pgx to `server/` and the broker's
Postgres driver `internal/broker/pgroles` (spec/22 BR-24: the broker is a separate program that needs a database
client; it links no server code).

## Attack surface

- **Dependencies are a trade-off, not something to avoid at any cost.** The standard library comes first. Beyond
  it, every piece of code we would otherwise write ourselves is weighed on five questions, and the answer goes into
  the PR and `docs/entscheidungen.md`:
  1. How hard is it to implement correctly ourselves (protocol or proof logic with edge cases, or a few hundred
     lines with test vectors)?
  2. How likely are mistakes in our own code, and how likely in the library (track record, advisories)?
  3. How bad is a mistake (a broken proof or signature check is worse than a broken import of a foreign format)?
  4. How much maintenance does each side need (following a moving protocol, copying upstream fixes into a copy)?
  5. How well is the library maintained (who maintains it, release cadence, how widely it is used, how many
     modules it pulls in)?

  When a library wins, it comes in **scoped**: a pinned version in `go.mod`, one importing package (depguard
  denies it everywhere else), only the sub-package we need, and no new indirect modules in the shipped binaries
  without a reason. A vendored or trimmed copy of a maintained library is not the default: it moves the upstream
  fixes to us. When our own code wins (a smaller attack surface, a strict subset, a library with a poor record),
  we keep it and, where a reference library exists, compare against it in a differential test in its own module
  under `tools/` (`tools/cbordiff`, `tools/josediff`, `tools/notediff`), so the library never reaches the binary.
  Approved list: `spec/review-draft0.md` A15 (`golang.org/x/crypto`, `github.com/fxamacker/cbor/v2`,
  `filippo.io/edwards25519`; test-only `pgregory.net/rapid`). `golang.org/x/sys` (already indirect) is a direct
  dependency of `internal/agentsock/sysdep` (`SO_PEERCRED`/`getpeereid`, `PR_SET_DUMPABLE` and
  `RLIMIT_CORE` of the SSH agent, spec/09 SA-10, SA-21) and `internal/sandbox` (namespaces, Landlock, capabilities
  and rlimits of the import worker, spec/11 IE-2) only; `golang.org/x/crypto/ssh` is used only in `core/crypto`
  and `golang.org/x/crypto/ssh/agent` nowhere (depguard). `github.com/godbus/dbus/v5` (pure Go, already in the desktop
  module through Wails) is a direct dependency of `internal/keystore/secretbus` only: the Secret Service client of the
  desktop app and of the CLI's `--key-store secret-service` (spec/07 KS-1, KS-12; depguard).
  `rsc.io/qr` (pinned, pure Go, no dependencies of its own) draws the QR code of the desktop app's pairing code in
  `internal/vaultapp` only (depguard); it gets nothing but our own 48 characters and parses nothing.
  `github.com/google/go-tpm` (pinned; already in the module graph and the server through go-webauthn's TPM
  attestation) is a direct dependency of `internal/tpm2` only, the TPM client of the TPM2 key store
  (spec/07 §2.4a; depguard: go-tpm only there, `internal/tpm2` and `internal/keystore/tpmstore` only in
  `cmd/symbolon`, `desktop` and `internal/hidbroker`, so Android does not link it). The reason: a maintained, widely used library
  instead of TPM protocol cryptography of our own; the cost (about 11 600 lines with reflection-based marshalling,
  breaking API changes in the past) is bounded by the pin, the single importing package and the fuzzing of the
  response handling through that package (docs/entscheidungen.md 2026-12-21).
  `github.com/transparency-dev/merkle` (pinned to a commit of `main`: the last tag, v0.0.2, is from 2023 and lacks
  the hardening of 2026) is a direct dependency of `core/tlog` only, its sub-packages `compact` and `proof`: the
  compact ranges, the choice of proof nodes and the verification of inclusion and consistency proofs of the
  transparency log (spec/20). The hashing stays ours (RFC 9162 over `core/crypto`'s SHA-256 as the library's
  `LogHasher`; `rfc6962` only in a test that compares the two). The reason: proof arithmetic is exactly the kind of
  edge-case logic where a broken check is worst, and the library is the RFC 6962/9162 code of the transparency-dev
  maintainers behind Trillian and Tessera; it pulls in no module of its own (go-cmp only in its tests). The tests
  compare it with RFC 9162's algorithms written out from the text (`core/tlog/reference_test.go`, also under
  fuzzing). `github.com/cloudflare/circl` (pinned, v1.6.5) is a direct dependency of `core/crypto` only and there
  only its `sign/slhdsa` (depguard: circl nowhere else, no other circl package in `core/crypto`): SLH-DSA-SHAKE-128s
  of the hybrid update signatures (spec/16 §10). The reason: a hash-based signature scheme is a few hundred lines
  with many places for a silent mistake, circl is Cloudflare's widely used and ACVP-tested implementation, and the
  trimmed copy we had kept every upstream fix on our side. `core/crypto/slh.go` fixes the parameter set, the
  deterministic pure variant with the namespace as context and the key encodings, and tests them against the ACVP
  vectors and the seed order of PQ-1. It brings no further module; in every binary that links `core/crypto` it adds
  circl's `sign/slhdsa`, `sign`, `xof`, `xof/k12`, `simd/keccakf1600`, `internal/sha3` and `internal/conv`, and
  `blake2s` and `sha3` of `golang.org/x/crypto` (the linker keeps only what is called: about 80 circl symbols in the
  CLI, 3 in the server). `golang.org/x/net` (Go team, pinned) is a direct dependency of `core/webauthn` only and there
  only its `publicsuffix`: whether a page may use an RP ID depends on a list that only its maintainers can keep up to
  date; the package is data and a lookup without I/O (docs/entscheidungen.md 2027-01-01). `github.com/fxamacker/cbor/v2` is used
  directly only by
  `core/cbor` and, for the CTAP2 messages of a security key (a foreign protocol with its own canonical form and
  unknown keys that must be ignored), by `internal/ctap` with its own decoding limits.
- Crypto primitives are imported **only** in `core/crypto` (enforced by depguard). No `math/rand`.
- No reflection-based magic, no code generation at runtime, no `unsafe`, no cgo in `core/`.
- Parsers of untrusted input (CBOR, logs, blobs, imports) must reject unknown fields, enforce size limits before
  allocation, never panic, and have a fuzz target.
- Secrets: type `crypto.Secret`/byte slices are never logged or formatted; `String()` returns a redacted marker.
  Compare MACs, commitments and tags with `crypto/subtle`.
- Errors returned to callers are typed and do not include secret material.

## Testing standard

1. **Spec first.** A change to a format or protocol changes `spec/` and the test vectors in the same PR.
2. **Table-driven tests** with positive and negative cases for every exported function.
3. **Statement coverage:** 100 % for the strict packages `core/cbor`, `core/crypto`, `core/logs`, `core/items` (and the others in
   `STRICT_DIRS` of the Makefile, e.g. `core/importer`);
   ≥ 95 % for the rest of `core/`; ≥ 85 % for `server/` (`make cover`, `make cover-server`).
4. **Condition coverage** with mutonce (`-mcdc`, since v0.3.0 also for decisions with a single condition): every
   atomic condition in every decision (`if`, `for`, `switch` cases, comparisons and `!` wherever they appear) must be
   observed both true and false. Until 2026-12-20 gobco measured this; mutonce counts the same places (compared on
   2 782 conditions of `core/crypto`, `core/logs` and `internal/vaultapp`: the same gaps) in one build per run.
5. **MC/DC measured** with mutonce (`make mcdc`): every condition of every decision with `&&` or `||` (in `if`,
   `for`, `switch`, `return`, assignments, arguments) must be shown to change the outcome on its own — two passing
   test evaluations that differ only in that condition (unique cause with short circuit). A decision mutonce cannot
   instrument (e.g. more than 32 conditions, arguments of logging calls) is listed with the reason and counts as not
   covered: rewrite it as nested `if`s. Until 2026-11-25 MC/DC held by construction instead (no `&&`/`||` in
   decisions, analyzer `tools/singlecond`); the existing code keeps that style where it reads well, new code may use
   compound conditions. Where a condition
   cannot be varied in a test (the result of a system call, code that runs only in a child process such as the
   import worker's `sandbox.Apply`), the decision moves into a function the tests call in their own process, or the
   call is injected through a package variable (`sandbox.seccompLevel`, `sandbox.seccompCall`). Only a condition
   that nothing but a race or another client's data can make true becomes an `if` of its own, with a comment that
   says so (`createVault`, `cmdUnshare` in `cmd/symbolon`).
   Gates (`scripts/mcdc.sh`, per package; a decision with `&&` or `||` is covered in full in every package):
   `make mcdc` (strict packages, **100 %** of the conditions, CI job `gates`), `make mcdc-rest` (the packages of
   `MCDC_DIRS` in the Makefile, e.g. `core/client`, `cmd/symbolon`, `internal/ctap`, `internal/vaultapp`, `mobile`,
   **≥ 90 %**, CI job `gates-rest`; the hardening in `internal/sandbox` and `internal/agentsock/sysdep`, which runs in a
   child process or only when a system call fails, has no floor, only the `&&`/`||` gate), `make mcdc-server` (every `server/` package except `internal/e2e` and
   `internal/testdb`, and `internal/broker/pgroles`, ≥ 90 %, against a real Postgres: it refuses to run without
   `SYMBOLON_TEST_DATABASE_URL`; CI job `server-gates`) and `make desktop-mcdc` (the desktop module without GTK,
   ≥ 90 %, CI job `desktop-linux`). mutonce counts conditions, gobco counted outcomes (two per condition): a
   condition seen only one way was half a gap for gobco and is a whole one for mutonce, so the former 95 % of gobco
   is the 90 % here. The 90 % is a floor, not a target: a package sitting
   exactly on it fails the gate with the next uncovered branch, so new code brings its error paths with it. The two
   largest server packages keep a margin of about six points (`server/internal/store` 126/131 = 96.2 %,
   `server/internal/api` 382/394 = 97.0 % of the conditions); what remains open there is a connection lost between two statements of
   one transaction and library errors the server's own configuration rules out. A condition no test can reach is removed by simplifying
   the code, not by contorting a test; a failure that cannot happen with the inputs the code prepared itself (a
   32-byte key, a name checked before) is an invariant (`invariant` in `cmd/symbolon`: a panic, not an error path).
   Failures are injected, not mocked away: restrictive policies that raise (`server/internal/api` `sabotage`, `server/internal/store` `sabotage`), failing transports,
   stores and item reads (`cmd/symbolon`: `env.store`, `env.entries`). Fault sweeps that leave state behind run
   drift-free: every faulty run starts in its own copy of the test world (`freshSweep`), so that the n-th operation
   is always the same one. Coverage must not depend on random data: a test whose outcome depends on the order of
   random ids fixes the ids.
6. **Fuzzing:** every parser and every function that consumes bytes from the network or disk has a `Fuzz*` target
   with a seed corpus (`make fuzz` runs 30 s each, locally). The nightly workflow (`.github/workflows/nightly.yml`)
   fuzzes every target for 10 minutes when main changed, resuming from the previous night's corpus (targets are
   discovered automatically, `scripts/fuzz.sh jobs`; a package with many targets is split over several jobs). Failing inputs are uploaded as the artifact `fuzz-crashers-<job>`; a fix commits the input
   under `<package>/testdata/fuzz/<Target>/` as a regression case.
7. **Test vectors:** `spec/test-vectors/*.json` are generated by `internal/testvectors` and verified by tests in the
   consuming package; a test fails if the generator output differs from the committed files.
8. **Malicious-server harness:** every protocol feature adds its manipulation tests to `testing/harness`, referencing
   the attack matrix row (`spec/06`) or goal (G1–G10).
9. **Mutation testing, differential and model-based tests:**
   - **Mutation testing** with mutonce (mutant schemata, pinned in `tools/go.mod`): `make mutonce` runs it on the
     strict packages (`MUTONCE_DIRS="core/crypto"` for a subset, `MUTONCE_FLAGS="-diff main"` for the lines changed
     since a reference; wrapper `scripts/mutonce.sh`, `-j 4`, memory budget 4G, `nice`, flaky mutants re-checked).
     Gates: **≥ 90 %** for every strict package (nightly, in parallel shards: `make mutonce-shard`), **≥ 95 %** on the lines a pull request
     changes (CI job `mutation-diff`); target **≥ 95 % per package** (run it per package). mutonce groups the
     survivors: **functions that can be emptied**, **bypassable checks** (a guard that returns early can be removed
     or weakened without a failing test; security-relevant, e.g. size limits and rejection checks) and **untested
     error handling** (no test triggers an error path or checks its result) must have no survivors except
     documented equivalents; the other survivors are the rest. A surviving mutant needs a test
     that kills it: a boundary case (`>` vs `>=`), an attack input that only the targeted check can catch (for
     example a head that commits to the forged items hash), or, for a size limit whose decoder would reject the
     same input with the same error, an allocation test (an oversized input is rejected without allocating, an
     input of exactly the limit reaches the decoder). A guard that turns out to be redundant code is removed. An
     equivalent mutant is listed with file:line, id/operator and a one-line justification in
     `docs/mutation-equivalents.md`; code is not contorted to kill it. `MUTONCE=<binary>` runs a local build
     instead of the pinned version. (Until 2026-11-25 the tool was called gomutant, and gremlins ran in CI; older
     entries in `docs/mutation-equivalents.md` name them.)
   - **SLH-DSA** (circl's `sign/slhdsa` behind `core/crypto/slh.go`, spec/16 §10.1): the NIST ACVP vectors of
     SHAKE-128s for this package's variant through its own functions (keyGen and the verify vectors of the external
     interface in every run, one deterministic signing vector; `make slhdsa-acvp` signs all seven, nightly), a test
     that circl reads the three seeds in the order of PQ-1 (`TestSLHSeedOrder`), forgeries, lengths, the context
     limit, the check after signing (PQ-8) and `FuzzVerifySLH`. circl's own tests cover the other interfaces and
     parameter sets. Until 2026-12-21 a trimmed copy in `core/crypto/slhdsa` was compared with circl in
     `tools/slhdsadiff`; with circl itself in the binary that comparison would be circl against circl.
   - **Differential CBOR test** against Python `cbor2` (`make cbordiff`, nightly): `tools/cbordiff` (own module, not
     shipped) builds a corpus from the committed and the nightly-generated `FuzzUnmarshal` corpus, hand-written edge
     cases, all inputs of up to two bytes and seeded random canonical, deviant and mutated encodings, and writes
     `core/cbor`'s verdict and decoded value per input as JSON; `tools/cbordiff/check.py` decodes every input with
     `cbor2` (hash-pinned in `tools/cbordiff/requirements.txt`) and compares. `core/cbor` is deliberately stricter
     (canonical form only, no tags, no indefinite lengths, no duplicate keys, no NaN/Inf, no trailing data, nesting
     and size limits); those rejections are counted per reason. The test **fails only** if `core/cbor` accepts an
     input that `cbor2` rejects, both accept and the decoded values differ, or `cbor.Unmarshal` does not read back what
     `cbor.Marshal` wrote of a value the encoding rules allow (01 EN-1…EN-3; values with floats or other map keys than
     text it has to refuse). The last check needs no Python and runs in every pull request (CI job `go`). Locally: create a venv, `pip install
     --require-hashes -r tools/cbordiff/requirements.txt`, then `make cbordiff CBORDIFF_PYTHON=<venv>/bin/python`.
   - **Differential JOSE/OIDC test** against `github.com/coreos/go-oidc/v3` and `github.com/go-jose/go-jose/v4`
     (`make josediff`, nightly): `tools/josediff` (own module, not shipped; the libraries never reach a binary) runs
     `core/oidc.Verify` (spec/24 IP-10) and the broker's `Verifier` (spec/22 BR-15…BR-21) against go-oidc's
     `IDTokenVerifier` with a `RemoteKeySet` and go-jose's `jwt` validation on the same tokens and JWK sets: valid
     tokens of every key size (RSA 2048–8192, P-256), kid and audience form at the time boundaries, a catalogue of
     attacks and of JWK set variants, and `FuzzVerify` (fuzzed headers and payloads, signed). It **fails** if
     Symbolon accepts a token the libraries reject or both read different claims. Cases in which Symbolon is
     stricter carry their reason in the test tables; the deliberate deviations in the other direction (D1–D5: the
     skew on `exp`, RSA keys above go-jose's default of 4096 bits, claims Symbolon does not read, certificate members
     of a JWK, case-sensitive claim names) are tests of their own.
   - **Differential checkpoint test** against `golang.org/x/mod/sumdb/note` and `github.com/transparency-dev/formats`
     (`make notediff`, nightly): `tools/notediff` (own module, not shipped; owner decision E7) compares the parser, the
     verifier keys and the verifiers of `core/tlog` and `core/crypto` (spec/20 §2) with both libraries, signs in both
     directions with every key type and pins the empty ML-DSA context. Symbolon must accept **exactly** what the
     libraries accept, except where a rule of `rules_test.go` (CP-1…CP-3, CO-1, BV-2) is broken; these rules are
     recognised from the bytes without Symbolon's code. The other expected differences (times of 2^63 and more, a 0x01
     key read as 0x04, the name of the log key, a note with one invalid co-signer line) are tests of their own.
   - **Model-based tests** with `pgregory.net/rapid` for log replay; **Wycheproof** vectors for the primitives
     (`core/crypto/testdata/wycheproof`), and subsets of Wycheproof and NIST ACVP run through the own layers
     (bundle parsing, A9 seed slots, hybrid `Verify`, `hpkeOpen`; `spec/test-vectors/external/`, OI-302),
     and signed C2SP checkpoints of other implementations (20 §2). A new
     external vector file names its source commit and licence in that README and stays small (all of them < 2 MB).
   - **Test generation** (spec/28 CM-17, tag `symbolon_testgen`): `core/crypto` gains generation 254 with other
     algorithms, labels and lengths; the packages of `TESTGEN_PKGS` (Makefile) and `server/internal/e2e` create their
     accounts in it through a `testGeneration` constant (one file per tag, `testgen_release_test.go` and
     `testgen_testgen_test.go`). A test that derives or unwraps authority keys itself uses the generation of the
     account or of the record (`crypto.DeriveAuthorityKeysOf`, `crypto.UnwrapAuthority`), never the generation-1
     shorthand. `make test-testgen` runs them and `scripts/testgen-guard.sh`; nothing tagged is ever built for a
     release (`scripts/build-release.sh` refuses tags). The coverage gates of `core/crypto` run in both builds: the
     release build (`make mcdc`) and the tagged one (`GOFLAGS=-tags=symbolon_testgen scripts/mcdc.sh 100
     ./core/crypto`), so the dispatch on a second generation is covered too.
   - **TypeScript** (`extension/`, `share/`, `ui/`): property tests and mutation testing, see "TypeScript" below.
10. **No flaky tests**, no network access in tests, no sleeping. Randomness in tests comes from a seeded
   deterministic reader where determinism matters.
11. `go test -race` must pass.
12. **Slow tests are a defect.** A test over 5 seconds (`make slow-tests PKG=<package>`, without `-race`) needs a reason:
   first cut repeated setup and waiting, then move long runs to `nightly.yml` with a short one of a fixed seed in the
   pull request. A CI job of a pull request stays below 8 minutes (warning) and never takes more than 12 (the job
   `runtime` fails). Work is not cut by testing less.

## Local resource limits

The development machine is a workstation. Use `make` targets (they run with `nice` and `-p 4`). `make test` and `make race`
keep the tests' files in RAM through `scripts/ramtest.sh`, which stops them at 3 GB of files or with less than 2 GB of
memory left, uses the disk when memory is short, and removes what a killed run left behind. Do not run fuzzing
longer than the `make fuzz` default locally, and do not start more than one heavy build at a time.

## Commits

Small, focused commits with German or English messages. No secrets, no real infrastructure names in examples (use
`example.org`, `web-01`).

## UI (`ui/`)

The React UI has its own rules, written down in [`ui/README.md`](../ui/README.md): every runtime dependency is
justified there, `npm ci --ignore-scripts` from the committed lockfile, versions at least two weeks old, no network,
storage or raw-HTML APIs (enforced by ESLint), a strict CSP, concealed values only on explicit reveal, axe tests for
every screen and a coverage gate of 100 % statements, lines and functions and ≥ 95 % branches (CI job `ui`).

## TypeScript (`extension/`, `share/`, `ui/`)

Tests run with Vitest and the coverage gate of 100 % statements, lines and functions and ≥ 95 % branches. On top of
the examples:

- **Property tests** with `fast-check` in `*.property.test.ts(x)`, next to the code: what must hold for every input,
  above all where the input comes from a page, a server, a link or the native host (origins, form detection, message
  schemas, boxes and counters, CBOR, fragments), and state machines against a small model (the background's tabs and
  pending logins, `useReveal`, `useAsync`). A property states a rule of the spec or compares with something
  independent (the platform's base64, a second encoder, the vectors of `spec/test-vectors`, a model); it does not
  repeat the implementation. Before it is committed, put a fault into the code and see it fail.
- `src/test/property.ts` sets the runs: `PROPERTY_RUNS` (default 100) and `PROPERTY_SEED` (default fixed, so a pull
  request fails only because of its own change; `random` takes a new one). Expensive properties use `scaled(factor)`,
  never a number of runs of their own. A failure prints the seed and the path, and `PROPERTY_SEED=<seed>
  PROPERTY_RUNS=<runs> npm test` repeats it. The counterexample then becomes an ordinary regression test.
- **Mutation testing** with Stryker: `scripts/stryker.sh extension|share|ui` (needs `npm ci --ignore-scripts` in the
  package and in `tools/stryker`; `--mutate src/content/forms.ts` for one file). It works on a copy in
  `out/stryker/`, at most four runners (`STRYKER_JOBS`), and fails below the threshold of the package in
  `tools/stryker/stryker.config.mjs`. The threshold is the score that was reached, rounded down; it only goes up. For
  the survivors the rules of testing standard 9 hold: a check that can be bypassed or emptied in code that handles
  origins, secrets or foreign input gets a test, an equivalent mutant is explained in `docs/mutation-equivalents.md`.
  Class names are not mutated, in `ui` neither are values computed once on import (`tools/stryker/ignorers.mjs`).
- **Where they run:** the property tests with the fixed seed in the CI jobs `ui`, `share` and `extension`; many runs
  with a random seed and Stryker only in the nightly job `typescript`.

Both tools are approved as test-only dependencies (owner decision, docs/entscheidungen.md 2026-12-23) and never
shipped: `fast-check` is a development dependency of each package and brings one package (`pure-rand`); Stryker brings
about 190 and has its own package and lockfile, `tools/stryker`, so that the three packages whose output is shipped
stay small and none of Stryker's code is installed when they are built.
