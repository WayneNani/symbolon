# Specification (draft 1)

Normative specification of the Symbolon cryptographic design. Status: **draft 1 (2026-11-22), not reviewed
externally.** It applies every decision of the internal review of draft 0 ([review-draft0.md](review-draft0.md)) and
the findings of the formal models ([formal/README.md](formal/README.md), finding F1). Where this folder and
`docs/konzept.md` disagree, **this folder wins**; the German concept keeps the rationale.

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in RFC 2119 / RFC 8174.

| File | Content |
|---|---|
| [00-threat-model.md](00-threat-model.md) | Parties, adversary, assets, goals G1–G10, known limits |
| [01-primitives.md](01-primitives.md) | Algorithms, CAEAD, hybrid signatures, bundles, HPKE, signcryption, codes, safety numbers, encoding, label registry |
| [02-keys.md](02-keys.md) | Authorities, identity, AK, TK, IK, wraps and their AD, SC contexts, pins, RP ID |
| [03-logs.md](03-logs.md) | Account log as sigchain of authorities, vault and org logs, freshness and forks, anchoring, quorum |
| [04-items-and-sync.md](04-items-and-sync.md) | Item revisions, vault heads with flat hash, sync, attachments |
| [05-protocols.md](05-protocols.md) | Account creation, unlock, pairing, head confirmation, recovery, rotation, sharing, machines, links, models and gates |
| [06-attack-matrix.md](06-attack-matrix.md) | Every attack from Scarlata et al. (USENIX Security 2026) and every own rule → test |
| [07-client-state.md](07-client-state.md) | Persistent client state: HWMs, heads, pins, confirmation status, handover, machine cache, cross-check |
| [08-share-links.md](08-share-links.md) | External share links (phase 2): link format, key schedule with password binding, meta and content, server enforcement, recipient page, model M6 |
| [09-ssh-agent.md](09-ssh-agent.md) | SSH keys in the vault and the read-only SSH agent (phase 2): limits for hostile key data, rules in the item, protocol subset, session binding, sign-data evaluation, sockets |
| [10-health.md](10-health.md) | Password health (phase 2): weak, reused, exposed (HIBP with k-anonymity), old passwords, TOTP and passkey hints |
| [11-import-export.md](11-import-export.md) | Import and export (phase 3): KDBX, 1pux, Bitwarden, CSV, CXF, PuTTY; sandboxed parser process, limits for hostile files, plaintext exports |
| [12-emergency-access.md](12-emergency-access.md) | Emergency access (phase 3): Shamir k-of-n over an emergency authority, requests, waiting period on the trustees' clocks, veto by removal, combination in the requester's client, model M9 |
| [13-team.md](13-team.md) | Team (phase 3): quorum proposal relay, signed org policies, admin views, offboarding, optional CA (specified only) |
| [14-browser-extension.md](14-browser-extension.md) | Browser extension and native messaging (phase 2): host and socket, pairing with a typed code, encrypted sessions with counters, inner messages, form detection and fill rules, permissions, model M10 |
| [15-temporary-access.md](15-temporary-access.md) | Temporary grants, access requests and break-glass (phase 3): signed expiry enforced by clients with revocation by the admin's client, signed requests, pre-authorised grants released after a waiting period on the admins' clocks with veto, model M11 |
| [16-updates.md](16-updates.md) | Updates and release trust (phase 2): TUF roles and keys, SSHSIG signatures with FIDO2 keys, client workflow with rollback, freeze and mix-and-match protection, release signature, installation with self-test and rollback, channels per platform |
| [17-notifications.md](17-notifications.md) | Notifications without content (phase 3): triggers, WebPush ping of one size (empty but for the encrypted hint of an agent request), per-device subscriptions, SSRF-safe delivery with coalescing and rate limits, what server and push service learn, UnifiedPush on Android, APNs relay for iOS (specified only) |
| [18-request-links.md](18-request-links.md) | Request links (phase 3): link format with the pin, key schedule, terms and form, requester state, submission with HPKE X25519, server, submitter page, post-quantum decision, email confirmation (specified only), model M7 |
| [19-icons.md](19-icons.md) | Website icons (phase 3): host derivation from `urls` only, internal names excluded, per-device opt-in and org policy, padded CBOR requests, client image check and encrypted cache; the separate `symbolon-icons` service with SSRF protection, image re-encoding, memory-only cache and no logs |
| [20-transparency.md](20-transparency.md) | Transparency log of account logs (phase 4): RFC 9162 tree with one leaf per account-log entry, per-account sequences, monitoring of own and peer logs, optional witnesses (`symbolon-witness`) with a threshold, own-device gossip of tree heads, the key gate, recovery after total loss, C2SP checkpoints with a log key, co-signatures, push to foreign witnesses, generations of the tree, model M14 |
| [21-kubernetes.md](21-kubernetes.md) | Kubernetes (phase 4): `symbolon-eso` as a machine behind the External Secrets Operator's webhook provider, seed Secret and writable state, one authenticated endpoint with allow-lists, status codes, limits, logs, the trust boundary of a cluster |
| [22-broker.md](22-broker.md) | Broker (phase 4): `symbolon-broker` as a machine that exchanges OIDC ID tokens of GitHub and Forgejo Actions for short-lived credentials: the policy as a vault item, strict JWT and JWK verification, replay cache, claim matching, static secrets, dynamic Postgres users, SSH certificates, audit chain, the job side, the trust concentration, model M15 |
| [23-ai-agents.md](23-ai-agents.md) | AI agents (phase 4): agent identity and the agent record item, signcrypted requests and decisions per use with the human on a device, binding to secret, destination, window and request, `symbolon-proxy` that injects credentials only towards allow-listed hosts, model M16 |
| [24-idp.md](24-idp.md) | IdP policy and directory suggestions (phase 4): the org policy `idp` that requires a recent OpenID Connect login at the org's IdP, native login with PKCE and a loopback redirect, the ID token bound to the server session, server gate and honest-client check, what the IdP can and cannot do (access only, never keys), SCIM and list-based membership suggestions |
| [25-auto-type.md](25-auto-type.md) | Auto-Type in desktop programs (phase 4): explicit trigger in the desktop app, device-local strict sequences without text, values without control characters, the XDG RemoteDesktop portal with keyboard-only consent per session, own-focus check, Wayland only, threats and limits |
| [26-desktop-shell.md](26-desktop-shell.md) | Webview shell of the desktop app (OI-78): one bound object, the IPC filter that fails closed, no binding answers before the filter is installed, URLs only from Go after a scheme and host check |
| [27-hid-broker.md](27-hid-broker.md) | FIDO device broker for the desktop Flatpak: hidraw descriptors of USB FIDO keys over the session bus instead of `--device=all`, device selection and the app's own descriptor checks, the CTAP command allow-list, packaging as a Flatpak of its own or a host program, threats |
| [28-crypto-migration.md](28-crypto-migration.md) | Crypto generations (draft; format hooks implemented, procedures not): inventory of every primitive, worst cases with effects and recovery, moving an account to a new generation, freeze rules |
| [29-passkeys.md](29-passkeys.md) | Passkeys for websites: credentials in login items, authenticator data and flags, user verification, counter, RP ID against the origin |
| [harness.md](harness.md) | Malicious-server test harness |
| [formal/](formal/README.md) | ProVerif models M1–M18b |
| [test-vectors/](test-vectors/README.md) | Test vector files and format |
| [open-issues.md](open-issues.md) | Open and decided issues |

## Conventions

- `‖` is byte concatenation, `H(x)` is SHA-256, `LABEL("x")` is ASCII `symbolon/v1/x`, `len16` is a 2-byte big-endian
  length, `u64be` an 8-byte big-endian integer (01 §2). Every label is in the registry (01 §13).
- All structured data that is signed, hashed, MACed or used as AEAD associated data is encoded with **deterministic
  CBOR** (01 §12). Text must already be NFC. Unknown keys are rejected. Protobuf is transport only and never signed.
- Random identifiers are 16 bytes (`id`). Key identifiers (`kid`) and hashes are 32 bytes.
- Top-level stored formats (log entries, item blobs, heads, share and request metadata, client state) carry `v: 1`.
  Constructions of 01 are versioned through the `symbolon/v1/` label prefix. Clients have a fixed allow-list of
  versions and algorithms; there is no negotiation (G5).
- Rules are numbered by area (`CA-` CAEAD, `SG-` signatures, `BV-` bundles, `SC-` signcryption, `CD-` codes, `EN-`
  encoding, `AU-`/`PK-`/`RC-K`/`AB-` authorities, `AK-`, `ID-K`, `DV-`, `MK-`, `TK-`, `IK-`, `PN-`, `LV-` generic log,
  `FR-` freshness, `EA-` emergency access, `SR-` signer resolution, `AL-` account log, `VL-` vault log, `OL-` org log, `AN-` anchoring, `QU-`
  quorum, `IT-` items, `HD-` heads, `SY-` sync, `AT-` attachments, `PR-` pairing, `CF-` confirmation, `SL-` share
  links, `RL-` request links, `HE-` health, `SA-` SSH agent, `IE-` import and export, `BX-` browser extension, `QR-` quorum relay, `PO-` org policies, `AV-` admin views, `WV-` webview shell, `PA-` passkeys for websites, `HB-` FIDO device broker, `OB-` offboarding, `TE-` team and emergency access, `OC-` org CA, `TG-` temporary grants, `AR-` access requests, `BG-` break-glass, `UP-` updates, `NT-` notifications, `IC-` website icons, `KE-` Kubernetes, `BR-` broker, `IP-` IdP policy, `DS-` directory suggestions, `TL-` transparency log, `WI-` witnesses, `CP-` checkpoints, `CO-` co-signatures, `LK-` log key, `WP-` witness protocol, `CL-` transparency clients, `CS-`/`UC-`/`HO-`/`MS-`/`XC-` client state). Tests, vectors and the attack matrix refer
  to these identifiers.
- Phases refer to `docs/umsetzungsplan.md`. A rule marked with a phase is normative from that phase on; its harness
  test exists from phase 0 and is skipped until then.

## Changes from draft 0 (summary)

- Account log redesigned as a sigchain of authorities (devices, PRF passkeys, recovery codes); AK delivered by SC
  envelopes bound to log entries; compromise rotation of AK, identity and personal TK; fork handling; authority binding
  for fresh clients; unconfirmed devices (F1).
- Pairing by typed code with MACs in both directions (no number comparison).
- Hybrid signatures (Ed25519 + ML-DSA-87) from v1; context-committing CAEAD; strict Ed25519; 32-byte kids; NFC rule.
- Recovery delegates and group keys removed; groups expanded client-side; quorum and request links in phase 3.
- Items and heads ordered against the vault log; flat hash replaces the Merkle tree; IK per revision; `tk_commit`;
  entry hash without signatures.
- Share links with AES-256-GCM (UtC) and PBKDF2 in WebCrypto; email verification moved to phase 3.
- Fixed passkey RP ID `symbolon.space` (since 2026-11-25 the default; a deployment may use its own, pinned per
  account, 02 §13).
- New: client state (07), anchoring after identity rotation (03 §7), head confirmation and cross-check in phase 1.
