# Open issues

Draft 1. Decided issues are kept at the bottom for traceability.

## Open

| ID | Issue | Where | Next step | Needed by |
|---|---|---|---|---|
| OI-1 | Interop of HPKE with X-Wing (`0x647a`) between Go, CryptoKit and the Android stack (suite fixed by A7) | 01 §8 | Interop spike (AP 0.5, native spike AP 0.10) | G0 |
| OI-3 | Log checkpoints for fast onboarding of new devices; relation to `state-checkpoint` items (CS-7) | 03 §3, 07 §8 | Decide after M3 | phase 2 |
| OI-5 | Retention of history and tombstones; account deletion (what stays for shared logs) | 04 IT-7, 05 §15 | Align with GDPR requirements in the account-deletion work package | phase 2 |
| OI-6 | Six 1Password attacks from the full paper version not yet in the attack matrix | 06 | Obtain readable full text, add rows | G0 |
| OI-7 | PRF availability per platform with RP ID `symbolon.tools` (Windows Hello, Linux via security key, hybrid) | 02 §3.2, §13 | PRF matrix (AP 0.6) and native RP-ID spike (AP 0.10) | G0 |
| OI-8 | UX of safety-number verification (format fixed by A11) | 01 §11 | Mockup and user test with the family | phase 2 |
| OI-11 | ML-KEM / X-Wing in the browser for the request-link page (WebCrypto has no ML-KEM) | 05 §13 | Re-evaluate before phase 3 | phase 3 |
| OI-12 | Register the domain `symbolon.tools`, enable DNSSEC and CAA, serve only the two association files | 02 §13 | **Owner action** | AP 0.10 |
| OI-13 | macOS runner (or a Mac) for the iOS part of the native RP-ID spike and later Apple builds | AP 0.10 | Owner decision; GitHub-hosted macOS runner for the public repo | G0 (iOS part may slip to phase 1) |
| OI-14 | Tooling for review C: pin `gobco`, `gremlins`, `rapid`; CI budget for nightly mutation and fuzz runs; Wycheproof import | harness.md, engineering | Set up in AP 0.4 / CI | G0 |
| OI-15 | Go `crypto/hpke` X-Wing private key from components (A9 split: ML-KEM seed and X25519 key) vs. 32-byte X-Wing seed | 01 §7 | Check in `core/crypto`; if not possible, propose an A9 amendment | G0 |
| OI-16 | Fork resolution for org and vault logs | 03 §3 FR-6 | Design with M3 | phase 2 |
| OI-17 | Share-link email verification without storing email hashes; SMTP component | 05 §12 SL-4 | Specify | phase 3 |
| OI-18 | Emergency access: Shamir k-of-n, waiting time, veto, new account-log entry types | 05 §14 | Specify and model | phase 3 |
| OI-19 | Cost of re-anchoring and vault rotations after an account rotation for users in many vaults; batching | 03 §7, 05 §6 | Measure in phase 2 | phase 2 |
| OI-20 | Support of WebAuthn `largeBlob` across platforms (CF-6) | 05 §3.1 | Part of the PRF matrix | phase 1 |
| OI-25 | Revisions after a tombstone: allowed (undelete) or rejected? Currently allowed | 04 §1 | Decide with the trash/retention design (OI-5) | phase 1 |
| OI-30 | Server uses hand-written pgx queries instead of sqlc (deviation from go-rls-template, due to audited set-returning definer functions) | server | Revisit when queries grow | phase 2 |
| OI-31 | `core/sync`: `LoadKeyring` does not walk the ak-prev chain (`LoadAKChain`), and the engine never calls `AdoptRotation` after a sync that changes the AK epoch | core/sync | Integrate | phase 1 |
| OI-32 | `core/sync`: publishing the genesis alone and later entries in a second step makes `SyncAccount` fetch from the wrong position and report a lost race; CLI works around it with one `Publish` | core/sync | Fix + regression test | phase 1 |
| OI-33 | Pairing over the network: `FinishPairing` needs an anonymous transport for the rendezvous and the new device's own session for `GetLog` | core/sync, core/client, cmd | Split transports | phase 1 |
| OI-34 | Machines over the network: server has no machine sign-in, per-vault machine grants or TK envelope delivery; CLI uses copy-paste lines; `core/sync` needs a machine join mode and machine pins | server, api, core/sync | Specify (05 §9/§10) and implement | phase 1 |
| OI-35 | `core/account`: per-epoch AK accessor (names under older epochs), exported keyring-wrap builder, KEK derived per authority id (02 §7) instead of a random stored salt, removed recovery code reports `ErrBinding` instead of `ErrCode` | core/account | API additions | phase 1 |
| OI-36 | `core/client.CreateAccount` panics on a nil genesis | core/client | Return an error | phase 1 |
| OI-37 | CLI: AN-2 check (`ErrStaleIdentity`) before re-anchoring after a rotation is not enforced | cmd, core/logs | Implement | phase 1 |
| OI-38 | Device KEK is a 0600 file without user presence (DV-3 not met); needs TPM / Secret Service / platform keystore integration | cmd, core/account | Decide per platform; phase 2 desktop app covers macOS/Windows | phase 1–2 |

## Decided in draft 1

| ID | Decision | Source |
|---|---|---|
| OI-2 | Group rotation cascade removed: groups are expanded client-side into direct grants; "rotation pending" is a vault-log state (VL-4, VL-5) | review D |
| OI-4 | Items and heads are signed by the author's identity (with account-log position), not by device keys; devices are authorities and are not used towards other users | review C1, 02 ID-K3 |
| OI-8 (format) | Safety number: 12 groups of 5 digits from genesis kids (A11) | review A11 |
| OI-10 | Share-link password: PBKDF2-HMAC-SHA-256 with 600 000 iterations in WebCrypto; Argon2id dropped from the page | review A13 |
| – | Hybrid HPKE suite fixed: X-Wing, HKDF-SHA-256, ChaCha20-Poly1305 (only interop remains in OI-1) | review A7 |
| – | Fresh devices without pairing start unconfirmed (formal finding F1) | 07 §4 |
| OI-21 | Item schema written into 04 §1.1 (IT-10…IT-13) as implemented in `core/items/plain.go`; the pin and `state-checkpoint` item types remain to be added (unsupported until then) | 04 §1.1 |
| OI-22 | `golang.org/x/text` approved, only `unicode/norm`; `core/text.CheckNFC` (strict package) validates EN-4 and is used by every decoder of signed, hashed or AD text (`core/items` for the item plaintext) | 01 EN-4 |
| OI-23 | Attachment chunks and the `wrap/att` AD are bound to vault, item and attachment id, not to `rev`; later revisions re-wrap `K_att` under their IK and keep the chunks (AT-1, AT-4, AT-5, AT-K1); vectors updated | 04 §4, 02 §9, §11 |
| OI-9, OI-27 | Server sessions: a fresh **Ed25519-only session key** per session, certified once by an authority's hybrid signature (`server-signin`) or a WebAuthn assertion (challenge binds the key), signs every request (`server-request`, 60 s window, nonce); formats, labels and rules SV-1…SV-8 in 05 §17, session signatures SS-1…SS-4 in 01 §6.1, vectors `session-sig.json`; implemented in `core/crypto` (SessionKey) and `server/internal/auth`. Machines (05 §10) are to sign in the same way with their bundle | 05 §17, 01 §6.1 |
| OI-28 | Proof nonces are stored in Postgres (`app.proof_nonces`, unlogged, expiry capped at 2 minutes, bounded cleanup per call), shared by all instances and surviving server restarts; residual window only after a database crash (SV-8) | 05 §17, server |
| OI-29 | The server cannot verify credentials and authorities against the account log; `RegisterAuthority` is a client claim and clients flag mismatches (02 LC-1, LC-2); `RegisterAuthority`/`RevokeAuthority` added to 05 §1, §3 (PR-5) and §4 | 02 §3.5, 05 §1, §3, §4 |
| OI-24 | Client state persists, per vault, the accepted head itself, its triples, every ik_kid seen (IT-5, one byte string of sorted 16-byte ids) and the highest account-log position per author (HD-6); restoring checks head hash, flat hash and uniqueness (`items.RestoreVaultState`). Implemented in `core/sync` (`HeadState`) | 07 §2, §2.3 |
| OI-26 | AN-1 alternative anchor at head level: a head by a superseded identity is also anchored by a later vault-log entry, signed by another principal, after which the author holds no write right; implemented in the `core/sync` write authority (`Authority.Writer` reports the identity as not superseded) | 04 HD-3, 03 AN-1 |
| – | Account operations commit locally; pending entries, acknowledgement, lost races (not forks) and rebase by discard-and-rerun are specified as RB-1…RB-7; other devices adopt a rotation through their AK envelope and read older keyring wraps through the `ak-prev` chain; rotations check the personal vault log before signing; the device-local state is `Saved` (CS-11) | 05 §6, §18, 07 CS-11, `core/account` |
