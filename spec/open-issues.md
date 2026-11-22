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
| OI-39 | Pairing-slot denial of service: anyone who knows an account id can occupy its 8 open pairings (and 32 sign-in challenges) from many addresses; needs a rate limit per IPv6 /64 (and per IPv4 address) for unauthenticated rendezvous creation, or an authenticated "expect pairing" announcement by an existing device that opens a slot | server | Decide (rate limit per /64 or announcement) | phase 2 |
| OI-40 | CLI fork resolution: the CLI keeps no local copy of its account-log entries (only the high-water mark), so it cannot check a served resolution against its own branch (03 FR-5); a fork is a hard stop there. Persist the acknowledged entries (07 CS-2, file `log/account/<id>`) and add an interactive `symbolon fork` command over `sync.Engine.AcceptResolution` | cmd | Implement | phase 2 |
| OI-41 | Handover with heads of shared or secrets vaults: `MergeHandover` syncs the heads it is handed (HO-1), which needs the vault's keys; a device paired after vaults other than the personal one exist fails with `ErrNoKey` unless keys are loaded first. Load vault keys (keyring, envelopes) inside the handover merge, or compare such heads only by position | core/sync, 07 §5 | Implement | phase 2 |
| OI-42 | Machines in vaults shared between accounts: a machine session reads only its owner's account log (MA-6), so it cannot validate entries or heads by other members; machines are granted only vaults where every writer is the owner | server, core/machine | Decide (owner-only vaults for machines, or co-member reads for machine sessions) | phase 3 |
| OI-43 | Org roles beyond member: admins need the quorum format (OL-6), group managers may sign `set-group` (03 §6) but the server mirror lets only owners and admins append to an org log; the CLI offers neither | server, cmd | Implement with the quorum work (AP 3.5) | phase 3 |
| OI-44 | Server-side privacy of account logs: the linking rule (05 §8 SH-2) needs consent for org membership, but every org member can read every other member's account log (public keys, encrypted names, timing) | server | Accept, or narrow to accounts that share a vault | phase 2 |
| OI-45 | Interrupted grants and rotations: a grant whose envelope upload failed leaves a principal without key; a rotation whose envelopes failed leaves members without the new TK. Re-running `Grant` refuses (principal active); the admin rotates again (`RotateVault`). A "redeliver envelope" operation would be cheaper | core/sync | Implement redelivery | phase 2 |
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

## Decided in phase 1

| ID | Decision | Source |
|---|---|---|
| OI-31 | The sync engine adopts rotations by itself: after an account sync that leaves an `account.Device` without the current AK it tries the device's envelopes against the newest delivery (`AdoptRotation`), loads the new identity and, in a full sync, the new personal keyring; `LoadKeyring` walks the `ak-prev` chain first (`Engine.LoadAKChain`). The CLI no longer does this itself | 05 §6 step 7, `core/sync` |
| OI-32 | The engine fetches the account log from the acknowledged prefix (`Pending` of the replica) and persists only acknowledged entries as the high-water mark (RB-8); outputs may be uploaded in several steps, the CLI publishes genesis and recovery codes separately again | 05 §18 RB-8, `core/sync` |
| OI-36 | `client.CreateAccount` refuses a nil genesis with `sync.ErrInvalid` | `core/client` |
| OI-35 | `core/account`: `Device.AKOf(epoch)` (names and wraps of older epochs, used by `symbolon devices`), `Device.KeyringWrap` (TK-2, checks `tk_commit`; the CLI no longer builds wraps itself), `Options.Platform` with `DeviceKEK(platform, authority)` = 02 §7 (the CLI's random KEK salt is gone; device records of version 1 are not migrated, a clean pre-alpha break), a code of a removed recovery authority reports `ErrCode` | 02 §7, 07 CS-11, CS-12, `core/account`, `cmd/symbolon` |
| – | Security review of phase 1 (fork resolution): a client never switches branches on its own; a fork is a hard stop until the user accepts a resolution on that device, which is checked against the client's own branch (03 FR-5 as amended, `logs.AccountLog.Resolve`, `account.Device.AcceptResolution`, `sync.Engine.AcceptResolution`); authorities removed on an abandoned branch stay distrusted for AK delivery (`Saved.Distrust`); switches are recorded in the client state (07 §2 `switches`). Regression tests `TestRule_FR_ResolveForkRemovedAuthority` (06), `TestResolveForkUndoesRemoval`, `TestResolveForkRemovedDevice` | 03 FR-5, 05 §5, 06, 07 |
| OI-33 | Pairing over the network: `sync.TakePairing` (anonymous transport, poll token) and `sync.FinishPairingAs` (the new device's own session, signed in with `NewDevice.Signer` after E registered it); `symbolon pair` uses them against the real server; e2e test over TLS and Postgres | 05 §3 PR-8, `core/sync`, `cmd/symbolon`, `server/internal/e2e` |
| OI-34 | Machines over the network, specified in 05 §10 (MA-1…MA-6), §17 SV-9, 02 MK-4, 07 MS-1, MS-5: request/answer rendezvous (kind `machine`), `RegisterMachine` after the fingerprint comparison, machine pins in the client state (`Engine.PinMachine`), vault-log grant plus `GrantMachine` and `PutMachineEnvelope`, machine sign-in with the machine bundle and sessions with the single privilege `machine.read` and their own RLS identity (`app.machine_id`, migration 00004, `MachineService`, access-matrix column `machine`), `client.MachineSession`, `machine.Prepare` / `AcceptFrom`, engine join mode `machine`; CLI `machine init` (waits for the approval), `approve` (types the fingerprint once, later grants by pin), `accept --name [--vault]`; e2e test over TLS and Postgres incl. cache within and after the TTL | 05 §10, server, `core/client`, `core/machine`, `core/sync`, `cmd/symbolon` |
| OI-37 | AN-2 is enforced before the CLI re-anchors a vault: vault-log entries signed with a superseded identity after the persisted high-water mark (`logs.StaleSince`), or heads of the own account at a superseded epoch after the head mark, stop the re-anchoring of that vault with `logs.ErrStaleIdentity`; since AP 2.5 the check is part of `core/sync` (`Engine.RotateVault`, `Engine.AnchorOrg`) and the CLI re-anchors administered vaults by rotation | 03 AN-2, 05 §6 step 5, `core/sync`, `cmd/symbolon` |

## Decided in phase 2

| ID | Decision | Source |
|---|---|---|
| – | Sharing between accounts (AP 2.5): server access mirror with consent (`SharingService`, migration 00005), invitations, pin state `seen`, OL-4 on accepted pins, grant/revoke/rotate/re-anchor and vault keys in `core/sync` (05 §8.1 SH-1…SH-8, §9 RV-1…RV-3); CLI `contact`, `org`, `group`, `share`, `unshare`; harness rows G7 and AN end to end, engine-level parts of BW08, BW09, LP07/DL02, M2, H4; e2e test over TLS and Postgres | 05 §8, §9, 02 PN-1, 03 OL-4, 07 §2, server, `core/sync`, `cmd/symbolon` |
| – | Formal finding F3 (M3b): a fork resolution must carry the removals of the abandoned branch over (03 FR-5 v, vi), the resolving device removes every authority removed on a branch it leaves (05 §5 step 4, `ResolveParams.Abandoned`), distrust also refuses entries and AK deliveries of distrusted kids (07 CS-11); residual limit in 00. Regression tests `TestResolveConditions` (F3 cases), `TestAcceptResolutionDistrust`, `TestRule_FR_ResolutionCarriesRemovals` | 03 FR-5, 05 §5, 00, 07, `core/logs`, `core/account` |
