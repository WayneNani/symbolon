# 06 Attack matrix

Draft 1. Every attack from Scarlata, Torrisi, Backendal, Paterson: *Zero Knowledge (About) Encryption*, USENIX
Security 2026 (conference version, Table 1), mapped to the rule that prevents it and to the regression test that the
malicious-server harness (`testing/harness`, see [harness.md](harness.md)) implements. The six 1Password attacks of the
full version (eprint 2026/058) are still missing (OI-6).

Mitigation codes from the paper: AE authenticated encryption, KS key separation, AD authenticate plaintext, PKA public
key authentication, SC signcryption.

Every row exists as a Go test from phase 0 (review C8). The column **Phase** is the phase whose work packages make the
test pass; before that the test is skipped with the reason `phase N` (allow-list read by the meta-test). Expected
errors are the typed errors of the packages (harness.md).

## Paper attacks

| Paper | Attack | Paper mitigation | Prevented here by | Test | Harness behaviour → expected client reaction | Phase |
|---|---|---|---|---|---|---|
| BW01 | Malicious auto-enrolment (org recovery) | PKA, SC | No escrow of any kind: AK only to the account's own authorities (G8, AL-3, AL-6); no recovery delegates (H3) | `TestAttack_BW01_AutoEnrolment` | Server injects an org policy "auto-enrol recovery" and an admin bundle → client sends nothing, `logs.ErrMalformed` on the unknown type | 2 |
| BW02 | Malicious key rotation | SC | TK and AK envelopes are signcrypted, bound to an authorised log entry (AK-3, VL-3, VL-6) and checked against `tk_commit` / `ak_commit` | `TestAttack_BW02_KeyRotation` | Server delivers a fresh TK (vault) or AK (account) encrypted to the user without a matching entry → `logs.ErrEnvelope` / `logs.ErrTKCommit` | 1 |
| BW03 | Malicious key-connector conversion | PKA, SC | No key connector or server key source exists | `TestAttack_BW03_KeyConnector` | Server claims the account was converted to a key server → no code path; request ignored, no key material sent | 1 |
| LP01 | Malicious password reset | PKA, SC | No admin reset; recovery only by the account's own recovery codes (05 §4) | `TestAttack_LP01_AdminReset` | Server pushes an "admin reset" with an attacker bundle → rejected, nothing sent | 1 |
| BW04 | Unprotected item metadata | AE, AD | Whole item incl. metadata in CAEAD, header as AD (IT-1) | `TestAttack_BW04_ItemMetadata` | Server modifies header fields → `items.ErrIntegrity` | 1 |
| BW05 | Item field swapping | KS | Single CAEAD per item, no per-field ciphertexts (IT-1) | `TestAttack_BW05_FieldSwap` | Server swaps ciphertext parts between items → `items.ErrIntegrity` | 1 |
| BW06 | Icon URL item decryption | KS | Single ciphertext and R13 (network requests only from `urls`, IT-8) | `TestAttack_BW06_IconURL` | Server crafts an item whose URL decrypts from another field → impossible; static test that no core code issues network requests from item fields | 1 |
| BW07 | Remove KDF iterations | AD | No password KDF for accounts; share-link KDF parameters fixed in the format (SL-2) | `TestAttack_BW07_KDFParams` | Static test: no server-supplied KDF parameter is read anywhere; share meta with other parameters is rejected | 1 |
| LP02 | Item field swapping | KS, AE | as BW05 | `TestAttack_LP02_FieldSwap` | as BW05 | 1 |
| LP03 | Icon URL item decryption | KS, AE | as BW06 | `TestAttack_LP03_IconURL` | as BW06 | 1 |
| LP04 | Remove KDF iterations | AD | as BW07 | `TestAttack_LP04_KDFParams` | as BW07 | 1 |
| LP05 | Malleable vault | AE | CAEAD everywhere (CA-1…CA-5), signatures on items, heads and entries | `TestAttack_LP05_Malleable` | Bit flips in any ciphertext, entry or head → `crypto.ErrAuth` / `logs.ErrSignature` / `items.ErrIntegrity` | 1 |
| LP06 | Unprotected item metadata | AD, AE | as BW04 | `TestAttack_LP06_ItemMetadata` | as BW04 | 1 |
| DL01 | Transaction replay | KS | Header binds vault, item, rev; head chain with flat hash and seq (HD-2, HD-5, HD-7) | `TestAttack_DL01_Replay` | Server replays an old revision as new, duplicates or drops one → `sync.ErrRollback` / `sync.ErrMissing` / `items.ErrIntegrity` | 1 |
| BW08 | Organisation injection | SC | Org membership only from a valid org log whose owner and signing admins are pinned (OL-4) | `TestAttack_BW08_OrgInjection` | Server adds the user to a self-made org → org not shown, `logs.ErrUnauthorised` | 2 |
| BW09 | Organisation overwrite | PKA, SC | Orgs have no keys; org pinned by `OrgRef`; members pinned by genesis kid (PN-1, PN-4) | `TestAttack_BW09_OrgOverwrite` | Server replaces the org genesis or an admin's genesis kid → `crypto.ErrKeyChanged`, sharing stops | 2 |
| LP07 | Sharing key overwrite | PKA | Recipient identity from its account log, starting at the pinned genesis kid (PN-1…PN-3, VL-3) | `TestAttack_LP07_SharingKey` | Server substitutes the recipient's identity bundle or genesis → share blocked, `crypto.ErrKeyChanged` | 2 |
| DL02 | Sharing key overwrite | PKA | as LP07 | `TestAttack_DL02_SharingKey` | as LP07 | 2 |
| BW10 | Disable per-item keys | KS, AD | IK fresh per revision and mandatory (IK-1, IT-5); min version (CS-1) | `TestAttack_BW10_NoItemKey` | Server marks items "legacy, no item key" or reuses an `ik_kid` → `items.ErrUnknownFormat` / `items.ErrIntegrity` | 1 |
| BW11 | User key overwriting (CBC) | AE | Single format, no CBC, no legacy path (R6) | `TestAttack_BW11_CBCKey` | Server serves CBC-format blobs → `items.ErrUnknownFormat` | 1 |
| BW12 | Downgrade to legacy | AE | as BW11 plus min version (CS-1, AL-7) | `TestAttack_BW12_Downgrade` | Server announces an older format version → `logs.ErrUnsupportedVersion` | 1 |
| DL03 | Item injection (CBC) | AE | as BW11 | `TestAttack_DL03_CBCInjection` | as BW11 | 1 |
| DL04 | Remove KDF iterations (CBC) | AE | as BW07, BW11 | `TestAttack_DL04_KDFParams` | as BW07 | 1 |
| DL05 | CBC-only downgrade | AE | as BW12 | `TestAttack_DL05_CBCDowngrade` | as BW12 | 1 |
| DL06 | "Lucky 64" | AE | No CBC; single error for all CAEAD failures, constant-time checks (CA-3, CA-5) | `TestAttack_DL06_Timing` | Open failures at commitment and at tag return the same error; timing test shows no measurable difference | 1 |

## Rules of this design and review findings

| Rule | Spec | Test | Harness behaviour → expected client reaction | Phase |
|---|---|---|---|---|
| R9/R14 rollback, selective deletion | FR-2, HD-2, HD-7 | `TestRule_R14_RollbackAndDeletion` | Server presents an older head, omits one item, or shows an older account log → `sync.ErrRollback` / `sync.ErrMissing` / `logs.ErrRollback` | 1 |
| R11 signcryption | SC-1…SC-6 | `TestRule_R11_Signcryption` | Valid HPKE ciphertext without valid signature, or signed by a non-admin or non-signer of the entry → rejected | 1 |
| R12 no PKE to self | TK-2, 02 §1 | `TestRule_R12_NoSelfPKE` | Static check: no SC or HPKE seal with one of the account's own identity bundles as recipient | 1 |
| G9 transparency | AL-11 | `TestRule_G9_NewAuthority` | Server adds a passkey or device without a log entry → unusable; with an entry → notification on all devices | 1 |
| G7 revocation | VL-5, IT-6, HD-4 | `TestRule_G7_RemovedMember` | Removed member's client (the server keeps serving it the vault) tries to open revisions written after `rotate` → no key (`sync.ErrNoKey`); a revision under the old epoch at the rotated position → `items.ErrEpoch` for the writer and the remaining members | 2 |
| G5 min version | CS-1, AL-7 | `TestRule_G5_MinVersion` | Server serves objects below the account's `min_version` or hides `set-min-version` from a client that saw it → rejected | 1 |
| **C1** removed authority | AL-4…AL-6, AL-10, AK-3 | `TestRule_C1_RemovedAuthority` | After `remove-authority` + `rotate`: the removed authority's keys (given to the server) sign a new entry → `logs.ErrUnauthorised`; an `ak` envelope for the new epoch to the removed authority, or an AK whose commit differs → `logs.ErrEnvelope`; a `remove-authority` without `rotate` → state "rotation pending" | 1 |
| **C2** pairing | PR-1…PR-6 | `TestRule_C2_Pairing` | Server substitutes N's bundle (E: `mac_u` fails), replaces E's envelope or head, or replays an older head (N: `mac_c` fails, `account.ErrPairing`); wrong account id → PR-1 fails | 1 |
| **H1** ordering | IT-3, IT-4, HD-2…HD-6 | `TestRule_H1_HeadOrdering` | Server serves a head that does not extend the last accepted head, a head whose `vault_log` goes backwards, a revision whose author had no write at its `vault_log`, or a revision under an old epoch after a rotation → `sync.ErrFork` / `sync.ErrRollback` / `logs.ErrUnauthorised` / `items.ErrEpoch` | 1 |
| **H2** entry hash and signature set | LV-4…LV-6, 03 §1 | `TestRule_H2_SignatureSet` | Server adds a duplicate signature, an unsorted signature list, or an extra signature by an unauthorised key → `logs.ErrUnauthorised`; changing the signature set does not change `entry_hash` (vector) | 1 |
| **H4** TK equivocation | TK-1, VL-6 | `TestRule_H4_TKCommit` | A (malicious) admin gives two members different TKs for one epoch; the server swaps envelopes between epochs → `logs.ErrTKCommit` | 2 |
| **F1** fresh client and removed authority | AL-12, UC-1…UC-4, CF-1…CF-5, AK-3 | `TestRule_F1_UnconfirmedDevice` | Removed device + server show a passkey-unlocked device a forked account log with an attacker AK → the device stays unconfirmed: every write fails with `logs.ErrUnconfirmed`; the confirming device sees a head that is not in its log → fork alarm; an `ak` envelope that names an entry not signed by its sender → `logs.ErrEnvelope` | 1 |
| Authority binding | AB-1…AB-3 | `TestRule_AB_FakeAccount` | Server builds a fake account log that copies a genuine passkey or recovery bundle and encrypts its own AK to it → `logs.ErrBinding` before any envelope is opened | 1 |
| Account-log fork | FR-2, FR-4, FR-5, AL-9 | `TestRule_FR_AccountFork` | Server shows two clients conflicting entries at the same seq → both stop with `logs.ErrFork`; a `resolve-fork` not signed by a recovery authority → rejected; a valid one → the abandoned client switches only when its user accepts it (`AcceptResolution`), never on sync | 1 |
| Fork resolution by a removed authority (security review, phase 1) | FR-4, FR-5, AL-9, AL-10 | `TestRule_FR_ResolveForkRemovedAuthority` | A removed device or a used recovery code and the server fork the account log before the removal and resolve the fork on their branch (re-activating the removed authority, removing the owner's device, installing an attacker identity) → `logs.ErrFork` on sync, writes stop, and the explicit resolution is refused (FR-5): the removed authority stays removed | 1 |
| Fork resolution must carry removals (formal finding F3) | FR-5 (v), (vi), 05 §5 step 4 | `TestRule_FR_ResolutionCarriesRemovals` | The server withholds a removal (and rotation) from a second device, which keeps its own branch when the user resolves the provoked fork → the device on the removing branch refuses a resolution that leaves the removed authority active at the rotation or whose tail it signed (`logs.ErrFork`); the resolver carries the removal over (05 §5 step 4) and is accepted; entries signed later by the removed (distrusted) authority are refused (`logs.ErrUnauthorised`) | 1 |
| Strict Ed25519 (A5) | BV-2, SG-2 | `TestRule_A5_StrictEd25519` | Bundles with small-order or non-canonical Ed25519 keys, signatures with non-canonical S (Wycheproof) → `crypto.ErrPublicKey` / `crypto.ErrSignature` | 1 |
| NFC (A12) | EN-4 | `TestRule_A12_NonNFC` | Server serves a signed structure containing non-NFC text → rejected, never normalised | 1 |
| Identity staleness and anchoring | SR-2, SR-3, AN-1, AN-2 | `TestRule_AN_StaleIdentity` | After a member's rotation, a vault entry or head signed with the old identity and an old `ref` appears before the member re-anchors → `logs.ErrAnchorPending` for verifiers; the rotating client sees it relative to its pre-rotation position and does not anchor → `logs.ErrStaleIdentity`; such an object after the re-anchor → `logs.ErrStaleIdentity` for verifiers (SR-3) | 2 |
| Signer binding (security review of AP 2.5) | SR-5, OL-6 | `TestRule_SR5_SignerBinding` | An org admin has never signed, so a member never validated its account log; the server serves that member a forged log for the admin (same id, other genesis kid) and an otherwise valid org entry signed with it → `logs.ErrUnauthorised`, the copy keeps the genuine state | 2 |
| Follow-ups decided by the validated log | SH-9 | `TestRule_SH9_ResumeByValidatedLog` | A grant landed but its envelope upload failed; on resume the server replaces the grant by an entry with a wrong signature → `logs.ErrSignature`, the follow-up is kept; it withholds the grant → kept, not dropped; the genuine log → the referenced envelope is delivered | 2 |
| Owner-only machine vaults | MA-6, VL-3 | `TestRule_MA6_OwnerOnlyVaults` | The admin's client refuses to grant a machine a shared vault (`machine.ErrShared`) and to share a vault a machine reads (`sync.ErrMachines`); a vault that names another account, whose log the server forges for the machine → `logs.ErrUnauthorised` | 2 |
| Org anchoring (M2) | OL-4, PN-4 | `TestRule_M2_OrgAnchoring` | Server presents an org member added by an unpinned admin → client refuses to send key material | 2 |
| Deleted signer (AP 2.9) | 05 AD-9, 03 SR-2, SR-5 | `TestRule_AD9_DeletedSigner` | Server claims an account that signed entries of a shared vault is deleted and withholds its account log (an error or an empty log) → the member's sync of the vault log fails closed (`logs.ErrUnauthorised` with `sync.ErrPeerLog` and the transport error, or `sync.ErrRollback`), its state does not move; audit records are server assertions and covered by no row (05 AU-6) | 2 |
| Share links (A13) | SL-1…SL-19 (08), CAEAD-GCM | `TestRule_A13_ShareLink` | Server flips or truncates the ciphertext, extends expiry or view limit in the meta, strips the password flag, adds a KDF parameter, replays another link's meta and ciphertext, withholds the content → recipient rejects (`sharelink.ErrIntegrity`/`ErrMeta`); ignoring revocation and view limits is documented as out of scope (SL-3); vectors shared between Go and the page (`share/src/vectors.test.ts`) | 2 |
| Request links (M3) | RL-1…RL-3 | `TestRule_M3_RequestLink` | Server substitutes `pk` or meta → page refuses (pin mismatch); submissions shown as unauthenticated | 3 |
| Quorum (M1) | QU-1…QU-5 | `TestRule_M1_Quorum` | Fewer than `threshold` admin signatures, a proposal replayed at another `base`, or a signer who is not admin → `logs.ErrUnauthorised` | 3 |
| History (AP 2.6) | HI-1, HI-2, HI-4 | `TestRule_HI_History` | Server withholds a previous revision, swaps in a validly signed revision that lost the race for the position, serves another item's revision or the revisions in another order → `items.ErrMissing` (shown as withheld) / `items.ErrIntegrity` | 2 |
| Attachment chunks (AP 2.6) | AT-1…AT-3, AT-10 | `TestRule_AT_Chunks` | Server withholds or truncates chunks, serves chunks of an older attachment of the item, of another item, reordered, flipped or oversized → `sync.ErrMissing` / `items.ErrIntegrity`; no partial file is kept | 2 |
| Trash (AP 2.6) | TR-1, HD-2, HD-7 | `TestRule_TR_Trash` | Server serves the pre-trash revision under the trashed revision's hash, or the head before the move → `items.ErrIntegrity` / `items.ErrRollback` | 2 |
| Purge (AP 2.6) | HD-5a, TR-5 | `TestRule_HD5a_PurgedItems` | A restarted device that missed a purge accepts the dropped revisions of a tombstoned item; the server (or a malicious writer's `PurgeItem`) drops the older revisions of a live item → `sync.ErrMissing`, state unchanged | 2 |
| Machine cache TTL | MS-3, MS-4 | `TestRule_MS_CacheTTL` | Server unreachable after the TTL → machine fails closed; server serves a state older than the cache → `sync.ErrRollback` | 1 |
