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
| OI-9 | Session token binding (DPoP-like) for apps, CLI and machines; challenge format for authority sign-in | 05 §1, §10 | Specify with the Connect transport | phase 1 |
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
| OI-21 | Item schema (`Field`, `AttachmentRef`, type-specific maps, `state-checkpoint`) | 04 §1 | Implemented in `core/items/plain.go`; write it back into 04 §1 (pin and `state-checkpoint` types still missing) | phase 1 |
| OI-22 | NFC check (EN-4) needs a Unicode normaliser: approve `golang.org/x/text/unicode/norm` (Go team) or restrict text | 01 EN-4 | Decision: approve x/text, add a `core/text` validator used by the decoders | phase 1 |
| OI-23 | Attachments are bound to `rev` (AT-1), so every new item revision re-encrypts all attachments; bind chunks to the attachment id and carry the attachment key across revisions | 04 §5, 02 §11 | Spec change + vectors | phase 1 |
| OI-24 | Client state (07) must persist per-vault seen `ik_kid`s (IT-5) and per-author account-log positions (HD-6), not only (vault, seq, hash) | 07 | Extend the ClientState schema with `core/sync` | phase 1 |
| OI-25 | Revisions after a tombstone: allowed (undelete) or rejected? Currently allowed | 04 §1 | Decide with the trash/retention design (OI-5) | phase 1 |
| OI-26 | AN-1 alternative anchor ("a later entry by another principal removes A's rights") not implemented at head level | 04 HD, 03 AN | Implement in `core/sync` with log knowledge | phase 1 |
| OI-27 | Session binding as implemented in `server/README.md` (labels `server-signin`, `server-request`, `webauthn-login`; 60 s proofs with nonce replay cache) must be adopted into 05 and the label registry with vectors. Per-request hybrid signature costs ≈ 4.6 KiB per request: proposal — sign each request with a short-lived **Ed25519-only session key** certified once per session by the hybrid authority key (session tokens are not long-term secrets, so PQ is not needed per request) | 05 §1, OI-9 | Decide and specify | phase 1 |
| OI-28 | Proof replay cache is per process; after a restart or with several instances a proof can be replayed once within 60 s. Move the nonce cache into Postgres (unlogged table) | server | With AP 1.8 | phase 1 |
| OI-29 | The server cannot check that registered WebAuthn credentials and authorities appear in the account log (it does not parse logs); `RegisterAuthority` is a client claim. Clients must flag mismatches (G9); spec 02 §3.5 "SHOULD" to be reworded; `RegisterAuthority` RPC to be added to 05 §1/§4 | 02 §3.5, 05 | Spec wording | phase 1 |
| OI-30 | Server uses hand-written pgx queries instead of sqlc (deviation from go-rls-template, due to audited set-returning definer functions) | server | Revisit when queries grow | phase 2 |

## Decided in draft 1

| ID | Decision | Source |
|---|---|---|
| OI-2 | Group rotation cascade removed: groups are expanded client-side into direct grants; "rotation pending" is a vault-log state (VL-4, VL-5) | review D |
| OI-4 | Items and heads are signed by the author's identity (with account-log position), not by device keys; devices are authorities and are not used towards other users | review C1, 02 ID-K3 |
| OI-8 (format) | Safety number: 12 groups of 5 digits from genesis kids (A11) | review A11 |
| OI-10 | Share-link password: PBKDF2-HMAC-SHA-256 with 600 000 iterations in WebCrypto; Argon2id dropped from the page | review A13 |
| – | Hybrid HPKE suite fixed: X-Wing, HKDF-SHA-256, ChaCha20-Poly1305 (only interop remains in OI-1) | review A7 |
| – | Fresh devices without pairing start unconfirmed (formal finding F1) | 07 §4 |
