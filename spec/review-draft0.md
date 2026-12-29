# Review of draft 0 and decisions for draft 1

Independent review of 2026-11-22 (spec draft 0, konzept, implementation plan). Every finding has a decision. Draft 1
of the spec, the plan and the implementation follow these decisions; where this file and an older text disagree,
this file wins until draft 1 is merged.

## A. Normative cryptographic decisions (binding for `core/crypto`)

Amended 2026-12-28 (owner, docs/entscheidungen.md): ML-DSA-87 for ML-DSA-65 (A4, A6), MLKEM1024-P384 for X-Wing (A6, A7)
and a 176-byte seed with a P-384 key at okm[128:176] (A9); 01 is current.

| ID | Decision |
|---|---|
| A1 | `H` = SHA-256. `LABEL(x)` = ASCII `symbolon/v1/` ‖ x. `len16` = 2-byte big-endian length. HKDF = HKDF-SHA-256 (RFC 5869). |
| A2 | **CAEAD (context-committing UtC):** `n` = 24 random bytes; `info` = `LABEL("caead") ‖ len16(label) ‖ label ‖ H(ad)`; `C ‖ Ke` = HKDF(ikm = K, salt = n, info, L = 64); `ct` = XChaCha20-Poly1305.Seal(Ke, n, aad = H(ad), pt). Wire format: `n(24) ‖ C(32) ‖ ct`. `ad` is the canonical CBOR encoding of the AD map. Open recomputes `C` and compares in constant time before decrypting. Closes review M4 (context commitment). |
| A3 | `Wrap(KEK, label, ad, key)` = `CAEAD.Seal(KEK, "wrap/" ‖ label, ad, key)`. |
| A4 | **Hybrid signatures from v1** (review LOW "PQ signatures"): every signature is Ed25519 **and** ML-DSA-65 (FIPS 204, Go `crypto/mldsa`), both over `m = LABEL("sig") ‖ len16(label) ‖ label ‖ H(msg)`, ML-DSA context string `symbolon/v1`. Both must verify. No v2 migration for signatures is needed. |
| A5 | Ed25519 verification is strict: canonical `S` (Go default) and **reject small-order public keys** (checked with `filippo.io/edwards25519`, cofactor multiplication equals identity). Wycheproof vectors in tests. |
| A6 | **Key bundle** of a principal or authority: `{sig_ed: 32 B, sig_ml: ML-DSA-65 public key, kem: X-Wing public key}`. **`kid` = full 32 bytes** `H(LABEL("kid") ‖ CBOR(bundle))` (review LOW "kid length"). |
| A7 | **HPKE:** base mode, KEM = ML-KEM-768 + X25519 (X-Wing, Go `hpke.MLKEM768X25519`), KDF = HKDF-SHA-256, AEAD = ChaCha20-Poly1305. Uses `NewSender(info)` + `Seal(aad, pt)`. |
| A8 | **Signcryption SC:** `sig` = Sign(sender, "sc", CBOR{ctx, sender: kid, recipient: kid, payload_hash: H(payload)}); HPKE with `info` = `LABEL("sc") ‖ H(CBOR{ctx, sender, recipient})`, `aad` = `H(CBOR(ctx))`, `pt` = CBOR{payload, sig}. Envelope = CBOR{sender, recipient, ctx, enc, ct}. Open verifies the signature with the expected sender bundle. |
| A9 | **Deterministic authority keys from a secret** (for PRF passkeys, recovery codes, pairing): `okm` = HKDF(ikm = secret, salt = authority_id, info = `LABEL("authority-seed")`, L = 160); Ed25519 seed = okm[0:32], ML-DSA seed = okm[32:64], ML-KEM seed = okm[64:128], X25519 private key = okm[128:160]. |
| A10 | **Codes** (recovery codes and pairing codes): 130 random bits stored as 17 bytes big-endian with the top 6 bits zero; checksum = top 10 bits of `H(LABEL("code-check") ‖ 17 bytes)`; text = Crockford Base32 of the 140-bit value (130 + 10), 28 characters, shown as 7 groups of 4 separated by `-`. Parsing is case-insensitive, maps `O→0`, `I/L→1`, ignores `-` and spaces, rejects everything else and wrong checksums. |
| A11 | **Safety number** of two accounts: `HKDF(ikm = H(LABEL("safety-number") ‖ min(kidA, kidB) ‖ max(kidA, kidB)), info = LABEL("safety-number-digits"), L = 60)`; 12 groups, each = uint40 of 5 bytes mod 100000, zero-padded to 5 digits. Here `kid` is the account's genesis identity kid. |
| A12 | **Text in signed structures must already be NFC**; verifiers reject non-NFC text instead of normalising (review M6). |
| A13 | **Share links** (browser side, WebCrypto only, no third-party code): AEAD = AES-256-GCM under the same UtC derivation as A2 (12-byte nonce, HKDF via WebCrypto); optional password via **PBKDF2-HMAC-SHA-256, 600 000 iterations** (the server never sees `K_link`, so offline guessing requires the link). Argon2id is dropped from the share page. |
| A14 | Machine fingerprints shown to humans have at least **128 bits** (26 Base32 characters, A10 format without checksum). |
| A15 | Approved third-party Go modules for `core/`: `golang.org/x/crypto` (XChaCha20-Poly1305), `github.com/fxamacker/cbor/v2` (strict mode), `filippo.io/edwards25519`. Server additionally: `go-webauthn`, `pgx`, `connectrpc`, as in go-rls-template. Everything else needs a PR with reasons. |

## B. Protocol and model decisions

| Review | Decision |
|---|---|
| **C1** AK rotation | **Account log becomes a sigchain of authorities.** Every device, every PRF passkey and every recovery code is an *authority* with its own key bundle (devices: random keys in hardware-protected storage; passkeys and codes: A9 from PRF output or code bits). Account-log entries are signed by an active authority; there is no single long-lived IDsig for account changes. `AK` reaches each authority as an SC envelope, so after a rotation `AK'` can be delivered to every remaining authority without its secret. **Removing any authority, or using a recovery code, triggers a compromise rotation:** new AK, new identity bundle (used towards other users), new personal-vault TK epoch, envelopes to all remaining authorities, entry `rotate` signed by the acting authority. Passkeys without PRF stay authentication-only. Two conflicting entries at the same `seq` are a fork: clients stop and require a recovery code; the fork is shown to the user. M4 must show: a removed authority cannot obtain `AK'` and cannot sign accepted entries. |
| **C2** Pairing | New device N creates its authority bundle and a **pairing code** (A10, 130-bit secret `p`), shown as QR or typed by hand (Phase 1: typed). `K_p` = HKDF(p, info = `LABEL("pairing")`). N uploads its bundle with `MAC(K_p, bundle)`. The existing device E checks the MAC, shows N's name, appends `add-authority`, and sends `SC(E → N, payload = {AK envelope data, account-log head})` plus `MAC(K_p, transcript incl. E kid and log head)`. N accepts only if that MAC verifies. Both directions are authenticated by the shared secret; no number comparison. |
| **H1** ordering | Item headers carry `vault_log_seq`, `vault_log_head` and `author_account_seq`. Vault heads reference the vault-log head hash. A client accepts a revision only through a head chain that extends its own last known head, under the authority valid at the referenced positions. Vault entries in org vaults reference `org_log_seq`. G7 is stated as conditional on writers having seen the rotation; a user's devices cross-check heads (moved to Phase 2). |
| **H2** entry hash | `entry_hash = H(LABEL("log-entry") ‖ CBOR(entry without sigs))`. Signatures sorted by signer kid, duplicates and unauthorised extra signatures rejected. |
| **H3** delegates | **Recovery delegates are removed.** Recovery in v1 = recovery codes only. Emergency access (Phase 3) will use Shamir k-of-n (k ≥ 2) with waiting time and veto. `add-recovery-acceptor` removed. |
| **H4** TK equivocation | Vault genesis and `rotate` carry `tk_commit = H(LABEL("tk-commit") ‖ vault ‖ epoch ‖ TK)`; recipients verify. |
| **H5** RP ID | **Fixed project RP ID `symbolon.space`** (domain to register; only `/.well-known/apple-app-site-association` and `assetlinks.json` are served there, DNSSEC and CAA enabled). Native apps and the desktop app use platform passkey APIs with that RP ID; each self-hosted server verifies assertions for it (verification needs only the stored public key). Consequence documented: the operator of `symbolon.space` could run a page that asks a user's authenticator for PRF outputs; therefore that domain serves no HTML at all. The CLI uses FIDO2 security keys (`hmac-secret`) or pairing, no browser hand-off. Phase 0 adds a native spike (Android first, iOS when a Mac runner is available). |
| **H6a** review timing | Paid external **spec review is part of G0**, external **core review is part of G1** (budget decision for the owner; recommended). |
| **H6b** release trust | From Phase 1: release artefacts are additionally signed with an **offline hardware key** (YubiKey) held by the owner; cosign stays as a second signature. From Phase 2 (auto-update): **TUF** (`go-tuf`) with offline root, threshold and rollback protection. Reproducible builds are checked before signing. |
| **H6c** disclosure | Done: `SECURITY.md` and private vulnerability reporting are part of AP 0.1. |
| **M1** quorum | Quorum signers sign a proposal `{log, type, body, base_seq, base_hash, proposal_id, expiry}`. Every change to owners, admins or the threshold needs quorum. Quorum moves to Phase 3 (team). |
| **M2** org anchoring | Outgoing grants to org principals require the org genesis owner and signing admins to be pinned. |
| **M3** links | Request links move to Phase 3. Their meta (purpose, fields) is encrypted under `K_meta` from the fragment; the fragment pins `H(pk ‖ H(meta))`; `target_vault` stays client-side; `meta_sig` dropped; R11 exception for inbound submissions stated explicitly. Email verification and SMTP for share links move to Phase 3. ML-KEM in the browser stays OI-11. |
| **M5** fingerprints | A14. Grant bodies carry full public bundles. |
| **M6** labels | Register `log/<kind>`, `wrap/request-sk`, `wrap/att`; IK wrap AD includes `ik_kid`. |
| **M7** drift | konzept gets a note that `spec/` wins; konzept 6.2, 7.2, 7.3, 9.5 and 14 are aligned; phases aligned with the plan. |
| **M8** tests | See section C. |
| **M9** missing WPs | Added to the plan: client-state spec (`spec/07-client-state.md`), dependency allow-list (A15, depguard), migration framework (Phase 1), server hardening (1.8: egress deny, systemd sandbox, read-only root), golden tests for Wails bindings, gomobile exports and native-messaging messages, native-messaging association key. G0 requires M1, M2, M4; M3 and M5 before AP 2.5; M6 before AP 2.7; M7 before request links. |
| LOW Merkle | Replaced by a **flat hash** `H(LABEL("vault-items") ‖ CBOR(sorted [(item, rev, H(blob))]))`. Hard delete = tombstone revision; the blob history is dropped after retention but the tombstone stays in the head. |
| LOW metadata | Device and authority names are encrypted under AK; share-link email hashes are no longer used in v1 (email verification deferred). |
| LOW device key | Device signing and KEM private keys are random, stored encrypted under the hardware-held KEK; "hardware-bound" applies to the KEK. |
| LOW attachments | The last chunk is padded to the chunk size class. |

## C. Test strategy (binding)

1. Statement coverage **100 %** for `core/crypto`, `core/cbor`, `core/logs`, `core/items`; ≥ 95 % for the rest of
   `core/`; ≥ 85 % for `server/`.
2. **MC/DC by construction** in strict packages (`core/crypto`, `core/logs`, `core/items`): decisions consist of a
   single condition (no `&&`/`||` in `if`/`switch`/`for` conditions), enforced by a small custom analyzer
   (`tools/singlecond`). Then condition coverage (gobco, 100 %) equals MC/DC. Elsewhere: gobco ≥ 95 % plus MC/DC tables.
3. **Mutation testing** with `gremlins` nightly on `core/`; efficacy ≥ 85 %.
4. **Model-based tests** with `pgregory.net/rapid` (test-only dependency): log replay against a small reference
   state machine.
5. **Wycheproof** vectors for Ed25519, X25519, ChaCha20-Poly1305/XChaCha; own test vectors with one-rule-violated
   negative cases.
6. **Differential CBOR test** in CI against Python `cbor2` (decode both, compare acceptance and values).
7. **Fuzzing:** every parser; short runs in CI, long runs nightly (ClusterFuzzLite later).
8. **Harness:** every row of `spec/06` exists as a test from Phase 0 (skipped with the phase that will implement it).

## D. Feature cuts for v1 (moved, not dropped)

| Feature | New phase | Reason |
|---|---|---|
| Groups as cryptographic identities (GK, group log, cascade) | replaced: groups are expanded on the client into direct grants | less protocol surface; trivial cost at family/team scale |
| Quorum, CA, policies | 3 | team only |
| Passkey provider in the browser extension | after 1.0 (Linux only); OS providers first | large surface |
| SSH agent, Git signing, Auto-Type | 4 | each adds a local socket or input injection |
| Share-link email verification + SMTP, request links | 3 | server surface, browser ML-KEM |
| Icon proxy | 3 | network surface |
| Break-glass, temporary grants, access requests | 3 | team only |
| Recovery delegates | removed; emergency access with Shamir in 3 | escrow |
