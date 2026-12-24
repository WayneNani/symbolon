# 28 Crypto generations, worst cases and recovery

Draft. The format hooks are part of format v1 and implemented: generation tags (01 §1.1), `bind` over the log
position (02 §3.4), the permanent account identity (02 ID-1) and the reserved entry types `rekey-authority` and
`set-generation` (03 §4.4). The test generation of §6 (CM-17) is implemented as the ground for them; the procedures of
§4 and §5 are **not implemented**; they are what a release that introduces generation 2 has to build (OI-283). This document says, for every primitive and trust anchor Symbolon depends on,
what happens if it fails, who can then exploit it, what a client does, how an account recovers and what no recovery
can repair. Rules are `CM-`, worst cases `W-`.

## 1. Principles

- CM-1 (no negotiation): a client implements a fixed list of generations (01 §1.1) and writes exactly one generation
  per object, chosen by the rules below, never by a server, a peer or a page. There is no run-time algorithm choice
  and no fallback. R6 (`docs/konzept.md` §3) holds for algorithms: a generation is introduced, every account moves,
  then writing the old generation ends.
- CM-2 (the project decides): which worst case applies is stated by the project in a security advisory that ships
  as a release through the update channel (16). A client never infers a worst case by itself. The advisory names
  the primitive, the case of §3, the affected generations and releases, and the freeze rules (§5) the release applies.
  The advisory is only as trustworthy as the update channel: while release signatures are classical only (16 §2),
  an advisory for W-Q or W-S can itself be forged, and users reinstall from a source they verify out of band (W-U)
  until hybrid release signatures exist (16 §10, OI-283).
- CM-3 (honesty): a recovery protects what is written after it. Whatever a broken primitive alone protected is
  assumed known to everyone who holds the ciphertexts (the server operator, anyone who breached it, its backups).
  The UI says so and names the user's real remedy: change the secrets stored in the vault.
- CM-4 (one place): every primitive is called from `core/crypto` only (depguard, 01 §1). The inventory of §2 is
  kept current with 01 §1; a primitive used anywhere else is a review finding.
- CM-5 (before 1.0): until 1.0, format v1 is changed in place. Data written before such a change is not read and not
  migrated; accounts of pre-release builds are created anew. `symbolon-admin migrate` stops before any change if the database
  holds accounts or machines of version 0.1 (bundles without a generation, 01 GN-1), so that they can still be exported
  with the old programs, and goes on only with an explicit switch. From 1.0 on, every change of algorithm goes through a
  new generation and this document.

## 2. Inventory

| Primitive (generation 1) | Used for | Hybrid partner | Generation named by |
|---|---|---|---|
| SHA-256 | `H`, `kid`, entry and head hashes, inside HKDF and HMAC | none | entry `g`, signature `g`, object `g` (GN-4) |
| SHA-256 in the transparency tree (RFC 9162, 20) | tree heads, inclusion and consistency proofs | none | the tree's origin; a new hash needs a new tree |
| HKDF-SHA-256, HMAC-SHA-256 | every key derivation, CAEAD commitment, `MAC` (`bind`, pairing, gossip) | none | the object that uses the key (GN-6) |
| XChaCha20-Poly1305 in CAEAD | items, wraps (identity seeds, `ak-prev`), client state, attachments, export | none | CAEAD byte `g` |
| Ed25519 + ML-DSA-65 | every signature: log entries, items, heads, SC, witness co-signatures (until the switch of 20 §9) | each other | `Signature.g`, `Bundle.g` |
| X-Wing (ML-KEM-768 + X25519) as HPKE KEM | every envelope (AK, TK, pairing, shamir shares) | each other | `Envelope.g`, `Bundle.g` |
| HKDF-SHA-256 and ChaCha20-Poly1305 inside HPKE | the same envelopes | **none** | `Envelope.g` |
| Shamir over GF(2^8) (12) | emergency shares | information-theoretic | inside envelopes |
| AES-256-GCM in CAEAD-GCM, PBKDF2 | share links, request forms, extension messages (08, 18, 14) | none | CAEAD-GCM byte `g`; PBKDF2 parameters by the link `mode` |
| DHKEM(X25519) + AES-256-GCM (request suite 1) | request-link submissions (18 RL-20) | **none (classical only)** | the link's suite |
| X25519 (extension pairing, 14 BX-10) | local pairing of browser extension and app | none | protocol version |
| Ed25519 session signatures (01 §6.1) | server request proofs only | none | not stored |
| C2SP signatures of the transparency log (20 §9, specified, not implemented): Ed25519 log key (signed-note 0x01), Ed25519 co-signature (0x04), ML-DSA-44 co-signature (0x06) | checkpoints and witness co-signatures | per co-signer: AND of 0x04 and 0x06 when both are configured, else none; the log key: none (LK-5 optional) | the key type of the configured verifier keys; the tree by its origin (20 CP-1); a witness's algorithms change by configuring it anew (SG-5) |
| WebPush (P-256, AES-128-GCM, 17 NT-4) | wake-up pings with a constant plaintext | none | – (no content) |
| CTAP2 `hmac-secret` (HMAC-SHA-256 in the authenticator), PIN protocol (P-256, AES) | PRF passkeys, security keys; from 16 §10 the SLH-DSA keys of the update channel | fixed by FIDO | – |
| WebAuthn assertions (ES256, EdDSA) and the RP ID | server sign-in (02 §3.5); the RP ID also scopes every PRF output | none | – |
| Platform key stores (TPM, keyring, Secure Enclave, StrongBox) | `KEK_dev` (07 §2) | none | – |
| SSHSIG `ed25519-sk`, online Ed25519 file key | releases and TUF metadata (16 §2) | **none (classical only)**; from 16 §10 SLH-DSA-SHAKE-128s | TUF metadata (key type, PQ-2) |
| SLH-DSA-SHAKE-128s, SHA3-256 in targets (16 §10, client side implemented, switch pending) | releases and TUF metadata | Ed25519 (SSHSIG); SHA-256 | TUF metadata |
| Broker crypto (22): SSH CA, JWS verification, SCRAM-SHA-256 | access to target systems | none | broker configuration |
| TLS | transport; not part of the security argument (00) | – | – |
| OS CSPRNG | every seed, key, nonce and code | none | – |

Out of scope: keys the user stores as items (SSH keys, 09; TOTP secrets) and external identity providers (24). They
are content, not protection; their owners replace them.

## 3. Worst cases

Each case lists who can exploit it, what it costs, how a client reacts, how an account recovers, and what stays
broken. "Holders" are everyone who holds stored ciphertexts or envelopes: the server, whoever breached it, backups.

| Case | Past confidentiality | Future confidentiality | Integrity | Response |
|---|---|---|---|---|
| W-Q quantum computer (X25519, Ed25519, P-256, RSA fall) | request submissions | request submissions until suite 2 | holds, except the update channel | planned; update channel out of band until its switch (16 §10) |
| W-MK ML-KEM-768 broken | holds until W-Q | holds until W-Q | holds | planned, before W-Q |
| W-MD ML-DSA-65 broken | – | – | holds until W-Q | planned, before W-Q |
| W-K both KEM components | **lost** | lost until recovery | **lost** (identity keys, emergency access) | emergency |
| W-S both signature schemes | holds | at risk until freeze | **lost** | emergency, re-confirmation, out-of-band update |
| W-H SHA-256 collisions | holds | holds | weakened | planned, re-hash |
| W-H3 SHAKE or SHA-3 broken (update channel only) | – | – | holds until W-Q | new hash-based scheme for 16 §10 |
| W-HP SHA-256 preimages | **lost** | lost | **lost** | new account |
| W-A ChaCha20 or Poly1305 | **lost** (items and envelopes) | lost until recovery | **lost** (identity seeds) | emergency, as W-K |
| W-P HKDF or HMAC | **lost** | lost | **lost** | new account |
| W-W AES-GCM or PBKDF2 (pages) | links only | new links | links only | page release |
| W-R broken randomness | affected keys and codes | affected keys | affected keys and codes | replace affected keys and codes |
| W-I implementation bug | depends | depends | depends | release, re-validate |
| W-F authenticator flaw | that model's authorities | – | **account takeover** through them | remove, replace |
| W-RP RP ID domain lost | – | PRF outputs phishable | **account takeover** through passkeys | remove all passkey authorities |
| W-D platform key store | that platform's devices | – | that platform's devices | remove, rotate |
| W-U update channel or malicious release | **all** a client can open | **all** | **all** | out-of-band rebuild |
| W-B server data lost or rolled back | – | – | holds (clients stop) | restore, re-upload |
| W-X project ends | – | – | – | fork the project, keep the data |
| W-C key holder compromised | that holder's epochs | – | until removal | remove, rotate |
| W-L all authorities lost | – | – | – | none (by design) |

### W-Q A quantum computer

- **Exploits:** anyone with such a machine; against stored data, the holders.
- **Effect:** the hybrids hold: ML-KEM-768 keeps envelopes confidential, ML-DSA-65 keeps signatures unforgeable (SG-4).
  Classical-only places break:
  - request-link submissions (suite 1, X25519): every recorded submission is readable, also after the link expired
    or was deleted, if the holder kept it, and new submissions until suite 2 exists;
  - session signatures: forgeable, giving at most the server-side access of one session (SS-4), no content;
  - WebAuthn, WebPush and the CTAP PIN protocol: server sign-in, empty pings, the USB-local PIN exchange; no content,
    except that from 16 §10 the PIN protocol carries the `prf_out` of the update-channel keys: a USB recording made
    before W-Q yields those SLH-DSA keys of that epoch (16 §10.6: sign only with the key attached directly);
  - TLS: metadata and server-side access tokens on the wire; no content (00);
  - the broker's SSH CA and JWS verification (22): access to target systems, replaced by the broker's operator;
  - from the switch of 20 §9 (specified, not implemented) the transparency log's C2SP signatures: co-signatures of
    classical-only witnesses (0x04) can be forged at the time of an attack and hide a split when `pq_min` (20 CO-6)
    lets them count; the attack also needs validly signed fork entries, which stay hybrid (F1). From W-Q only
    co-signers with an ML-DSA-44 key (0x06) count (`pq_min = k`). The log key's Ed25519 signatures become forgeable,
    so the evidence of 20 CL-5 loses its value unless an ML-DSA-44 log line was added (20 LK-5); the clients' checks
    never relied on it (20 LK-4);
  - **the update channel (W-U):** release and TUF signatures are Ed25519 only. Forged releases and forged advisories
    compromise every client that installs them. This is the only W-Q effect on vault content, and it is total.
    After the switch of 16 §10 the channel holds (U7) as long as no `prf_out` of the current epoch leaked (16 §10.7;
    an epoch change heals a leak only if the signing machine is clean from then on),
    but these do not hold: the platform channels and stores of 16 §7 (Flatpak OSTree GPG, deb/rpm, Authenticode,
    notarisation, APK, the browser-extension stores, which see secrets) and the server image (cosign). Their check is
    a comparison with the release and its `SHA256SUMS.sigs`.
- **Response:** before such a machine is credible: hybrid release signatures with a hash-based component (16 §10,
  SLH-DSA; it also survives W-S; switch before 1.0), request suite 2 with X-Wing (OI-11). The core needs no new
  generation.
- **Remains:** request submissions recorded before suite 2.

### W-MK ML-KEM-768 broken, X25519 holds

- **Exploits:** holders, with classical computers.
- **Effect:** none today: X-Wing needs both. Everything stored is now protected by X25519 alone and falls at W-Q
  (harvest now, decrypt later).
- **Response:** a planned generation `g+1` with another post-quantum KEM (§4), before W-Q is credible. No freeze.
- **Remains:** every envelope written before the switch is readable at W-Q by whoever kept it; with it the AK and TK
  epochs it carried and every item those keys reach. Re-encryption (CM-12) helps only against holders that did not
  keep the old blobs.

### W-MD ML-DSA-65 broken, Ed25519 holds

- **Effect:** none today; integrity rests on Ed25519 alone and falls at W-Q.
- **Response:** a planned `g+1` with another post-quantum signature, before W-Q. Old entries need no re-signing: a
  client that validated them keeps its result (head confirmation, HWM); fresh clients after W-Q rely on `bind` and
  pairing as in W-S.
- **Remains:** nothing, if the switch completes before W-Q.
- **Transparency log (from the switch of 20 §9, specified, not implemented):** whether ML-DSA-44 falls with
  ML-DSA-65 or alone, a co-signer with Ed25519 and ML-DSA-44 (Symbolon's own witness) holds through Ed25519 (AND,
  20 CO-1); a co-signer with an ML-DSA-44 key alone can be forged and is configured anew with another key.

### W-K Both KEM components broken

- **Exploits:** holders.
- **Effect:** every envelope opens: AK and TK of every epoch, pairing secrets, shamir shares.
  - With AK the identity seeds (wrapped under AK) and with them **integrity**: the attacker signs items, heads, vault
    and org entries as the identity and reads state gossip.
  - With the shares the emergency secret, and with it an `add-authority` of a device signed by the emergency
    authority (AL-14): a **full account takeover without the waiting period**, which only the trustees' clients
    enforce.
  - Other account-log entries stay safe: they need an authority signature, and device seeds are local, passkey and
    recovery seeds come from secrets.
- **Client on the advisory (CM-15):** writes no envelope of generation `g` (no AK, TK, pairing or shamir delivery),
  trusts no signature of a `g` identity or `g` emergency authority beyond its HWM, and removes the emergency
  authority at once.
- **Recovery:** §4 in emergency mode: every authority gets a `g+1` bundle (`rekey-authority`), the account rotates to
  a `g+1` identity and AK, every vault rotates its TK, emergency access is set up anew, current items are
  re-encrypted eagerly (CM-12).
- **Remains:** total loss of past confidentiality towards holders: every item and every revision ever stored. The
  user changes every password and secret that was in the vault. No migration repairs this (CM-3).

### W-S Both signature schemes broken

- **Exploits:** the server (it alone decides what clients see) and anyone who can feed entries to a client.
- **Effect:** log entries, heads, items and SC sender authentication can be forged.
  - Account log: a forged `add-authority` (or a forged `rekey-authority`) makes honest devices deliver AK to the
    attacker in the next rotation (AL-6): integrity loss becomes confidentiality loss.
  - Vault and org logs: a forged `rotate` or `grant` makes members write under a TK the attacker chose.
  - Forged items alone mean nothing without the TK, which the server lacks.
  - Unless release signatures have a hash-based component, W-S includes W-U, and the advisory itself can be forged
    (CM-2). After the switch of 16 §10 they have one: the advisory and the emergency release come through the normal
    channel.
- **Client on the advisory (freeze, CM-14, CM-15):** accepts no entry beyond its own HWM per log at the moment the
  advisory release was installed, of any generation, that adds, rekeys or rotates a key holder, unless the user
  confirmed it (step 2), the client checked the record itself (step 3), or it is signed by a `g+1` bundle the client
  confirmed or checked in one of these two ways (a `g+1` signature holds; proven by M19 F3, owner decision
  2026-12-21); delivers no envelope to a bundle that was
  not active at that HWM and is not confirmed that way; trusts only its own validated copy for everything before it.
- **Recovery:**
  1. each device creates its own `g+1` bundle and appends `rekey-authority`; the old signature in it proves nothing
     any more;
  2. other own devices accept that rekey only after the user confirms it on both devices, as in pairing (05 §3):
     device authorities have no `bind`, so the user is the only trust path;
  3. a passkey or security key is rekeyed with a fresh `bind` (AL-15), and every other device that wants to trust it
     either checks the record itself with one assertion on that device, or has the user confirm it as in step 2.
     Checking the record means both: the `g+1` bundle the device derives from the second PRF salt has the record's
     kid (02 PK-4, GN-7), and the `bind` verifies over the entry's `at` (AB-2). `bind` does not cover the bundle, so
     `bind` alone lets the server copy the honest record's tag into a rekey to its own bundle at the same position
     (formal model M19, S2). A recovery-code set is replaced by a new `g+1` set whose records carry a `bind` written
     after the freeze;
  4. a fresh client without any old device (codes only) can rely on `bind` only for a record written after the freeze
     (the new set of step 3): it then trusts the history up to that record's `at` and the record itself (PK-4, AB-2),
     but no entry after the record, which no `bind` covers (M19, S4): its AK is the one whose `ak_commit` is the
     latest up to `at`. It removes every authority it cannot authenticate through `bind` or its own creation,
     rotates and re-pairs the remaining devices. With only codes from
     before the freeze it has the residual limit of full-loss recovery (00 CF-5): it cannot tell a forged history
     after the code's `at` from the real one;
  5. peers compare the identity number (CM-18) again, out of band, before they grant or accept a `g+1` TK (CM-10):
     the safety number covers only the genesis kids, which never change (02 ID-1), so comparing it again proves
     nothing.
- **Remains:** entries forged before the freeze and accepted by a client that had not yet installed the advisory, and
  any history a writer had accepted before the freeze (`bind` authenticates what its writer had accepted, AB-3). The
  re-confirmation in step 2 and head confirmation (05 §3.1) expose them; the resulting fork is resolved as in 03
  FR-5, where after the freeze only a recovery authority of generation `g+1` may sign `resolve-fork`.
- **Formal model:** M19 (`spec/formal/m19-crypto-recovery.pv`) proves, with every generation-`g` signing key in the
  attacker's hands, that past confidentiality holds, that a frozen client accepts and delivers envelopes only for key
  holders confirmed as above, that a fresh client with a post-freeze code set trusts only the genuine history up to
  `at` and the genuine AK, and that peers exchange a `g+1` TK only with the genuine current identities after
  comparing identity numbers. Without the freeze, without PK-4 in step 3, without `at` in `bind`, when the fresh
  client follows entries after the record, and when peers compare the genesis safety number or nothing, it finds the
  attacks; codes from before the freeze are the stated limit of step 4.

### W-H SHA-256 collisions practical

- **Exploits:** someone who can choose both colliding inputs. Signed and hashed structures are written by clients;
  the server chooses only what it stores. Risk: two log entries or bundles with the same hash (split view), a signer
  tricked into signing one of two colliding messages, two Merkle trees with one root.
- **Effect:** integrity weakened, confidentiality not (HKDF and HMAC do not rely on collision resistance).
- **Recovery:** `g+1` with another hash (§4). The `set-generation` that switches carries `history` (CM-13); every
  device recomputes it and compares; a mismatch is a fork (03 §3). `AccountRef` keeps its value (02 ID-1); its trust
  comes from the confirmed log. The transparency tree starts anew under a new origin (20).
- **Remains:** collisions prepared before the switch and already accepted; head confirmation detects them as forks.

### W-H3 SHAKE or SHA-3 broken

- **Scope:** only the update channel after its switch (16 §10): the SLH-DSA half and the `sha3-256` of targets.
- **Effect:** the SLH-DSA half can be forged; the Ed25519 half holds until W-Q, and `sha256` still binds the binary.
  Together with W-Q the channel falls as before the switch.
- **Response:** a release with another hash-based scheme as a new key type, by a root ceremony (16 §8).
- **Remains:** nothing, if the switch completes before W-Q.

### W-HP SHA-256 preimages

- **Effect:** everything: kids, entry chains, signatures (they sign a hash), HKDF and HMAC. Treat as W-K, W-S and W-A
  together.
- **Recovery:** trust cannot be carried over. The user creates a new account of the new generation, imports the items
  (11), re-pairs every device, re-confirms every peer and changes every secret in the vault; the old account is
  deleted.
- **Remains:** past confidentiality and integrity towards holders.

### W-A ChaCha20 or Poly1305 broken

- **Exploits:** holders.
- **Effect:** confidentiality of every CAEAD object (items, wraps, client state) **and** of every envelope, because
  HPKE seals with ChaCha20-Poly1305 too. The identity seeds are wraps, so **integrity** is lost as in W-K, including
  emergency access. A forgery-only break of Poly1305 is caught by the CAEAD commitment and by the signatures.
- **Recovery and remains:** as W-K, with a `g+1` AEAD in CAEAD and HPKE.

### W-P HKDF or HMAC broken

- **Effect:** every key derivation, the CAEAD commitment, `bind`, pairing MACs, and `hmac-secret` inside the
  authenticators (fixed by FIDO, W-F).
- **Recovery and remains:** as W-HP; passkeys and security keys are removed as authorities for good unless FIDO
  defines a replacement.

### W-W Browser pages: AES-256-GCM or PBKDF2

- **Effect:** AES-GCM: share contents and request forms readable by holders of the blob. PBKDF2: a share password is
  guessed faster; the link key in the fragment still protects the content (08 §3), so this matters only where the
  link leaked as well.
- **Recovery:** a page release with a new CAEAD-GCM generation and new PBKDF2 parameters (a new link `mode`); owners
  revoke open links.
- **Remains:** contents of links whose blobs a holder kept.

### W-R Broken randomness

- **Exploits:** anyone who learns the weakness; against stored data, holders.
- **Effect:** everything an affected build or platform generated during a window is predictable: device and identity
  seeds, AK, TK, IK, the KEM randomness of envelopes (they open, with the AK and TK inside), CAEAD nonces (a repeated
  nonce under one key and context repeats `Ke` and breaks that object), **recovery codes and the emergency secret**
  (a predictable code is an account takeover).
- **Recovery:** the advisory names the releases and platforms. Clients find what they created with an affected
  release (this needs a local record of the release that created each key and code, OI-283) and replace it: a new
  device authority (remove and add), a new recovery-code set, a new emergency setup, AK rotation, TK rotation of the
  vaults they administer, re-encryption of affected items. Same generation; no `rekey-authority`.
- **Remains:** confidentiality of objects written in the window towards holders.

### W-I Implementation bug

- **Examples:** a verifier that accepts an invalid signature or malformed CBOR, a side channel in a library.
- **Recovery:** a security release. The fixed client re-validates its stored logs on start; an entry that now fails
  stops the log as any invalid entry (fail closed) and is resolved as a fork or by re-anchoring. A side channel that
  leaked keys is W-C for the affected holders.
- **Remains:** depends on the bug; the advisory states it.

### W-F Authenticator flaw

- **Examples:** firmware that makes `hmac-secret` outputs predictable, cloneable keys, a leaked vendor attestation
  key.
- **Effect:** a passkey authority signs `add-authority` like any authority, so whoever can reproduce its PRF output
  **takes over the account**, as with a stolen recovery code. Affected are the models the advisory names, identified
  by AAGUID (SK-4a), and the security-key unlocks of devices.
- **Recovery:** the release lists the affected AAGUIDs; clients warn, the user removes those authorities (rotation)
  and moves the device unlock to another key or the key store. FIDO algorithms cannot be migrated by the project
  (CM-16).
- **Update channel (16 §10):** a predictable `hmac-secret` together with W-Q gives the SLH-DSA keys of every role
  on every YubiKey of that model at once. `pq-enroll` measures the output (PQ-1a); a second model for one of the
  three keys limits it.
- **Remains:** AK epochs the affected authorities held.

### W-RP The RP ID domain is lost

- **Cause:** the domain of the RP ID (02 §13) expires, is transferred or its DNS is taken over.
- **Effect:** a page on that domain gets WebAuthn assertions, and with them PRF outputs, for every passkey of every
  account with that RP ID: **account takeover** through phishing. The RP ID of an account cannot change (RI-2).
- **Recovery:** the project or operator warns; users remove every passkey authority of that RP ID and rely on devices,
  security keys of another RP ID and recovery codes. Operators keep the domain under the same care as release keys.
- **Remains:** nothing for accounts that removed their passkeys before a phishing attempt succeeded.

### W-D Platform key store broken

- **Effect:** `KEK_dev` of affected devices: the device authority seed and AK cache, like a stolen unlocked device.
- **Recovery:** remove the affected device authorities, rotate, re-pair the devices; where possible protect them with
  a security key (07 KS).
- **Remains:** AK epochs those devices held.

### W-U Update channel compromised or malicious release

- **Causes:** stolen release or TUF keys (16 §8); W-Q or W-S against their algorithms; a release that is validly
  signed but malicious (a compromised dependency, CI or maintainer).
- **Effect:** a malicious release runs with the user's full access on every client that installs it: it reads
  everything the client can open, the whole history included, and signs as every authority on that client. No format
  cryptography protects against the program itself.
- **Recovery:** stolen keys: root rotation (16 §8). Broken algorithms: clients cannot verify any further update;
  users reinstall from a source they verify out of band (published hashes, a new shipped root). A malicious signed
  release: a fixed release, and every client that ran it is W-C for all its authorities (remove, rotate, change the
  vault's secrets). Hybrid release signatures with a hash-based component (16 §10) keep the channel standing through
  W-Q and W-S; reproducible builds and a release threshold above one (16 PQ-4, OI-163) reduce the malicious-release
  risk and, after W-Q, the risk of keys harvested on the release machine (16 §10.7).
- **Remains:** whatever a malicious release did before detection.

### W-B Server data lost or rolled back

- **Cause:** a lost database or a restore from an older backup.
- **Effect:** no secret leaks. Clients see an older head than their HWM and stop with `logs.ErrRollback` (03 FR-2);
  witnesses of the transparency log see an inconsistent tree.
- **Recovery:** the operator restores the newest backup and announces it (with the time of the backup). Clients that
  hold newer validated log entries upload them again (their signatures still verify) by the re-upload below, until
  the server's logs reach every client's HWM. Entries no client holds any more are lost; the clients that wrote them
  see a fork and resolve it (03 FR-5). Implemented for log entries (`sync.Engine.Reupload`, `symbolon reupload`);
  heads, blobs and envelopes are not re-uploaded (RU-6, OI-300).
- **Remains:** changes that only the server held (items written by a device that was then lost), and the objects of
  RU-6 written after the backup.

#### Re-upload (RU)

A rollback is also what an attack looks like (03 FR-2), so the re-upload neither hides it nor trusts the server's
claim of a restore: it hands the server only what the server held before and leaves every decision to the ordinary,
fully validated sync afterwards.

- RU-1 (source): a client re-uploads only entries it validated and the server acknowledged or served before: the
  own account log from its CS-13 copy (07, replayed from genesis by `ClientState.AccountCopy`, acknowledged entries
  only) and each org and vault log from its CS-16 copy (its last entries up to the mark). The logs of pinned
  accounts are never uploaded: they belong to those accounts. The server learns nothing it did not hold.
- RU-2 (prefix only): per log the client fetches the served log from the entry its copy starts after (the copy
  names it by `prev`; from genesis for a copy that starts there) and compares entry hashes position by position up
  to the copy's end. It uploads only when the served log holds that entry with the hash the copy names and every
  served entry equals the copy's entry at its seq, and the served log ends before the copy does. A served entry that
  differs is a fork (`sync.ErrFork`): nothing is uploaded and the log stays stopped (03 FR-4). A served log that ends
  before the entry the copy starts after cannot be reconnected (`sync.ErrGap`; a device with a longer copy, or the
  account's device with the CS-13 copy, can). A served log that reaches the copy's end needs nothing.
- RU-3 (normal append): the missing entries are appended in order through the normal append (`AppendLog`) with the
  seq, `prev` and hash of the copy; the server accepts only what continues its chain (03 §1, one entry per position),
  and a refusal stops that log (the others continue). Server-side effects are those of an ordinary append: the
  transport registers the authorities of re-uploaded `add-authority` entries (05 PR-5); the authorities that a
  re-uploaded entry removes are staged for the server-side revocation before the upload (05 RV-5), because the
  restored server still lets them sign in. Org and vault logs need the append right the restored server grants
  (admin, its access mirror of that time). With 04 SY-10 the server refuses a
  vault-log entry that names a head it lost: the re-upload of that log then stops before the first such entry
  (`sync.ErrHeadsLost`, checked before the append) and says so. There is no operator switch to relax this (OI-336); an admin goes on with `resolve-fork` (03 VL-10).
- RU-4 (the client decides): the re-upload moves no high-water mark, copy or pin. Afterwards the client syncs as
  always (LV, AL, VL, OL, FR-2): a server that took the upload but keeps serving the old state is still a rollback,
  one that serves something else is a fork, and a mark never moves backwards. A malicious server gains nothing from
  a re-upload it provokes by a pretended loss: it receives entries it held, and the client stays stopped until the
  served logs again reach its marks.
- RU-5 (started by the user): the client never re-uploads on its own when it meets a rollback. The user starts it
  (`symbolon reupload`) after the operator announced the restore; until then the rollback stays an alarm (G9). The
  rollback message names the command.
- RU-6 (limits): not re-uploaded are head records, item blobs, envelopes and wraps (AK envelopes of a rotation,
  identity and keyring wraps, TK envelopes of grants and rotations), the server's access mirror, WebAuthn
  credentials and machine registrations. No client keeps them: a client holds only its newest head per vault (07 §2
  `heads`; the apps' CS-18 copy also its blobs), and an envelope is sealed once and kept only until its follow-up is
  done (07 §2 `outbox`). So a vault whose head chain a client accepted beyond the restored server stays a rollback
  (`sync.ErrRollback`) for that client; a rotation after the backup is re-uploaded but its envelopes are missing
  (other devices cannot adopt it, `logs.ErrEnvelope`); a device paired after the backup can sign in again only once
  a device the backup knew has re-uploaded its `add-authority`; a passkey registered after the backup signs in again
  only after it is registered anew. A vault whose log ends below the clients' marks can be used again after a
  `resolve-fork` of an admin that follows the rollback directly (03 VL-10, `abandoned.seq = seq`); only a client that
  accepted a lost head but no lost log entry stays stopped, because head chains have no resolution (03 FR-10). With
  barriers (04 HD-11) this is also the way on when the head that an entry names is lost. Open (OI-283): a re-upload of
  heads, blobs and envelopes needs a client-side journal of its own writes since the last backup the operator confirmed.
- RU-7 (transparency): the restored tree is a rollback for clients and witnesses (20 TL-3, TL-7); re-uploaded
  account-log entries become new leaves. The user acknowledges the alarm (`symbolon transparency accept`) only after
  the operator's announcement; witnesses start a new state (docs/betrieb.md). From the switch of 20 §9 (C2SP
  checkpoints; specified, not implemented) witnesses never set an origin back: the server's signer stops at its lock
  (20 LK-3a, LK-3b), the operator starts a new tree generation (a new origin and log key), and users confirm it with
  the continuity check of 20 CL-1 instead of `accept`. Point-in-time recovery of the database avoids this (OI-300).

### W-X The project ends

- **Effect:** no more releases and no more advisories (CM-2); the next worst case meets clients that cannot react.
- **Recovery:** the code and the specification are open: a maintained fork, or an export of every vault (11) into
  another manager. Self-hosted servers keep working.
- **Remains:** nothing, if users move before the next worst case.

### W-C Key holder compromised

Covered by the existing mechanisms: `remove-authority` and rotation (03 AL-4…AL-6, 05 §6), used recovery codes
(RC-K4), emergency revocation (12). Listed here because most other cases end in it.

### W-L Every authority lost

No device, no code, no passkey, no emergency trustees: the account cannot be opened, by design (no server-side
recovery, 00). Emergency access (12) is the only remedy, and only if it was set up before.

## 4. Moving an account to generation `g+1`

A generation ships in two steps: first a release that reads and writes `g+1` (and still `g`), then the switch per
account. Before a real generation exists, a test generation (§6) exercises the steps.

- CM-6 (order per account): the first device that runs the release and is confirmed (UC-2) proposes the switch; the
  user starts it (in an emergency it starts after the next unlock):
  1. **rekey:** each device, passkey and security-key authority gets a `g+1` bundle with `rekey-authority` (03
     AL-15): devices do their own; a PRF passkey or security key needs one assertion with two PRF salts (old and
     `g+1`, GN-7). A recovery-code set needs its codes, which no device keeps, so the client prints a new `g+1` set
     and removes the old one only after the user confirmed the new sheet (CD-1…CD-4). The emergency setup is replaced
     by a new one of `g+1` (12); machines and agents are granted anew by their owner (05 §10, 23);
  2. **rotate:** one rotation (05 §6) with a `g+1` identity and AK, envelopes of `g+1` to every authority;
  3. **switch:** `set-generation` (03 AL-16) once every active authority and the identity are of `g+1`; with a hash
     change it carries `history` (CM-13);
  4. **vaults:** every vault the account administers rotates its TK in `g+1` (CM-10).
- CM-7 (stragglers): an authority that is not rekeyed blocks step 3. In a planned switch the UI keeps reminding and
  the user may remove it. In an emergency the advisory sets a deadline, counted in the client's own unlocks, after
  which the client removes it in the rotation; it never removes the last recovery-code set before a new one is
  confirmed (W-L).
- CM-8 (nothing new): a planned switch needs no re-pairing and no new passkey registration; ids, names,
  confirmations and earlier AK envelopes stay (AL-15).
- CM-9 (lock): a later release stops writing `g` once the deployment's accounts have switched. Reading `g` stays as
  long as objects of `g` exist that a client needs (old revisions, history).
- CM-10 (vaults and orgs): an admin delivers a `g+1` TK only to members whose current identity is `g+1`; in W-S only
  after comparing the member's identity number (CM-18). In a planned switch members still on `g` receive it through a
  `g` envelope during a window the advisory states; in an emergency they are left out of the rotation and re-granted
  after their own switch. An org policy MAY require a minimum generation of members (13 PO, like `device_storage`).
- CM-11 (reading old objects): an object keeps its generation; a client reads it as long as it implements that
  generation (GN-4). After `set-generation`, new objects of a lower generation are refused (AL-16).
- CM-12 (re-encryption): lazy by default (an item moves to `g+1` at its next write). Eager re-encryption of every
  current item is offered to the user and recommended in W-K and W-A; deleting old revisions from the server is
  offered too. Neither helps against holders that kept the old blobs (CM-3).
- CM-13 (re-hash, W-H only): `history = H_{g+1}(LABEL_{g+1}("history") ‖ the H_{g+1} entry hashes of seq 0 … n)` over
  the account log up to the entry before `set-generation`. A client computes it over the entries it holds (07 CS-13);
  entries it does not hold any more it takes from the server and checks against its own stored chain of generation
  `g` up to its HWM, which needs only second-preimage resistance, not broken by W-H. A mismatch is `logs.ErrFork`.
  Without a change of hash `history` is absent.
- CM-18 (identity number): a safety number (01 §11) computed over the two accounts' current identity kids instead of
  their genesis kids. It changes with every rotation, so it is compared only when a worst case asks for it (W-S step
  5, CM-10); the regular safety number stays the genesis one (G4).

## 5. Freeze rules on an advisory

- CM-14 (anchor): freezes are anchored at the client's own HWM per log at the moment it installs the advisory
  release, never at a wall-clock date: the server controls neither, and clocks are informational (EN-5).
- CM-15 (by case):
  - W-K and W-A: no new envelopes of `g`; no trust in signatures of `g` identities and `g` emergency authorities
    beyond the HWM; the emergency authority is removed at once.
  - W-S: as in W-S "Client on the advisory": nothing beyond the HWM that adds, rekeys or rotates a key holder without
    the user's confirmation, the client's own check of the record (PK-4 and `bind`) or a signature of a `g+1` bundle
    confirmed in one of these ways; no envelopes to bundles confirmed neither way; `resolve-fork` only by a `g+1`
    recovery authority.
  - W-H: no new entries hashed with `g`; the switch carries `history`.
  - Planned cases: no freeze.
- CM-16 (FIDO): `hmac-secret` and the WebAuthn algorithms are fixed by FIDO and the authenticator firmware. If they
  break, the affected authorities are removed (W-F), not migrated.

## 6. Test generation

- CM-17: a test-only generation (build tag, never in a release) uses different labels and different lengths (for
  example ML-DSA-87 and ML-KEM-1024) so that every dispatch on `g`, every length check and every step of §4 runs in
  CI before a real generation is needed. Until it exists, the tags of 01 §1.1 are tested only for the rejection of
  unknown values.

  **Implemented (2026-12-21) for the underpinning, not for §4.** The tag `symbolon_testgen` adds generation 254 to
  `core/crypto` (`GenerationTest`): ML-DSA-87 (context `symbolon/testgen-254`), HPKE with ML-KEM-1024 + P-384 and
  AES-256-GCM, a 176-byte authority seed (Ed25519 32 ‖ ML-DSA 32 ‖ ML-KEM 64 ‖ P-384 48) and the label prefix
  `symbolon/testgen-254/` for every label of 01 §1.2 (GN-7). SHA-256, HKDF and XChaCha20 in CAEAD stay; a change of
  hash (CM-13) is not exercised, and CAEAD-GCM (pages, 01 §5) stays generation 1. Every primitive dispatches on the
  generation through one table (`suiteOf`): a release has one entry, a test build two. Under the tag the tests of
  `core/crypto`, `core/account`, `core/sync`, `core/emergency`, `core/access`, the attack harness and the server's
  end-to-end tests (real API and Postgres) create their accounts in the test generation (`account.Options.Generation`);
  `core/account` adds accounts that mix both generations (`make test-testgen`, `make test-testgen-server`, CI).
  Generation 1 output is unchanged byte for byte (test vectors).

  Release guard: `scripts/build-release.sh` refuses build tags and refuses a binary that contains the label prefix
  (`TestGenerationMarker`); the tags `symbolon_testgen` and `production` (the desktop release build) do not compile
  together; `scripts/testgen-guard.sh` checks all three in CI.

  **Found and fixed** (places that hard-wired generation 1): the bundle and hybrid signature bounds before decoding
  (`MaxBundleSize`, `MaxSignatureSize` 4096 → 8192), the emergency request bound (12, `MaxRequestSize`), the API
  contract (bundles, hybrid signatures and emergency requests, CM-20) and the schema (migration 00029); the authority
  seed length (restoring keys from a wrap, CM-19); the derivations of passkey, recovery and emergency authorities and
  `K_bind` (now per generation of the authority's record); the PRF input (`account.PRFInputOf`); the generation of
  new devices, identities, passkeys, recovery and emergency authorities (CM-19).

  **Decided not to build now:** the procedures of §4 and §5 (CM-6…CM-16: `rekey-authority`, `set-generation`, the
  switch, freezes). They need a kid history per authority (`ActiveAt`, AL-10 and FR-5 judge an entry by the
  authority's kid at its position, not the current one), AK delivery to a rekeyed bundle, the generation of a
  `Draft` and of log entries (`G` is 1 everywhere), the write generation of CAEAD after the switch, the PRF salt of
  the new generation in every passkey flow of the CLI and the desktop app, machines and agents in generation `g+1`
  and a format version for the two entry types. That is the work of the release that introduces generation 2
  (OI-283 (3)); the test generation is the ground it is tested on.
- CM-19 (generation of new key holders): a new device, identity, passkey, security-key, recovery or emergency
  authority of an account is of the generation of the account's current identity (`Device.Generation`). Before
  `set-generation` exists, the generation is chosen once, when the account is created (`Options.Generation`, 0 for
  the newest the release writes) and a joining device takes it from the log. A derived authority (passkey, code,
  emergency) is re-derived in the generation of its record's bundle, so an account that holds both generations
  (after a future rekey) opens with either. A wrap of an authority seed (the device's own, the identity blob, the
  sealed state) carries the seed's generation in its `g` byte (01 §2.6), so a client rebuilds the keys before it has
  any log (sign-in, restore).
- CM-20 (size bounds): bounds that apply before decoding leave room for every generation a release reads: 8192 bytes
  for a key bundle, a hybrid signature and an emergency request, in the client, the API contract and the schema.
  Generation 1 needs at most about 3.4 KiB per bundle or signature, the test generation about 4.7 KiB. A new
  generation that exceeds them raises them in the release that reads it, together with the API and a migration.

## 7. Relation to other parts

- 00 G5 (no downgrade) and R6 are unchanged; a generation is the unit of migration.
- 01 §1.1 (generations, GN-1…GN-7), 02 §3.4 (`bind` with `at`), 02 ID-1 (permanent identity) and 03 §4.4 (reserved
  types) are the format hooks.
- 03 EV-4 and AL-7 (`min_version`) version structures, not algorithms; `set-generation` is separate (AL-16).
- 05 §6 (rotation) carries every key change.
- 16 (updates) carries advisories; its classical signatures are the main gap (W-Q, W-S, W-U).
- Formal model M19 covers the W-S recovery (freeze, steps 2–5, CM-10, CM-18); `resolve-fork` after the freeze is not
  part of it.
- Open: OI-283.
