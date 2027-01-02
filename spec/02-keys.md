# 02 Keys

Draft 1. The account is a **sigchain of authorities** (review C1): every device, every PRF passkey, every recovery
code and the emergency secret of k-of-n trustees (phase 3, 12) is an authority with its own key bundle. There is no single long-lived key that controls the account.

## 1. Hierarchy

```
authority (device | PRF passkey | recovery code | emergency)  each: Bundle (01 §7), listed in the account log (03 §4)
   │  SC envelope, ctx op "ak" (§10)
   ▼
AK_e  account key, 32 B random, epoch e = account epoch
   ├─ Wrap("identity") ─► identity seed of epoch e   → identity Bundle_e: signs log entries, items, heads; receives grants
   ├─ Wrap("tk")       ─► TK of vaults the account created or administers (keyring, §9)
   ├─ Wrap("ak-prev")  ◄─ AK_{e+1} wraps AK_e (history chain, §5)
   └─ CAEAD            ─► authority and credential names (03 §4)
TK  vault key, 32 B, per vault and epoch ── to other principals by SC (ctx op "tk", from the granting admin's identity)
IK  item key, 32 B, fresh per item revision ── Wrap("ik") under TK
item revision ── CAEAD("item") under IK;  attachment key K_att ── Wrap("att") under IK
```

- R12: nothing a user encrypts for their own later use relies on public-key encryption. Own data and own keys are
  protected symmetrically under AK. AK itself travels between the account's own authorities as SC envelopes; these are
  signed by an authority listed in the log and are therefore not forgeable (the R12 concern).
- Passkeys **without** PRF are not authorities. They authenticate to the server only (§3.5).

## 2. Identifiers

| Object | Identifier |
|---|---|
| Account, organisation, vault, item, attachment, authority, machine, group, recovery-code set, share, request, quorum proposal | `id` = random 16 bytes |
| Key bundle (authority, identity, machine) | `kid` = H(LABEL("kid") ‖ CBOR(Bundle)), 32 bytes (A6) |
| Account towards other users | `AccountRef = { account: id, genesis: kid }`, `genesis` = kid of the identity bundle in the account's genesis entry (**genesis kid**) |
| Organisation towards members | `OrgRef = { org: id, genesis: hash }`, `genesis` = entry hash of the org genesis entry |
| Symmetric key | its owner and epoch (`AK`: account + epoch; `TK`: vault + epoch); `IK`: random 16-byte `ik_kid` per revision |
| Log position | `LogRef = { seq: uint, hash: hash }` (entry hash at `seq`, 03 §1) |

Identifiers are never derived from secret keys.

- ID-1 (permanent account identity): `account` and the genesis entry of the account log never change for the life of
  the account, and with them `AccountRef` and the account fingerprint (01 §11). No rotation, recovery, fork
  resolution or change of generation (28) of this account creates a new genesis or a new `AccountRef`; later identity
  epochs, also of a later generation, are reached through the log from that genesis. (Where 28 recommends a new
  account, W-HP, that is another account.) Peers keep their confirmation (G4) across all of
  these; a changed `AccountRef` is always another account. The genesis kid stays the name of the account even if its
  hash (generation 1) is later weakened (28 W-H): the name is then authenticated by the confirmed log, not by the hash
  alone.

## 3. Authorities

```
AuthorityRecord = {
  id:      id,
  kind:    "device" | "passkey" | "recovery" | "emergency",
  bundle:  Bundle,
  name:    bytes,                       # CAEAD(AK_e, "authority-name", {account, authority: id, epoch: e}, NFC UTF-8 name)
  ?bind:   bytes(32),                   # §3.4; REQUIRED for passkey, recovery and emergency, absent for device
  ?credential_id: bytes,                # passkey only, 1…1023 bytes (WebAuthn credential id)
  ?synced: bool,                        # passkey only: WebAuthn backup-eligible flag at registration
  ?storage: "hardware" | "software",    # device only (§6)
  ?set:    id, ?index: uint,            # recovery only: code set and position 0…7
  ?emergency: { threshold: uint, wait: uint, trustees: [AccountRef] }   # emergency only (12 §2, EA-2)
}
```

`e` in `name` is the account epoch in force when the record was added. Names under older AK epochs are read through
the AK history chain (§5). Exactly the optional keys of the record's kind are present (AU-1).

### 3.1 Kinds and where the private keys live

| Kind | Seed | Private keys at rest | Can sign `rotate` |
|---|---|---|---|
| device | `random(176)` | `Wrap(KEK_dev, "authority", …)` on the device only (§6, §11) | yes |
| passkey | A9 from the PRF output (§3.2) | nowhere; re-derived at each use | no |
| recovery | A9 from the 17-byte code secret (§3.3) | nowhere; on paper | no |
| emergency | A9 from the 32-byte emergency secret `S` (12 EA-3) | nowhere; `S` exists only as Shamir shares held by trustees | no |

A `rotate` entry needs a signer that keeps `AK'` in local state, so it MUST be signed by a device authority (03 §4).

### 3.2 Passkeys with PRF

The authority id is chosen before the WebAuthn registration. Registration and every use evaluate the PRF extension:

```
prf_input = LABEL("prf") ‖ account ‖ authority_id                    # 15 + 16 + 16 = 47 bytes
prf_out   = WebAuthn PRF(credential, eval.first = prf_input)         # 32 bytes
seed      = HKDF(ikm = prf_out, salt = authority_id, info = LABEL("authority-seed"), L = 176)    # A9
```

- PK-1: WebAuthn clients pass `prf_input` per credential (`evalByCredential`), after fetching the account's passkey
  authorities (credential id → authority id) from the server.
- PK-2: CTAP2 clients that talk to a security key directly (CLI, desktop app on Linux; 05 §2.1) MUST use the
  `hmac-secret` salt `SHA-256("WebAuthn PRF" ‖ 0x00 ‖ prf_input)`, so that the output equals the WebAuthn PRF output
  of the same credential on every platform. They evaluate it with user verification (05 SK-5).
- PK-3: if the authenticator returns no PRF output at registration (some platforms evaluate PRF only on `get`), the
  client performs one assertion immediately after registration. Without PRF output the credential is registered as a
  login-only credential (§3.5).
- PK-4: the derived bundle MUST have the kid recorded for this authority in the account log; otherwise the client stops
  (wrong credential or substituted metadata) without using the keys.
- RP ID: the account's RP ID (§13): the project RP ID `symbolon.space` (review H5) or a per-deployment one, pinned
  per account in the client state (RI-2).

### 3.3 Recovery codes

- RC-K1: a set has 8 codes (A10, 01 §10). Each code is an authority: `seed = HKDF(ikm = b, salt = authority_id,
  info = LABEL("authority-seed"), L = 176)` with `b` the 17-byte code secret.
- RC-K2: the printed sheet contains the 8 codes, the server origin, the account handle, the **account fingerprint**
  (fingerprint of the genesis kid, 01 §11) and the account's RP ID (§13 RI-3). It never contains authority ids; the
  client tries every recovery authority of the account (at most 16 key derivations for two overlapping sets).
- RC-K3: 130 bits need no slow KDF. The server MAY hand the account log and envelopes to an unauthenticated client
  after rate limiting (05 §4).
- RC-K4: using a code is a compromise event: the client removes that authority and rotates (03 §4, 05 §4).

### 3.4 Authority binding (fresh-client protection)

A client that has no state (new device after loss) learns the account log from the server. The server could build a
fake account whose log copies a genuine passkey or recovery bundle (public) and encrypt a server-chosen AK to it.
The binding tag proves that whoever knows the authority secret created the record **for this account, this genesis
and this history**:

```
K_bind = HKDF(ikm = secret, salt = authority_id, info = LABEL("authority-bind"), L = 32)    # secret: prf_out or code b
bind   = MAC(K_bind, "authority-bind", { account, genesis: genesis_entry_hash, authority: authority_id, kind,
                                         at: LogRef })
```

`at` is the `LogRef` of the entry that the entry carrying the record extends: `{seq: seq − 1, hash: prev}` of that
`add-authority` (03 §4). Because `prev` chains back to genesis by hash, `bind` authenticates the whole history up to
the record's addition with a MAC under the authority secret, without relying on any signature (28 W-S). It
authenticates the history **the writer had accepted** when it wrote the record, nothing more. A writer computes
`bind` only over a head it has validated; one that loses an append race redoes the operation as RB-3 (05) says: for a
passkey that is a new assertion, for an emergency authority new shares (their ctx names the entry).

`genesis_entry_hash` is the `entry_hash` (03 §1) of the account-log genesis entry, not only the genesis kid: every
authority that was ever active held AK0 and therefore the identity-0 key, so a removed authority could fabricate a new
genesis with the genuine kid (formal finding F2, `spec/formal/README.md`). The genesis entry exists before any
passkey or recovery record is added, so the hash is always available when the tag is created.

- AB-1: `bind` is REQUIRED in records of kind passkey, recovery and emergency and absent for devices.
- AB-2: a client that derives an authority from a secret MUST recompute `bind` over the account id, the genesis
  entry hash and the `at` of the entry that added the record (from the presented log) and stop on mismatch
  (`logs.ErrBinding`) before opening any envelope. Clients
  (including fresh ones) also enforce AL-2 (an authority kid never equals an identity kid).
- AB-3: the server cannot produce a valid `bind` for a different account, a different genesis entry or a different
  history up to the record without the secret. A fresh client is still exposed to what comes after the record: a
  consistent old state, or a fork after `at` signed by an authority that was active at the fork point and was removed
  later (e.g. a stolen device). Records written at account creation (the first recovery-code set) have an early `at`
  and authenticate little of a long history. Head
  confirmation (05 §3.1) closes this; full-loss recovery without any other device (CF-5) keeps it as a residual limit.

### 3.5 Passkeys without PRF (login-only credentials)

Recorded by `add-credential` (03 §4) with credential id and encrypted name, so that they are visible (G9). They give
no key material.

- LC-1 (OI-29): the server cannot check that a WebAuthn credential or an authority it stores appears in the account
  log: it does not parse log entries, and registering a credential or an authority (`RegisterAuthority`, 05 §17) is a
  claim by an authenticated session of the account, as is revoking one (`RevokeAuthority`, `RevokeCredential`, 05
  RV-5, RV-6). Server-side WebAuthn and authority sign-in are access control
  only (§13).
- LC-2: clients compare the credentials and authorities the server lists (the credential list of a WebAuthn login,
  PK-1; the sign-in options) with their validated account log, flag every one the log does not list as an
  authority of kind passkey or as a login-only credential (G9), and never use keys or credentials the log does not
  list (PK-4, AB-2). Signed-in devices ask for the whole list on every sync (`AuthService.ListAuthorities`:
  authorities with kind, kid and time of registration, WebAuthn credentials with the authority they were registered
  for) and compare it by 05 RV-8: this shows the owner what a stolen session registered (LC-1). The list is a server
  claim: a server that hides an entry gains nothing by it, since a client accepts nothing on the word of the server.

## 4. Identity

- ID-K1: identity epoch `e` has a bundle generated from `random(176)`. The seed is stored as
  `Wrap(AK_e, "identity", {account, epoch: e, identity: kid}, seed)` on the server.
- ID-K2: the identity bundle of epoch 0 is in the genesis entry; its kid is the **genesis kid**. Later epochs are
  introduced only by `rotate` entries and are co-signed by the new identity (03 §4).
- ID-K3: the current identity signs org-log and vault-log entries, item revisions and vault heads, and is the sender
  and recipient of grants (SC ctx `tk`). Other users resolve it through the account log, starting from the pinned
  genesis kid (§12). Authority bundles are not used towards other users.
- ID-K4: a superseded identity remains valid for objects that reference an account-log position at which it was
  current, subject to the anchor rule (03 §7).

## 5. Account key `AK`

- AK-1: `AK_0` is generated on the first device. AK never leaves a client unwrapped and is never sent to the server
  except inside SC envelopes and wraps defined here.
- AK-2: commitment `ak_commit_e = H(LABEL("ak-commit") ‖ account ‖ u64be(e) ‖ AK_e)`, recorded in `genesis` and
  `rotate`. Every recipient of AK checks it (prevents an authority from giving different AKs to different authorities).
- AK-3: AK reaches an authority as `SC(acting authority → authority, ctx {op: "ak", account, entry}, payload
  CBOR{ak})`, where `entry` is the `entry_hash` of the account-log entry that delivers it (`add-authority` or
  `rotate`; the genesis authority holds `AK_0` locally). Entries do not reference envelopes, so the binding goes one
  way only (formal finding F1, fix 2). The recipient checks that the entry is in its validated log, that it addresses
  this authority, that the envelope's sender is the authority that signed exactly that entry, and `ak_commit` of the
  epoch in force after that entry. Envelopes therefore cannot be mixed across histories.
- AK-4: on `rotate` to epoch `e+1` the acting device stores `Wrap(AK_{e+1}, "ak-prev", {account, epoch: e}, AK_e)` and
  references its hash. Holders of `AK_{e+1}` can walk back to every older epoch (old names, old keyring wraps, old
  identity seeds for old grants). A removed authority holds only epochs up to `e`. Walking back, each step takes the
  wrap whose hash the `rotate` of epoch `e+1` references and checks `ak_commit_e` of the recovered key (AK-2).
- AK-5: a device caches AK locally as `Wrap(KEK_dev, "ak", {account, authority, epoch}, AK_e)`. The cache never leaves
  the device. `epoch` is the epoch of the cached key, which lags the log's epoch after another device rotated until
  the device opened its envelope of that rotation (05 §6 step 7); a device writes only with the AK of the log's
  current epoch.
- AK-6: rotation happens on removal of any authority, on use of a recovery code, after fork resolution and on demand.
  It always rotates AK, the identity and the personal vault's TK together (03 §4).

## 6. Device authorities

- DV-1: the device generates `seed = random(176)`, builds its bundle and stores
  `Wrap(KEK_dev, "authority", {authority}, seed)` locally (review LOW "device key": the signing and KEM private keys
  are random; "hardware-bound" applies to `KEK_dev`).
- DV-2: `storage = "hardware"` when `KEK_dev` comes from Secure Enclave, StrongBox/Keystore with user authentication, a
  TPM that limits PIN guesses (07 KS-21, KS-22), or FIDO2 security keys that hold the platform secret alone (07 KS-14)
  and each passed the checks of 07 KS-14c (user verification enforced for `hmac-secret`, attestation checked locally);
  `"software"` when it comes from an OS keyring protected only by the login session, a file, or a security key that did
  not pass those checks. The UI shows software devices as weaker; an org policy MAY forbid them (phase 3).
- DV-3: unlocking requires user presence (biometrics, device PIN or OS login) at the key store. On the desktop
  app with security keys, an unlock after an idle lock within a login session may take a touch of the key alone
  (07 KS-16): a presence check that holds until the system's own screen lock, which ends it.
- DV-4 (never overstate): `storage` is recorded once, in the device's `add-authority` entry (or the genesis), and
  cannot change. A device MAY understate it (a `"software"` device that later holds its platform secret in hardware
  only stays `"software"`) and MUST NOT overstate it: a `"hardware"` device never adds a way to its platform secret
  that would not qualify for `"hardware"` itself (07 KS-14d). A device that wants to change its class is set up
  again as a new device.

## 7. Device and machine KEK

`KEK_dev = HKDF(ikm = platform_secret, salt = authority_id, info = LABEL("device-kek"), L = 32)`. `platform_secret`
(≥ 32 bytes) is produced by a platform module through a key-store operation that requires user presence, for example:
ECDH between a Secure Enclave P-256 key and a stored ephemeral public key (Apple), an HMAC with a StrongBox key bound to
user authentication (Android), unsealing a TPM object (Windows, Linux), or a random value in the OS keyring (software).
Machines use the same derivation with `salt = machine_id` and a TPM-sealed value or `systemd-creds` secret
(`KEK_machine`). The platform module is the only code outside `core/crypto` that touches key stores and is covered by
platform tests (07). The platform module hands `platform_secret` to `core/account` (`Options.Platform`), which
derives `KEK_dev` per authority id itself (`account.DeviceKEK`) once it has chosen the id (OI-35).

## 8. Machines

- MK-1: a machine generates `seed = random(176)` and its bundle; the seed is stored under `KEK_machine` as
  `Wrap(KEK_machine, "authority", CBOR{machine: id}, seed)` (§11). The label is the one of the device authority seed:
  the same purpose (the seed of the holder's own keys) under a KEK of its own (salt = the machine id, `device-kek`),
  and the AD names the holder kind (`machine`, not `authority`), so a wrap of one never opens as the other (documented
  2026-12-21, review note R1-6).
- MK-2: `symbolon machine init` prints the machine fingerprint (01 §11, 28 symbols). The approving admin compares it
  before the grant (05 §10). Grant bodies carry the full machine bundle (review M5).
- MK-3: machines are principals of vault logs only; in v1 they hold role `read` only.
- MK-4: a machine's bundle also signs its server sign-in (05 §17 SV-9). The admin registers it for the owner account
  (`RegisterMachine`) only after the fingerprint comparison (MK-2); the server cannot check this against a log.

## 9. Vault keys `TK`, item keys `IK`, attachment keys

- TK-1: `TK` is per vault and epoch, 32 bytes random. `tk_commit = H(LABEL("tk-commit") ‖ vault ‖ u64be(epoch) ‖ TK)`
  (review H4) is recorded in the vault-log `genesis` and every `rotate`. Every recipient of a TK checks it.
- TK-2: the creator of a vault, and every admin who creates an epoch, keeps TK in its **keyring**:
  `Wrap(AK_e, "tk", {account, ak_epoch: e, vault, epoch}, TK)`, stored on the server per account. This is the only way
  an account holds TKs of its personal vault (R12).
- TK-3: other principals receive TKs by SC from a vault admin's identity (ctx op `tk`, §10). The payload carries a
  contiguous range of epochs: `{first: uint, tks: [bytes(32)]}`; `tks[i]` is TK of epoch `first + i`; the last element
  is the epoch named in ctx. A `grant` normally carries all epochs from 0; a `rotate` carries only the new epoch.
- IK-1: every item revision has a fresh `IK` and a fresh random `ik_kid` (draft 1 change: per revision, not per item).
  A revision written after a rotation therefore never shares a key with anything a removed member held (G7).
- AT-K1: each attachment has a fresh `K_att` (review M6), wrapped as `Wrap(IK, "att", {vault, item, attachment}, K_att)`
  under the IK of every revision that references it; a later revision re-wraps it instead of re-encrypting the chunks
  (04 AT-4, OI-23). The wrap is bound to its revision through that revision's fresh IK.

## 10. SC contexts (v1)

| `op` | ctx map | Sender | Recipient | Payload | Referenced by |
|---|---|---|---|---|---|
| `ak` | `{op, account, entry: hash, ?pairing: id}` | the authority that signed `entry` | the authority addressed by `entry` | `{ak: bytes(32), ?handover: Handover}` (`handover` only with `pairing`, 07 §5) | names the `add-authority` or `rotate` entry (AK-3) |
| `confirm` | `{op, account, entry: hash}` (`entry` = the unconfirmed device's `add-authority`) | an active device authority chosen by the user | the unconfirmed device authority | `{head: LogRef, handover: Handover}` | head confirmation (05 §3.1, 07 §4) |
| `tk` | `{op, vault, epoch, principal: id}` | identity of a vault admin | identity of the account, or the machine bundle | `{first, tks}` (§9) | `grant`, `rotate` (03 §5) |

| `shamir-share` | `{op, account, authority: id, entry: hash, index: uint}` (`entry` = the emergency authority's add-authority) | the owner's identity at `entry` | the trustee's identity listed at position `index − 1` | `{share: bytes(32)}` | 12 EA-6, EA-8 |
| `agent-request` | `{op, account, agent: id, request: id}` | the agent's machine bundle (23 AG-1) | the account identity of the current epoch | `AgentRequest` (23 §3) | 23 AG-7, AG-9 |
| `agent-decision` | `{op, account, agent: id, request: id, request_hash: hash}` | the account identity of the current epoch | the agent bundle whose kid the agent record pins | `AgentDecision` (23 §4) | 23 AG-11, AG-12 |
| `agent-grant` | `{op, account, agent: id, request: id, broker: id}` | the account identity of the current epoch | the broker bundle whose kid the agent record pins | `Grant` (23 AG-18) | 23 AG-18, 22 BR-40 |
| `agent-token` | `{op, account, agent: id, request: id, broker: id}` | the broker's machine bundle | the agent bundle the grant names | `{v, value, expires}` (23 AG-19) | 22 BR-42, 23 AG-19 |
| `shamir-release` | `{op, account, authority: id, request: hash, index: uint}` (`request` = `request_hash`, 12 §4) | a listed trustee's identity | the requester's identity at the request's `ref` | `{share: bytes(32)}` | 12 EA-19, EA-24 |

Draft-0 contexts `grant-tk`, `pair`, `recovery-share` are removed.

## 11. Wrap and CAEAD associated data

| Label | Key | AD | Plaintext | Stored |
|---|---|---|---|---|
| `wrap/ak` | `KEK_dev` | `{account, authority, epoch}` | AK_e | device only |
| `wrap/authority` | `KEK_dev` | `{authority}` | device authority seed (176 B) | device only |
| `wrap/authority` | `KEK_machine` | `{machine}` | machine seed (176 B, MK-1) | machine only |
| `wrap/state-key` | `KEK_dev` or `KEK_machine` | `{holder: id}` (authority or machine id) | `K_state` (07) | device / machine only |
| `wrap/ak-prev` | AK_{e+1} | `{account, epoch: e}` | AK_e | server |
| `wrap/identity` | AK_e | `{account, epoch: e, identity: kid}` | identity seed (176 B) | server |
| `wrap/tk` | AK_e | `{account, ak_epoch: e, vault, epoch}` | TK | server (keyring) |
| `wrap/ik` | TK_epoch | `{vault, item, rev, epoch, ik_kid}` | IK | in the item blob |
| `wrap/att` | IK | `{vault, item, attachment}` | K_att | in the item plaintext (`AttachmentRef.key`) |
| `wrap/platform-secret` | `K_unlock` (07 KS-9) | `{authority, credential: H(credential_id)}` | `platform_secret` (32 B) | device only (desktop record) |
| `wrap/platform-secret-session` | `K_touch` (07 KS-16) | `{authority, credential: H(credential_id), session: id}` | `platform_secret` (32 B) | app memory only, never stored |
| `wrap/request-sk` | AK_e | `{account, ak_epoch: e, request}` | `CBOR{v: 1, sk: bytes(32), vault: id, terms: bytes, form: bytes}` (18 §5) | server (`RequestLinkService`) |
| `authority-name` | AK_e | `{account, authority, epoch: e}` | NFC name | account log |
| `credential-name` | AK_e | `{account, credential: H(credential_id), epoch: e}` | NFC name | account log |
| `item` | IK | the item `Header` (04 §1) | padded item plaintext | item blob |
| `attachment-chunk` | K_att | `{vault, item, attachment, index, last: bool}` | padded chunk | blob store |
| `agent-hint` | `K_hint` (23 AG-28) | `{account, agent}` | padded `AgentRequest` (23 AG-29) | server (`AgentService`), push pings |
| `client-state` | `K_state` | `{holder, file: text, counter}` | client state and local caches (07 §3) | device / machine only |
| `secrets-cache` | `K_state` | `{machine, vault, fetched, ttl}` | cache index (07 §6) | machine only |
| `state-gossip` | AK_e | `{account, authority, epoch: e, counter}` | high-water marks and heads (07 §7) | server (phase 1) |
| `pairing-name` | `K_p` | `{pairing}` | NFC name | pairing session |

## 12. Pins, safety numbers, CA

- PN-1: a client **pins** another account by its `AccountRef` (genesis kid). Pin state is `seen` (learned only while
  validating signatures or authors; kept for key-change detection, never counts for OL-4), `tofu` (accepted by the
  user as first seen through the server: an explicit contact, a grant, the owner of a joined org or of a vault the
  user accepted, 05 SH-11) or `verified`
  (safety number or QR compared, 01 §11). Pins live in client state (07) and, for durability,
  as items in the personal vault.
- PN-2: identity rotations of a pinned account are authenticated by its account log from the pinned genesis; they do
  not reset the pin. The UI notifies about them (G4) without asking for re-verification. A fork of a pinned
  account's log stops the pin (03 FR-2); only the user moves it to a branch that resolves the fork (03 FR-12, OI-189),
  never a sync.
- PN-3: a different genesis kid for an already pinned account id is a key change: sharing to that account stops and the
  UI shows a key-change warning (`crypto.ErrKeyChanged`).
- PN-4: organisations are pinned by `OrgRef`; the org owner's account and every admin whose signature authorises a
  membership are pinned before key material is sent to principals learned from that org log (review M2, 03 §6).
- PN-5 (phase 3): an org MAY configure a CA public key (`set-ca`). Members then need a CA certificate over their
  `AccountRef`; clients reject members without one.

## 13. RP ID (review H5, per-deployment RP IDs)

Every passkey of an account is scoped to the account's **RP ID**. The default is the project RP ID `symbolon.space`,
independent of the self-hosted server's domain (review H5). A deployment may use its own RP ID instead, e.g. a
dedicated subdomain `passkey.example.org` of the operator's domain (decision 2026-11-25). The RP ID is a property of
the account, not of the server: clients pin it and compare the server with it; they never adopt it from the server.

- RI-1 (format): an RP ID is a lowercase ASCII host name of at most 253 bytes with at least two dot-separated labels
  of 1…63 bytes from `a–z`, `0–9` and `-`, no label starting or ending with `-`; no scheme, port, path or trailing
  dot, and the last label is not all digits (no IP literal). Clients and the server refuse anything else
  (`core/rpid`). A public suffix (`co.uk`) is not detected here: authenticators refuse such an RP ID for every real
  origin. The public suffix list is used only for the passkeys of websites (29 PA-7).
- RI-2 (pinned per account): the user chooses the RP ID when the account is created (`symbolon init --rp-id`, default
  `symbolon.space`); it never changes for the account. Every holder pins it in its client state (07 §2 `rp_id`, absent
  for the default). Nothing a server sends sets or changes it. The account log does not carry it (no change of the
  account-log format).
- RI-3 (new devices): a device added by **pairing** takes the RP ID from the handover inside the pairing envelope
  (07 HO-5), which is authenticated end to end (SC and `mac_c`, 05 PR-2, model M1). A device that joins **without
  pairing** (security key, recovery code, emergency secret; 05 §2, §4, 12 EA-25) needs the RP ID before or without any
  authenticated account data: the user types it (`--rp-id`, default `symbolon.space`), and the recovery sheet carries
  it (RC-K2). Head confirmation by another device (05 §3.1) then replaces it with the confirming device's value
  (HO-5). A wrong value fails closed: the server's options name another RP ID (05 SK-1, refused) or the security key
  holds no credential for it; nothing is derived from it.
- RI-4 (display): clients show the RP ID where a passkey is registered or used and in the device status, so that the
  user sees which domain the passkey belongs to.
- RI-5 (server): the server is configured with one RP ID (`SYMBOLON_RP_ID`, default `symbolon.space`), checked
  against RI-1 at start (it refuses to start otherwise). It verifies registrations and assertions for
  `rpIdHash = SHA-256(RP ID)` with the stored credential public key and the allowed origins: `https://<RP ID>` by
  default (`SYMBOLON_WEBAUTHN_ORIGINS` overrides), plus the Android signing-certificate origins
  (`android:apk-key-hash:…`, `SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS`) of the app builds that may sign in: the official
  builds for `symbolon.space`, the operator's own build for an own RP ID. Its WebAuthn options name its RP ID; that is
  what a client compares with its pin. Server authentication is an access-control layer, not part of the
  confidentiality argument.
- RI-6 (the RP ID domain): the host of the RP ID serves only `/.well-known/assetlinks.json` and
  `/.well-known/apple-app-site-association` (associated domains / Digital Asset Links of the native apps that use it)
  and **no HTML**; DNSSEC and CAA are enabled. For `symbolon.space` this is an owner-controlled asset (OI-12). For an
  own RP ID it is the operator's: it MUST be a dedicated host name used for nothing else, never the bare registrable
  domain. A page on `www.example.org` or `cloud.example.org` may claim the parent `example.org` as its RP ID, but not a
  sibling such as `passkey.example.org`; a dedicated subdomain therefore keeps the operator's other web applications
  (and their XSS bugs) out of the account's credentials.
- RI-8 (check before pinning): before an account is created or joined without pairing, the server is asked for its
  configured RP ID (`AuthService.GetRelyingParty`: public, rate limited like every public call, no request fields,
  the response carries the RP ID and nothing else). The client compares it with the RP ID the user gave
  (`rpid.MatchServer`): a different valid value stops `symbolon init` and `recover` with both values before anything
  is created or a code is used; an invalid value stops without being shown. The value is a check only: the client
  never adopts it (RI-2), and a server that lies can only stop the user, which it can anyway. A paired device, whose
  RP ID arrives authenticated in the handover (RI-3), only reports a server configured for another RP ID.
- Native apps and the desktop app use the platform passkey APIs with the account's RP ID (associated domains / Digital
  Asset Links): an own RP ID needs an app build whose association files name it (Android: own package and signing
  certificate in `assetlinks.json`; iOS and macOS, not built yet: an own build with the associated domain). The CLI
  and the desktop app on Linux use FIDO2 security keys over CTAP2 (`hmac-secret`, PK-2, 05 §2.1) or pairing; there is
  no browser hand-off. Native CTAP2 clients send the client data with the origin `https://<RP ID>` (05 SK-1). The
  desktop app's security-key wraps (07 KS-9) use credentials of the account's RP ID and keep that RP ID in the
  record.
- Consequence (00, known limits): whoever controls the RP ID's domain could host a page that asks a user's
  authenticator for PRF outputs (and thus the passkey authority and the vault keys) if the user approves the passkey
  prompt there. With the default `symbolon.space` that is not the server operator (the H5 property). With an own RP ID
  under the operator's domain it is the operator: acceptable when the operator is the user (a private deployment) or is
  trusted with DNS and hosting of that domain, not against a malicious operator of a shared server. The rules of RI-6
  narrow the exposure to the operator itself.
