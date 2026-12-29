# 12 Emergency access (phase 3, AP 3.6)

Draft 1. Emergency access lets a group of **k of n trustees** (other Symbolon accounts the owner verified) take over
an account after a **waiting period** in which the owner can **veto**. It replaces the recovery delegates of draft 0
(review H3: a single trustee is key escrow) and closes OI-18. Model: M9 (`formal/m9-emergency-access.pv`).

Rules are numbered EA-1… . Formats use the conventions of 01 (deterministic CBOR, `LABEL`, `H`).

## 1. What the secret grants (decision)

The emergency secret `S` (32 random bytes) is the secret of an **emergency authority**: a new authority kind
`emergency` in the owner's account log (02 §3, 03 §4). Whoever reconstructs `S` holds the power of a recovery code
(05 §4): it opens the authority's AK envelope and can add a device to the account. Shamir's scheme splits `S`; no
other copy of `S` exists after the setup.

- EA-1 (scope): the emergency authority is the only object `S` unlocks. It is an authority like a recovery code, with
  two restrictions in the log rules: it signs **only** `add-authority` of a device (the **activation entry**, AL-14),
  and there is at most one active emergency authority per account (AL-13).
- Why an authority and not read access to selected vaults: both use cases need the personal vault, which has no
  grants (VL-2, R12: own data is held only through AK), and the second use case (re-establishing access for an owner
  who lost every device and code, "social recovery") needs an authority anyway. A read-only scope would need a
  second key hierarchy (wraps of every personal and selected TK to the emergency key) that every account and vault
  rotation must maintain, and it would still be equivalent to read access to the owner's whole personal data. The
  restriction AL-14 makes every use beyond reading leave a signed, notified entry (AL-11); reading needs a sign-in
  that the honest server allows only after the waiting period (EA-27) and records per fetch (05 §15.3). A narrower
  scope ("selected shared vaults, read only", an emergency principal in vault logs like a machine) is OI-81.

## 2. Parameters and setup (owner)

```
EmergencyParams = { threshold: uint, wait: uint, trustees: [AccountRef] }       # in the AuthorityRecord (02 §3)
AuthorityRecord (kind "emergency") = { id, kind: "emergency", bundle, name, bind, emergency: EmergencyParams }
```

- EA-2: `2 ≤ threshold ≤ len(trustees) ≤ 16`; `trustees` strictly ascending by account id, never the owner's own
  account; `wait` (seconds) in `[259 200, 7 776 000]` (3 to 90 days; clients default to 14 days). Trustee `i`
  (position `0…n−1` in the list) holds the share with index `x = i + 1`.
- EA-3: `S = random(32)`; the authority keys are `A9(S, id)` like a recovery code (`seed = HKDF(ikm = S, salt = id,
  info = LABEL("authority-seed"), L = 176)`, 02 §3.3) and the record carries `bind` (02 §3.4, AB-1) with kind
  `emergency`.
- EA-4: the owner's device appends `add-authority` with the record (any active authority other than an emergency
  authority may sign it, AL-13) and seals the AK envelope to the emergency bundle (AL-3). Rotations then seal every
  new AK to it like to any active authority (AL-6) until it is removed.
- EA-5 (trustees are verified): the owner's client sends shares only to accounts it has pinned **`verified`** (PN-1,
  safety number compared); it takes each trustee's `AccountRef` from the pin and the identity bundle from the
  trustee's validated account log (current identity).
- EA-6: Shamir split of `S` (§3) with threshold `k` into `n` shares; for each trustee
  `SC(owner identity → trustee identity, ctx, {share: bytes(32)})` with
  `ctx = {op: "shamir-share", account: owner, authority: id, entry: H(add-authority entry), index: x}`. The sender is
  the owner's identity in force at the add-authority entry (ID-K3: authorities are not used towards other users).
- EA-7: the owner's client registers the emergency authority with the server (`RegisterAuthority`, kind
  `emergency`) and uploads the setup (`CreateEmergencySetup`: authority id, threshold, wait, one share envelope per
  trustee account with its index), then wipes `S` and the shares. `S` is never stored, displayed or sent anywhere
  else.
  The setup has two steps, the log entry and the upload, and `S` is gone after the first. Before it appends the entry
  the client therefore keeps the sealed shares and the authority's AK envelopes in its own store (07 CS-2,
  "emergency-setup"; only what the server receives anyway) and empties that file once the server has stored the setup.
  While the file names the active authority, the client reports the emergency access as **not ready**, never as set up,
  and a repeated setup uploads the kept shares with the parameters of the entry. If the server answers that a setup is
  in force (EA-33), a request that names this authority shows that the upload had arrived; otherwise the client deletes
  the setup of this authority id and stores it again, and any other setup stays a conflict. Only the device that began
  the setup knows that it is unfinished.
- EA-8 (trustee side): a trustee's client accepts a share only from an owner it has pinned (`tofu` or `verified`;
  the UI recommends verifying). It validates the owner's account log from the pinned genesis and requires an
  **active** emergency authority with this id whose record lists the trustee's own `AccountRef` at the position
  `x − 1`; it opens the envelope with the identity whose kid the envelope names (current or superseded, ID-K4) and the
  exact ctx, sender = the owner's identity at the add-authority entry (SC-1…SC-6).

## 3. Shamir over GF(2⁸)

- EA-9: field GF(2⁸) with the AES polynomial `x⁸ + x⁴ + x³ + x + 1` (0x11b). Each byte `S[j]` is the constant term of
  its own random polynomial `f_j` of degree `k − 1` (coefficients from the CSPRNG); share `x` is the 32 bytes
  `f_j(x)`. Indices are `1…n`, `n ≤ 16`. Arithmetic is constant time (no table lookups indexed by secret bytes).
- EA-10: combination takes exactly `k` shares with distinct, non-zero indices and interpolates at 0 (Lagrange). Any
  `k − 1` shares are independent of `S` (information-theoretic). Shamir alone gives no integrity: EA-24 checks the
  result against the recorded kid. Vectors: `spec/test-vectors/shamir.json`.

## 4. Activation request

```
EmergencyRequest = { v: 1, account: id, authority: id, entry: hash, requester: AccountRef, ref: LogRef,
                     nonce: id, time: uint }
RequestWire      = { request: bytes (CBOR of EmergencyRequest), sig: bytes }
sig              = Sign(requester identity at ref, "emergency-request", EmergencyRequest)
request_hash     = H(LABEL("emergency-request-id") ‖ CBOR(EmergencyRequest))
```

- EA-11: a trustee requests activation by uploading a `RequestWire` (`CreateEmergencyRequest`). `account` is the
  owner, `authority` and `entry` name the emergency authority and its add-authority entry, `requester` is the
  trustee's own `AccountRef`, `ref` its own account-log position whose identity signs, `time` its clock
  (informational, EN-5).
- EA-12 (verification, every client): the request decodes strictly; `v = 1`; `account` and `authority` name an
  emergency authority that is active in the verifier's validated copy of the owner's log and was added by the entry
  with hash `entry`; `requester` is one of the record's trustees (account **and** genesis kid); the requester's
  account log, validated from that genesis kid, contains `ref` (SR-2) and the identity in force there verifies
  `sig`; that identity is **not superseded** in the verifier's copy (EA-30). Otherwise the request is ignored
  (owner's client: shown as "forged request", or as "superseded" for EA-30). So is one that the server lists under
  another requester than the one who signed it: clients show the listed one (EA-17).
- EA-30 (superseded requester identity; review of AP 3.6): a request is valid only while the identity in force at
  `ref` is the requester's **current** identity in the verifier's freshly synced copy of the requester's log (like
  AN-1 staleness for org and vault logs, but without an anchor: a request is never re-validated by a later object).
  A request signed by an identity the requester superseded is refused (`emergency.ErrSuperseded`): a stolen
  identity seed would otherwise stay usable after the trustee rotated, and the honest trustees would release their
  shares to the old identity. The requester's client keeps its **own** request after it rotated (it verifies it
  against its own log without this check), so that releases it already received still combine (EA-24); a trustee
  that rotated during the waiting period requests again. Residual (AN-1): a trustee whose copy of the requester's
  log the server keeps from the rotation (and that never saw it, FR-2) accepts the old request; M9 L3.
- EA-13: a request names one setup; a new setup (new authority id, new entry) needs a new request. Releases are
  bound to `request_hash` (EA-19), so they cannot be moved to another request.

## 5. Waiting period and approval (trustee clients)

The waiting period is enforced by the honest trustees' clients, each on its **own clock**. The server's clock, the
server's `created_at` and the request's `time` never shorten it.

- EA-14 (first sight): the first time a trustee's client validates a request (EA-12), it records
  `seen = own clock` with the `request_hash` in its client state (07 §2 `emergency`), persisted before anything is
  shown. A record is never moved to an earlier time and never reset by server data.
- EA-15 (period): a release is allowed only when `own clock ≥ seen + wait` (`wait` from the validated record).
- EA-31 (release window, limits; review of AP 3.6): a release is allowed only while `own clock < seen + wait +
  30 days` (`emergency.ReleaseWindow`; later `emergency.ErrExpired`): a trustee does not act on a stale request the
  owner may long have stopped watching; the requester requests again. The honest server lets a request expire at
  `created_at + wait + 30 days` (no longer listed, no release, no emergency sign-in, EA-27) and keeps at most **2
  open, not vetoed requests per requester and setup** (a second for a new request after a rotation, EA-30), so that
  one malicious trustee cannot lock the other trustees out.
  A malicious server can deny service anyway.
- EA-16 (veto check): immediately before releasing, the client syncs the owner's account log onto its copy
  (rollback and fork checks against the copy's high-water mark, FR-2) and requires the emergency authority to be
  still active at the head. A removal of the authority is the owner's **veto** (EA-21): the client never releases a
  share of that authority again and drops it.
- EA-17 (human approval): the user approves explicitly after the client showed the owner, the requester, the time of
  first sight, the end of the waiting period and the instruction to **contact the owner on another channel** (in
  person, by phone) before approving. The release is bound to the hash of the shown request: another one that the server
  lists under its id meanwhile is refused. A trustee who reaches the owner refuses (no release) and tells the owner.
- EA-18: a trustee never releases to itself, never for a request it has not validated, at most once per request:
  its client refuses a request whose `request_hash` its own record (07 §2 `emergency`, EA-14) marks as released
  (`emergency.ErrReleased`), also when the server lists the same request again under another id, and says so before
  it asks the EA-17 question; the server's primary key on (request, trustee) is defence in depth only.
- EA-19 (release): `SC(trustee identity → requester's current identity, ctx, {share: bytes(32)})` (the current
  identity of the freshly synced copy, which is the identity at `ref` by EA-30) with
  `ctx = {op: "shamir-release", account, authority, request: request_hash, index: x}` (`PutEmergencyRelease`).
- EA-20 (status on every sync): trustees' clients list open requests of setups they hold shares of, with the time of
  first sight and the remaining waiting period. Requests that do not verify are counted in one line, not shown one by
  one: anyone connected to the account can name it as a trustee and file requests.

## 6. Veto, notification, revocation (owner)

- EA-21 (veto): the owner vetoes by **removing the emergency authority**: `remove-authority(emergency)` (03 AL-4,
  signed by any active authority: device, passkey or recovery code) followed by the rotation (05 §6; a device
  completes a pending rotation, AL-5). The client also calls `VetoEmergencyRequest` so that an honest server refuses
  further releases and emergency sign-ins and deletes stored releases of that request. The veto is cryptographic for
  the future: the rotation seals the new AK only to the remaining authorities (AL-6), so a secret reconstructed later
  opens no AK of the new epoch, and `S` derives a removed authority, which a joining client refuses (05 §4 step 4).
  It does **not** protect what the emergency authority could read before the veto (AK of the old epochs).
- EA-22 (notification): the server lists open requests against the owner's setups (`ListEmergencyRequests`); every
  client run of the owner that syncs shows each one prominently with the requester, the server's time of the
  request (labelled as a server claim) and how to veto, verified by EA-12. A request against the own account that does
  not verify is shown as well, marked invalid, never skipped (except one that names an authority the log shows
  removed: nobody can use it any more), and so is an incomplete listing (EA-32). A client with no such view must not
  claim to notify. The CLI shows the requests on every run that syncs, the desktop and Android apps on every sync as
  an alarm with the veto. A client sees them only while it is unlocked and syncs; notifications without content
  (17) do not name them. The owner's clients also notify `add-authority` entries signed by the emergency authority
  (AL-11: "emergency access was used").
- EA-23 (revocation, change): revoking emergency access is the same removal plus rotation and `DeleteEmergencySetup`.
  After the rotation is uploaded the client revokes the emergency authority at the server (05 RV-5, resumed by later
  runs), then vetoes and deletes the setup, and only then re-anchors (05 §6 step 5), so that a failing
  re-anchoring skips none of these server-side steps.
  If the deletion never arrives, the server clears the setup when it stores the next one (EA-33).
  Changing trustees, threshold or waiting period is a revocation followed by a new setup (new `S`, new id). A trustee
  whose safety number changed (PN-3) or whose account was deleted keeps an unusable or orphaned share; the owner's
  client shows the setup as degraded when fewer than `k` trustees are pinned and live.

## 7. Combination and activation (requester)

- EA-24 (combine): combination happens **only in the requester's client**, never on the server. It opens the
  releases addressed to its request: sender = an identity (current or superseded) of the listed trustee whose
  index the ctx names (validated from the trustee's `AccountRef`; the trustee may have rotated since it released),
  recipient = one of the requester's own identities (current or superseded: it may have rotated since the release),
  exact ctx, at most one share per index (the first that opens; its own share first); with its own share it needs
  `k − 1` releases. It combines `k` shares (EA-10), derives the authority keys and requires the recorded kid and the
  binding tag (AB-2) of the active emergency authority. With more than `k` shares it tries every `k`-subset in order
  (at most `C(16, 8)`) until one derives the recorded kid, so a wrong or duplicate release of a malicious trustee
  does not block an activation for which `k` correct shares are present; only when no subset matches does it fail
  (`emergency.ErrShares`, availability only).
- EA-25 (activation): with the derived authority the client proceeds as recovery with a code (05 §4 steps 2–9): it
  fetches the account log and the emergency authority's AK envelope, opens it (AK-3), signs in with the emergency
  authority (05 §17), appends `add-authority` for a new device signed by the emergency authority (the activation
  entry, AL-14) and registers the device. The new device is **unconfirmed** (AL-12) and reads only; it is confirmed
  by a device of the owner (05 §3.1) or by the history check CF-5. Completing it removes the emergency authority and
  rotates (05 §4 step 9), like a used recovery code (RC-K4).
  In the app the account opens beside the own one, which is locked first; a lock before the new device exists ends the
  opening (07 KS-5a). The new device uses the key store, and the app says so before.
- EA-26: `S`, shares and opened releases are wiped after the combination and never stored.

## 8. Server (05)

- EA-27: the server stores setups (authority, threshold, wait), share envelopes per trustee, requests with the
  server's time, vetoes and release envelopes, under row-level security with `FORCE`. It never sees `S`, a share or a
  release in clear (all are SC envelopes). As defence in depth for an honest server it accepts a release only from a
  listed trustee other than the requester, only when `created_at + wait ≤ now < created_at + wait + 30 days` and the
  request is not vetoed, and it allows an emergency authority to sign in or fetch its recovery envelope only while
  one of its requests has passed the waiting period without veto and has not expired (EA-31). It keeps at most 2
  open requests per requester and setup (EA-31). A veto also ends the sessions the emergency authority opened, unless
  another request still lets it sign in. A malicious server ignores all of this; EA-14…EA-16 do not depend on it.
- EA-28 (visibility): the owner, the trustees of a live setup and co-trustees may read each other's account logs
  (to validate the record, requests and releases; an extension of the linking rule of 05 SH-2: the owner's log
  names every trustee to every trustee anyway). Trustees see the setups they hold shares of and the requests against
  them; the owner sees requests against its setups; a requester sees the releases of its own requests.
- EA-32 (listings): `ListEmergencyRequests` returns the requests against the caller's own setups and those against
  setups of others in separate, paged listings (`scope`, cursor, at most 256 per page, `has_more`), and
  `ListEmergencyShares` pages through the caller's shares or returns those of one owner. The number of setups that name
  an account as a trustee is not limited, so one common list could push a request against the own account out of
  sight. A client reads both kinds, at most 16 pages each, and says when a listing goes on; the share it needs for a
  release or a combination is asked for by its owner. The server refuses a request without a scope.
  A request or share whose check needs an account log that could not be fetched is shown as not checked, neither as
  invalid nor left out; a combination that fails names the releases it could not check for that reason.
- EA-33 (one setup, connected trustees): the server keeps one setup per account, like the log (03 AL-13). A new setup
  removes setups whose emergency authority was revoked and is refused (`Aborted`) while another one is in force;
  accounts that had more than one before this rule keep them until they are revoked. A trustee must be an
  account whose whole current account log the owner can already read (05 SH-2, a live setup, or a former co-member whose
  log has not grown since); every other account, also an unknown one, gets the same `InvalidArgument`. Without this,
  EA-28 would open the log of any account to whoever names it as a trustee. Honest clients need that log before the
  setup anyway (EA-5).
- EA-29 (metadata): the server learns who is whose trustee, `k`, the waiting period, who requested when, who released
  and when the emergency authority was used. This is accepted metadata (00 "Metadata").

## 9. Threats and limits

| # | Threat | Defence | Evidence |
|---|---|---|---|
| E1 | Server and up to `k − 1` trustees reconstruct `S` | Shamir (EA-10); shares only as SC to trustee identities (EA-6); releases only to the requester's identity (EA-19) | M9 E1, E2; harness `TestAttack_EA_KMinusOne` |
| E2 | Server activates early: claims the waiting period is over, fakes `created_at`, accepts early releases | Trustee clients count on their own clock from their own first sight (EA-14, EA-15) | M9 S3; harness `TestAttack_EA_EarlyActivation` |
| E3 | Server suppresses the veto (or hides the request from the owner) | **Limit** (M9 L1): with every message through the server, no protocol can deliver a veto the server drops. Mitigations: human approval after an out-of-band check (EA-17); `n − k + 1` honest trustees who refuse block activation; a trustee that once saw the removal never releases (FR-2 high-water mark); the veto rotates (EA-21), so the damage is bounded to data up to the veto (M9 F1); the activation entry is notified to the owner's devices (EA-22) | M9 L1, F1, V1; harness `TestAttack_EA_SuppressedVeto` |
| E4 | Forged trustee: a request, release or share from an account that is not a listed trustee or not the owner | EA-8, EA-12, EA-24 (listed `AccountRef` with genesis kid, SC sender checks) | M9 Q1, A1; harness `TestAttack_EA_ForgedTrustee` |
| E5 | Replay of a request or release into another setup or request | ctx binds authority id, entry hash and `request_hash` (EA-6, EA-13, EA-19) | unit tests |
| E6 | Server holds shares | Never: shares travel only as SC to trustee identities (EA-6, EA-7) | M9 S2 |
| E7 | `k = 1` | Forbidden (EA-2, AL-13): a single trustee is key escrow (review H3) | M9 S1 |
| E8 | A malicious trustee releases a wrong share | Kid and bind check after combination; the other `k`-subsets are tried (EA-24); availability only while fewer than `k` correct shares are present | unit tests; harness `TestAttack_EA_WrongRelease` |
| E9 | `k` trustees collude | By design: the threshold is the trust assumption; the waiting period protects honest trustees from being rushed and gives the owner time; activation is visible (EA-22) | – |
| E10 | A stolen device or code sets up emergency access for attacker accounts | As any authority addition (05 §4 "a stolen code is a full authority"); notified (AL-11) | – |
| E11 | A trustee's identity key leaks after the trustee rotated; the attacker requests in its name at the old position | The request must be signed by the requester's current identity (EA-30); releases go to the current identity (EA-19). Accepting a superseded trustee identity as the sender of a release (EA-24) grants nothing: a release carries only that trustee's share, and a wrong one costs availability only | M9 Q2, L3, S5; harness `TestAttack_EA_SupersededRequester` |

Residual limits are added to 00 "Known limits": E3 and E9.

## 10. Implementation

`core/crypto` (Shamir, strict), `core/logs` (kind `emergency`, AL-13, AL-14), `core/emergency` (formats, request,
share and release envelopes, waiting-period decision, combination; strict, no I/O), `core/account`
(`Device.AddEmergency`, `JoinEmergency`), `core/sync` (engine operations and the first-sight records), `core/client`
(`EmergencyService`), server (`EmergencyService`), CLI `symbolon emergency …` (docs/cli.md).
