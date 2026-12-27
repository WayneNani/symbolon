# 15 Temporary grants, access requests, break-glass (phase 3, AP 3.10)

Draft 1. Three team features on top of the vault log (03 §5) and the org (13): grants that **expire** (§1), signed
**access requests** that vault admins approve or deny (§2) and **break-glass**, a pre-authorised emergency grant that
a vault admin's client releases after a waiting period unless an admin vetoes it (§3). Rules carry the prefixes
`TG-` (temporary grants), `AR-` (access requests) and `BG-` (break-glass). Entry formats are in 03 §5. Model: M11
(`formal/m11-break-glass.pv`).

Adversaries: the **server** (00, adversary 1–8) for everything; a **malicious grantee or responder** (a member whose
client ignores the rules) for what it can read; a **malicious vault admin** is out of scope (it can grant anyway).

What the server cannot be trusted with decides the design: it cannot be trusted to delete a key at expiry, to keep a
waiting period, to deliver a veto or to say who asked for what. Expiry is therefore a **signed** statement that
honest clients enforce, real removal is a revocation with rotation by an admin's client (05 §9), requests are
**signed** by the requester, approvals are ordinary signed grants, and the break-glass waiting period runs on the
releasing admin's **own clock from its own first sight** (as in 12 EA-14).

## 1. Temporary grants

```
grant body = { principal, bundle, role, epoch, envelope, ?via: [id], ?until: uint, ?request: hash }   # 03 §5
```

- TG-1 (format): `until` is the Unix time (seconds) from which the grant is expired. It is allowed only for an
  **account** principal with role `read` or `write`, and `time < until ≤ time + 31 536 000` (365 days) with `time`
  the entry's own `time`. A temporary admin is excluded: it could revoke the admins, grant others or grant itself
  again without expiry. `request` names the access request the grant answers (§2) and is unique within the log
  (AR-7).
- TG-2 (role changes): a `set-role` that gives a principal with `until` the role `admin` is invalid (`logs.ErrMalformed`);
  between `read` and `write` the principal keeps its `until`. A principal granted again after a revoke gets the
  `until` of the new grant (none for a permanent grant). A grant made temporary or shorter that way is a reduction
  of rights: a fork of the vault log cannot undo it (03 FR-8 (iii), (iv)).
- TG-3 (old clients fail closed): the keys `until` and `request` and the entry types of §3 are new in entry format
  version 2 (03 EV-3); an entry that uses them carries `v = 2`. A client that predates them rejects such an entry
  (`logs.ErrUnsupportedVersion`, "update needed", 03 EV-2; a client of the drafts before OI-154 reported it as
  malformed, LV-3) and stops using the vault log there, so it never treats a temporary grant as a permanent one. The decision is deliberate: treating
  an unknown `until` as absent would turn every temporary grant into a permanent one on old clients, which would be
  a silent widening of access. Clients of teams that use these features must be updated.
- TG-4 (verifiers): `until` is not compared with any clock by verifiers (EN-5): an expired grantee stays a principal
  of the log until a `revoke`, its role keeps its meaning for items and heads (IT-3, HD-3), and envelopes of later
  rotations still go to it. This keeps every client's view of the log identical; what expiry changes is behaviour.
- TG-5 (grantee's client): the grantee's client compares its **own clock** with `until`. From `until` on it does not
  load or use the vault's keys, does not read or write the vault and reports the vault as expired
  (`sync.ErrGrantExpired`, fail closed like an unsupported policy, 13 PO-4). Before `until` it shows the remaining
  time.
- TG-6 (admin follow-up): a vault admin's client that syncs a vault it administers revokes every principal whose
  `until` is at or before its own clock, and rotates, in one operation (`revoke` + `rotate`, 05 §9, VL-4, VL-5), and
  lists the items the grantee could read (05 §9 step 3). It runs on every CLI run of a vault admin and on every sync
  of the desktop and Android apps of one (`internal/devicelayer`, OI-151); the apps keep what they revoked and
  released (BG-5) in their notification area until the user acknowledges it, and show open requests there (BG-6). It is
  resumable without any persisted state: the validated vault log alone decides (a run that broke off between `revoke`
  and `rotate` is completed as in 05 RV-7; a principal that is still active
  with an expired `until` is revoked by the next run; a lost race against another admin's revoke is ErrConflict and
  the next run finds nothing to do).
- TG-7 (limits, stated to the user): before the admin's revoke and rotation, an expired grantee still holds the TKs
  of every epoch up to the current one, and the server may still serve it the vault. A **malicious** grantee keeps
  whatever it read and can read new revisions written under the old epoch until the rotation; only the rotation
  stops new data (G7). An honest grantee stops at `until` by its own clock. The server can delay the revocation
  (withholding the vault from the admin's client), which is the freshness limit of G7. The server-side membership
  is not told the expiry (OI-150).

## 2. Access requests

A member asks for access to an org-owned vault; the vault's admins approve with an ordinary grant (optionally
temporary) or deny.

```
AccessRequest = { v: 1, vault: id, requester: AccountRef, ref: LogRef, mode: "request" | "breakglass",
                  role: "read" | "write", ?until: uint, reason: text, nonce: id, time: uint, expiry: uint }
RequestWire   = { request: bytes (CBOR of AccessRequest), sig: bytes }
sig           = Sign(requester identity at ref, "access-request", CBOR(AccessRequest))
request_hash  = H(LABEL("access-request-id") ‖ CBOR(AccessRequest))
```

- AR-1 (format): the wire is at most 16 KiB and decodes strictly; `v = 1`; `reason` is NFC text of at most 256
  bytes; `time < expiry ≤ time + 604 800` (7 days); `until`, if present, satisfies `time < until ≤ time + 31 536 000`;
  `mode = breakglass` carries no `until` (§3 sets the duration).
- AR-2 (requesting): the requester's client signs with its current identity at its own account-log head (`ref`),
  `requester` is its own `AccountRef`, `nonce` fresh, `time` its clock and `expiry` = `time` + 7 days. It stores the
  wire under `nonce` at the server for the vault (`PutAccessRequest`). The vault id comes out of band (a colleague,
  the admin view); a client cannot list vaults it does not belong to.
- AR-3 (verification, every admin client): the request decodes (AR-1) and names this vault; the vault is org-owned;
  `requester` is a **current member** of the org in the verifier's validated org log, with exactly the `AccountRef`
  of its membership (account **and** genesis kid, SR-5); the requester's account log, validated from that genesis
  kid, contains `ref` and the identity in force there verifies `sig`. A request that fails is shown as **forged**
  (or malformed) and never acted on. Status of a verified request: **granted** (a grant of the validated log names
  its `request_hash`), **member** (the requester is an active principal already), **expired** (own clock at or
  after `expiry`) or **open**.
- AR-4 (approving): only an open request is approved, after the client showed the requester, role, requested
  expiry, reason and the server's time of the request (labelled as a server claim). The approval **is** the grant:
  the admin's client appends `grant` with `request = request_hash`, the role and `until` of the request unless the
  admin chose others (a temporary grant may also be given to a request without `until`), and deletes the request at
  the server. OL-4 applies as for every grant (the requester becomes a contact, `tofu`). The client approves exactly the
  request it showed, by `request_hash`: the id is the requester's choice, so the server could serve another member's
  request under it (else `sync.ErrConflict`, nothing is granted).
- AR-5 (denying): `deny` deletes the request at the server. A denial is not signed: the server can always drop a
  request (denial of service), so a signed denial would protect nothing. The requester's client shows a request
  that disappeared without a grant as "denied, expired or dropped (the server's word)".
- AR-6 (the requester's view): the requester lists its own stored requests (`ListOwnAccessRequests`, a server hint)
  and learns of an approval by validating the vault log once the server lets it read it (a grant to it). The server
  cannot fake an approval.
- AR-7 (no replay): `request` in a grant is unique within the vault log (`logs.ErrMalformed` otherwise), and a
  client never acts on a request at or after `expiry` by its own clock. A request the server re-serves after it was
  granted, revoked or withdrawn therefore never yields a second grant; break-glass (§3) relies on this.
- AR-8 (rate limits, server): at most 8 live requests per requester (all vaults) and 32 per vault, each at most
  16 KiB; the server keeps a request until it is deleted or one day after the expiry the requester named (capped at
  8 days from storing). Only an account that shares an org with an admin of the vault (server-side mirror) may store
  a request for it; only the vault's mirror admins list and delete them, and the requester lists and deletes its own.
  The IdP gate (24 IP-14) applies to the requester: an org whose gate refuses its session does not count as shared,
  and for a vault linked to such an org it stores, lists and deletes no request.
- AR-9 (what the server cannot do): forge a request or change its vault, role, expiry, reason or mode (signature);
  pass off a request under another member's name (AR-3: the membership's genesis kid); forge an approval (the grant
  is a vault-log entry signed by a vault admin, VL-3); replay a request into a second grant (AR-7). It can drop,
  delay or withhold requests and make an approved requester wait (availability only).

## 3. Break-glass

A vault admin designates a **responder** who may get access to the vault in an emergency without an admin acting
at that moment. The responder files a break-glass request; every vault admin's client that sees it notifies its
user, records its own first sight and, once the waiting period has passed on its own clock without a veto, releases
the access automatically as a **temporary grant**.

```
vault-log types (03 §5):
  breakglass     { responder: AccountRef, role: "read" | "write", wait: uint, duration: uint }   one vault admin
  end-breakglass { responder: id }                                                             one vault admin
```

- BG-1 (setup): `breakglass` is valid only in an org-owned vault; the responder is a current member of the org at
  `org_ref` with the `AccountRef` of its membership (SR-5), not an active principal of the vault and not the subject
  of another active setup; `wait` is in `[0, 259 200]` seconds (up to 3 days) and `duration` in `[900, 604 800]`
  (15 minutes to 7 days). At most 16 setups are active per vault. The setup is visible to every principal of the
  vault (03 §5 state, admin views).
- BG-2 (veto, end): `end-breakglass` names a responder with an active setup and ends it. It is the **veto**: no
  honest admin client releases for a setup that ended, and a request filed under an ended setup never becomes valid
  again, also if the same responder is designated anew: the request is bound to the setup in force at its `time`
  (BG-3), and a client that saw it first keeps the position of that setup until the request expires (BG-4). A setup ends by itself when the responder becomes a principal (the release, or any grant); the
  responder needs a new `breakglass` entry for a further emergency. A fork of the vault log cannot undo a veto: a
  branch on which a setup that the client's branch ended is active again does not resolve the fork (03 FR-8 (iv)).
- BG-3 (request): the responder files an access request with `mode = breakglass` and the role of its setup (AR-2).
  It cannot read the vault log, so the request names only the vault; an admin's client checks it against the setup
  active at its validated head (AR-3 and: an active setup for the requester whose role equals the request's and
  whose entry `time` is at most the request's `time`). A request filed before the entry of the active setup belongs
  to an earlier setup or to none: it has no setup (BG-2), also when an earlier setup of the responder ended and an
  admin designated it anew. This compares the responder's clock with the clock of the admin who made the setup; a
  responder whose clock is behind files again later (the setup precedes an emergency by far in practice).
- BG-4 (first sight): the first time an admin's client validates a break-glass request (BG-3), it records `seen =
  own clock` together with the `request_hash`, the vault, the responder and the seq of the setup entry in force, in
  its client state (07 §2 `breakglass`), persisted before anything is shown. A record is never moved earlier, never
  reset by server data and dropped only once the request expired by the own clock. While the setup it names is not
  the responder's active setup (ended by a veto or by a grant), the request has no setup on this client, also under
  a later setup of the same responder (BG-2): a record is not replaced, so the binding outlives the setup even if
  entry times are off.
- BG-5 (release): an admin's client releases only when **all** of the following hold: its own clock is at or after
  `seen + wait` and before the request's `expiry`; it has just synced the vault log onto its copy (rollback and fork
  checks against the high-water mark, FR-2) and the setup recorded at first sight is still the active setup of the
  responder at the head (BG-2: no veto); the responder is not a principal and no grant names the request (AR-7). The
  release is a grant with the setup's role, `until = own clock + duration` and `request = request_hash`, appended
  by the client's own identity (it is a vault admin); OL-4 applies as for every grant. No user acts here, so the
  responder's pin stays as it is (05 SH-11). The client then deletes the
  request at the server and tells its user that it released break-glass access, to whom and until when.
- BG-6 (notification): every run of a vault admin's client that sees an open break-glass request shows it
  prominently: the responder, the reason, the time of first sight, the earliest release and how to veto (`symbolon
  breakglass veto`). Every principal of the vault sees the release as a grant that names a request of a responder
  with a setup, and its `until` (admin views, AV-5).
- BG-7 (fast path): any vault admin may approve a break-glass request at once (AR-4); that is the same power as an
  ordinary grant. A k-of-n admin quorum for the fast path would protect nothing, because one vault admin can grant
  the responder directly; break-glass therefore adds no quorum.
- BG-8 (after the release): the release is a temporary grant (§1): the responder's honest client stops at `until`,
  the admins' clients revoke and rotate after it (TG-6). A veto after the release is `end-breakglass` plus `revoke`
  and `rotate` of the responder (the CLI's `breakglass veto` does both).
- BG-9 (zero waiting period): `wait = 0` gives "access at once, but every admin is notified and the access is in
  the log" (konzept 7.7): the first admin client that runs after the request releases it.
- BG-10 (limits, stated to the user): the release needs **one vault admin's client to run** after the waiting
  period; no server-side or responder-side material can open the vault without it. This is deliberate: a design in
  which the server or the responder alone holds what is needed could be broken by the server colluding with the
  responder, without any honest client noticing. A veto the server withholds from the releasing admin's client is
  the limit of 12 E3: the releasing client then appends its grant on a branch of the vault log without the
  `end-breakglass`, which the vetoing admin's client detects as a fork when it syncs (FR-6), but the responder may
  already have read the vault (M11 L1). The server cannot shorten the waiting period (own clock from own first
  sight, M11 W1), forge a request or a setup (signatures), replay a request after its release (AR-7), or extend the
  access (`until` is signed).

## 4. Server (05)

- SV (AccessService): `PutAccessRequest(vault, id, payload, expires)`, `ListAccessRequests(vault)` (the vault's
  mirror admins), `ListOwnAccessRequests()` (the requester), `DeleteAccessRequest(vault, id)` (mirror admins or the
  requester). The table `app.access_requests` is under row-level security with `FORCE`; the server stores the wire
  as opaque bytes, records the requester and its own time, and enforces AR-8. It verifies nothing; clients do.
- The setup and veto of §3 are vault-log entries (03 §5); the server stores and serves them like every entry.

## 5. Threats and limits

| # | Threat | Defence | Evidence |
|---|---|---|---|
| T1 | Server extends a temporary grant | `until` is signed in the grant (TG-1); any change breaks the entry hash and signature | harness `TestAttack_TG_ExtendedExpiry` |
| T2 | Old client treats a temporary grant as permanent | Entries that use them carry format version 2 and are rejected by older clients (TG-3, 03 EV-2) | `core/logs` tests (`TestEntryVersions`) |
| T3 | Expired grantee keeps reading | Honest client stops at `until` (TG-5); the admins' clients revoke and rotate (TG-6); a malicious grantee keeps what it saw (TG-7, G7) | harness `TestAttack_TG_ExpiredGrantee`, e2e |
| T4 | Server forges a request or approval | Requests signed by the requester and checked against the org membership (AR-3); approval = signed grant (AR-4) | harness `TestAttack_AR_ForgedRequest` |
| T5 | Server replays a granted request (also break-glass after expiry) | `request` unique in the log (AR-7), request expiry on the own clock | harness `TestAttack_AR_ReplayedRequest`, M11 |
| T6 | Server releases break-glass early (fake times, claims the wait is over) | Waiting period on the releasing client's own clock from its own first sight (BG-4, BG-5) | M11 W1; harness `TestAttack_BG_EarlyRelease` |
| T7 | Server suppresses the veto | **Limit** (BG-10, M11 L1): detected as a fork afterwards; a client that saw the `end-breakglass` never releases (FR-2), also not after the fork is resolved: a kept branch on which the ended setup is active again does not resolve the fork (03 FR-8 (iv)), the resolver carries the veto over (FR-7) | M11 V1, L1; harness `TestAttack_BG_SuppressedVeto`, `TestRule_FR_LogForkRestrictions`; `core/logs` `TestVaultForkBreakGlass` |
| T8 | Server fabricates a setup | `breakglass` is a vault-log entry signed by a vault admin (VL-3 signer rules) | M11 B2 |
| T9 | Responder reads before the release | It holds nothing: the TK envelope exists only after the release (M11 B3) | M11 B3 |

## 6. Implementation

`core/logs` (`until`, `request`, `breakglass`, `end-breakglass`, TG-1…TG-3, AR-7, BG-1, BG-2), `core/access` (strict:
request format, verification, statuses, the release decision; no I/O), `core/sync` (temporary grants, the grantee's
check, expiry follow-up, requests, approvals, break-glass setup, veto, first sight and release; client state
`breakglass`), `core/client` and server (`AccessService`), CLI `share --until`, `vault grant`,
`vault request|requests|approve|deny`, `breakglass setup|request|status|veto` (docs/cli.md); the apps have
the same in the access view and the notifications (`internal/vaultapp/access.go`; only the desktop app names a responder).
