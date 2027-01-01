# 13 Team: quorum, policies, admin views, offboarding (phase 3, AP 3.5)

Draft 1. A team is an org (03 §6) with more than one owner or admin, a quorum threshold above 1 and a policy. This
file specifies what AP 3.5 adds on top of the org log of phase 2: the proposal relay for thresholds above 1 (§2,
review M1, model M3a), signed org policies (§3), the admin views (§4), offboarding (§5), the interaction with
emergency access (§6), as a specification only, the optional external CA (§7), and a pointer to temporary grants, access requests
and break-glass (§8, spec/15). Rules carry the prefixes `QR-`
(relay), `PO-` (policies), `AV-` (admin views), `OB-` (offboarding), `TE-` (team and emergency access) and `OC-` (org
CA). Entry formats are in 03 §6 and §8.

Adversaries: the **server** (00, adversary 1–8) for everything; for the quorum additionally up to `threshold − 1`
malicious owners or admins working with the server; for policies additionally malicious **members**, against which a
policy is no protection (PO-8).

## 1. What needs a quorum

The entry types of 03 §6 marked **quorum** use the proposal format (03 §8) and need `threshold` distinct owners or
admins in the state after `seq − 1` (QU-2): `add-member` with role `admin`, `remove-member` of an owner or admin,
`set-role` (every role change), `set-threshold`, `set-policy` and (phase 4) `set-ca`. Everything else (admitting a
member, groups, removing a member, `anchor`, also with a `release` list, 03 AN-4) needs one owner or admin, as in
phase 2: these operations manage people and structure, while the quorum protects who may manage, the threshold
itself and the rules every client enforces (konzept 7.6). A release accepts the waiting entries of an account that is
neither owner nor admin, no more than removing that member would; it never names an owner or admin.

- QR-1 (threshold, OL-2): `1 ≤ threshold ≤` the number of owners and admins, after every entry. An entry that would
  break it (a `set-threshold` above that number, the removal or demotion of an owner or admin that leaves fewer than
  `threshold`) is invalid (`logs.ErrMalformed`, OL-2): lower the threshold first. A team should keep more owners and
  admins than the threshold; with exactly `threshold` of them, one lost admin blocks every quorum change for good.

## 2. Proposal relay (QU-5)

At threshold 1 a client appends a quorum entry at once (OL-6). Above 1 the proposer's client creates a proposal, the
server stores it outside the log, the other owners and admins approve it in their apps and the client that sees the
threshold reached appends the entry.

```
Proposal      = { v, g, log, type, body, base: LogRef, proposal: id, expiry: uint, time: uint }   # 03 §8
RelayProposal = { v: 1, proposal: Proposal }
Approval      = { v: 1, signer: { account: id, ref: LogRef }, kid: kid, sig: Signature }
                sig = Sign(identity at signer.ref, "quorum", { proposal: Proposal, signer })     # 03 QU-1
```

- QR-2 (relay at the server): the server stores, per org, at most 32 open relay proposals (`RelayProposal`, at most
  1 MiB) under their proposal id and, per proposal and approving account, one approval (at most 16 KiB; a new upload
  by the same account replaces it). Only the org's owners and admins (mirror roles, 05 SH-1) store, list, approve and
  delete. The server keeps a proposal until it is deleted or one day after the expiry the proposer named; it verifies
  nothing. `DeleteOrgProposal` removes a proposal with its approvals (any owner or admin). RPCs:
  `PutOrgProposal`, `PutOrgApproval`, `ListOrgProposals`, `DeleteOrgProposal`.
- QR-3 (proposing): the proposer's client syncs the org log and builds the proposal at its usable head
  (`base` = that head), with a fresh random id, `time` = its clock, `expiry` = `time` + 7 days, the type and body of
  the change; it checks the change against its validated state as if it were appended (every rule of 03 §2 and §6
  except the number of signatures: `OrgLog.CheckProposal`), shows it decoded (QU-4, QU-4a), then stores the relay
  proposal and its own approval. At threshold 1 it appends the entry instead (no relay). A policy replaces the whole
  policy: it is signed only on the head it was compared with (`sync.Engine.SetPolicyAt`); if the log moved on while the
  user decided, nothing is signed (`sync.ErrStale`), so that another admin's change is not undone unseen.
- QR-4 (reading the relay): a client treats everything the server lists as untrusted. A relay proposal is decoded
  strictly; its `log` must be the org, its type a quorum type, and the proposal id unused in the validated log
  (QU-3). Its status against the validated copy is **open** (base is the usable head, expiry after the own clock and
  the change valid as in QR-3), **stale** (the log moved past `base`: the proposal can never land), **expired** (own
  clock at or after `expiry`) or **invalid** (any other failure). Each approval is checked on its own
  (`OrgLog.CheckApproval`): it decodes strictly, its signer is an owner or admin in the state at `base`, its `ref`
  resolves in the signer's validated account log to an identity with `kid` (SR-2, SR-5) and `sig` verifies over the
  reconstructed proposal and the signer element. An approval that fails is ignored and reported as **forged**; two
  approvals of one account count once. The number of valid approvers is shown against the threshold at `base`.
- QR-5 (approving): only an open proposal is approved, after the client showed it decoded with every value it changes,
  before and after (03 QU-4a), the valid approvers so far (the proposer among them) and the threshold (QU-4). The approval is signed with the own identity at the own
  account-log head. A client never signs a proposal whose base is not its usable head: an approval is a statement
  about the state its signer reviewed (M3a: honest admins approve only against their own validated state).
- QR-5a (confirmed devices only): only a confirmed device (03 AL-12, 07 UC-2) proposes or approves; an unconfirmed
  device, among them a device added by emergency access (12 EA-25), gets `logs.ErrUnconfirmed` (`core/sync`
  `quorumIdentity`). A signature by a device that does not hold the account's confidence never counts towards a
  threshold.
- QR-6 (appending): once an open proposal has valid approvals from at least `threshold` distinct owners or admins,
  any of them assembles the entry: `seq = base.seq + 1`, `prev = base.hash`, `time`, `type`, `body` from the
  proposal, `proposal: {id, expiry}`, `signers` the approvers' signer elements sorted by account, `sigs` their
  signatures sorted by kid. It validates the entry on a scratch copy of the log (all of 03 §2, §6, §8), appends it,
  performs the follow-ups of the change (mirror roles, 05 SH-9) and deletes the relay proposal. It appends only
  before `expiry` by its own clock. Approving is idempotent: the CLI appends when its approval completes the
  threshold, and `approve` on a proposal that already reached it appends without signing again.
- QR-7 (cancelling): `withdraw` deletes the relay proposal, which a malicious server may ignore. Because approvals
  are signatures the server may keep, a proposal that reached the threshold but must not take effect is cancelled
  in the log: any owner or admin appends an entry (an `anchor` is enough), after which `base` is no longer the head
  and the approvals are useless (QU-1). The CLI offers this as `org withdraw --cancel`.
- QR-8 (what the server cannot do): forge an approval (hybrid signatures, SR-2); count an approval for another
  proposal, another org, another type or body, another time or expiry, another format version or generation (the
  signature covers the whole proposal, `v` and `g` of the entry included, 03 QU-1);
  replay a proposal at another position or reorder two proposals (`base` binds the predecessor: two proposals at the
  same base exclude each other, and a proposal at an older base is stale); replay an applied proposal (QU-3, unique
  id); let a single admin or fewer than `threshold` admins pass a quorum entry (QU-2, distinct accounts that are
  owners or admins after `seq − 1`); weaken a policy without a quorum (`set-policy` is a quorum type). Model M3a
  proves agreement on the full proposal including `time`, the threshold and the chain of delegations (A1–A4) with one
  malicious admin; sanity attacks show that distinct signers, `base` and the quorum on `set-policy` are each needed.
- QR-9 (residual limits): the server can withhold or drop proposals and approvals (denial of service, like
  withholding entries); hold back a fully approved proposal and serve it as the next entry later, also after
  `expiry`, as long as nobody appended at `base` in the meantime (verifiers do not compare `expiry` with their
  clock, EN-5, and an entry carries no landing time, so a late landing looks like a timely one; QR-7 cancels such a
  proposal); and, with more
  than `threshold` approvals, assemble entries that differ only in the subset of genuine approvals they carry. Such
  variants have different entry hashes, so clients that see different ones detect a fork (FR-6); no change other
  than the approved one can be made. `time`, `v` and `g` are part of the proposal (03 §8) so that the server cannot
  vary them (until 2026-12-21 `v` and `g` were not: the server could serve one set of approvals as entries with
  `v = 1` and `v = 2`, a fork with identical content and signers that no admin caused; review finding S3).

## 3. Policies

A policy is the body of the last `set-policy` (03 §6); before the first one the policy is empty and every key has its
default. Policies are signed by a quorum, shown to every member and **enforced by honest clients**.

```
set-policy body = { policy: { * text => any }, optional: [ text ] }    # optional sorted, unique, keys of policy
```

- PO-1 (replacement): a `set-policy` replaces the whole policy; a key that is absent has its default.
- PO-2 (keys of v1):

  | Key | Value | Default | Meaning (for **org-owned vaults** only: vaults whose genesis names the org, 03 VL-1) |
  |---|---|---|---|
  | `share_links` | `"allow"` \| `"password"` \| `"forbid"` | `"allow"` | share links (08) from items of org vaults: allowed, only with a link password, or not at all (OI-53) |
  | `share_link_max_days` | uint 1…30 | 30 | longest lifetime of such a link in days |
  | `share_link_max_views` | uint 1…100 | 100 | most views of such a link |
  | `min_client` | uint ≥ 1 | 1 | lowest client policy level (PO-5) that may use the org's vaults |
  | `device_storage` | `"any"` \| `"hardware"` | `"any"` | `hardware`: only devices whose own authority record has storage class `hardware` (02 DV-2) use the org's vaults |
  | `ssh_confirm` | bool | false | SSH keys of org vaults always need a confirmation per use in the agent (09 SA-6; the org can only tighten, S7) |
  | `breach_check` | bool | true | false: passwords of org vaults never take part in the breach check (10 §5: no range query for them) |
  | `export` | bool | true | false: org vaults are left out of every export (`account export`, 05 §15.2; `export --format cxf\|csv`, 11 IE-20), and the client says so |
  | `admin_access` | bool | false | true: the org's owners and admins hold role `admin` in every org vault (PO-7) |
  | `icons` | `"allow"` \| `"forbid"` | `"allow"` | website icons (19) for items of org vaults: `forbid` sends none of their hosts to an icon service and shows no icon (19 IC-4); level 2, listed in `optional` |
  | `idp` | `{issuer, client_id, max_age, group}` | absent | org vaults need a recent login at the org's OpenID Connect IdP on the client (24 IP-17) and at the server (24 IP-14); the IdP gates access and never holds keys (24 §1); level 3, never optional |

- PO-3 (strict values): the value of a known key must decode strictly to its schema and range, otherwise the entry
  is invalid (`logs.ErrMalformed`, LV-8). The schema of a key never changes; a later version that needs another
  value adds a new key.
- PO-4 (unknown keys fail closed): a key the client does not know is ignored only if it is listed in `optional`.
  Any other unknown key makes the policy **unsupported**: the client keeps validating the org log and shows members
  and the policy, but refuses every use of the org's vaults (loading their keys, reading, writing, sharing, share
  links, export, the SSH agent) with `logs.ErrUnsupportedPolicy` and asks for an update. Writers list in `optional`
  only keys whose absence weakens nothing (display hints); every key of PO-2 is security relevant and never listed,
  except `icons`: a client that does not know it predates 19 and sends no icon requests at all, so ignoring it
  weakens nothing. Writers that know it list it in `optional`, so that older clients keep using the org's vaults.
- PO-5 (client level): `min_client` is compared with the client's policy level, an integer that grows whenever a
  client release learns a policy key or changes how it enforces one (`logs.PolicyLevel`: 1 for the keys up to
  `admin_access`, 2 since `icons`, 3 since `idp`). A higher
  value has the effect of PO-4. It lets an org lock out clients that would enforce a newer key incorrectly although
  they understand its name.
- PO-6 (where clients enforce): share links are refused at creation (`share-link create` from an item of an org vault
  without a password when `password` is required, at all when `forbid`, and lifetime and views are capped: a request
  above the cap is refused, not shortened). `device_storage` and PO-4/PO-5 are checked whenever the client loads the
  keys of an org vault (`sync.Engine.LoadVaultKeys`, `SyncVault`). The SSH agents (the CLI's and the desktop app's,
  `internal/sshlocal.Key`) load keys of org vaults with confirmation forced when `ssh_confirm`. The breach check leaves out org vaults when `breach_check` is false. Icons leave out org vaults when `icons`
  is `forbid` (19 IC-4). `idp` is checked with the other keys whenever the client loads the keys of an org vault (24 IP-17). Export
  leaves out org vaults when `export` is false; a single SSH key of one is not saved either (09 SA-17). Items of such a
  vault are moved and copied only to vaults of the same org (04 MV-6). `admin_access` see PO-7.
- PO-7 (admin access, the "visible setting" of konzept 7.6): admins of an org manage people and groups but read no
  vault in which they are not principals (05 AU-4). With `admin_access = true` the org decides, by quorum and visibly
  for every member, that its owners and admins may read and manage every org vault: the client of a vault admin
  grants every owner and admin of the org that is not a principal yet role `admin` in each org vault it administers
  (when it creates the vault and whenever `org reconcile` or offboarding runs), and every client shows the setting
  next to the vault ("the org's admins can read this vault"). Setting it back to false grants nothing new and revokes
  nothing; vault admins revoke as usual (05 §9).
- PO-8 (limits): policies bind honest clients only. A malicious member (or its modified client) holds the vault's
  TK and can do anything a policy forbids with what it reads (export, share by other means, use a software device).
  The storage class is the registering client's claim (DV-2). A malicious server cannot forge or weaken a policy
  (quorum, QR-8) and cannot apply an old policy to a client that has validated a newer one (FR-2), also not through a
  fork of the org log (03 FR-8 (iv) keeps every key the client's branch tightened, PO-10), but it can withhold
  the newest `set-policy` from a client that has not seen it yet (the freshness limit of G7, AN-3). The server does
  not enforce policies; it cannot read them reliably (it cannot verify signatures).
- PO-9 (notification): clients show every `set-policy`, `set-threshold` and role change with its approvers (G9), and
  the current policy in `org policy` and the admin view.
- PO-10 (strictness, 03 FR-7, FR-8): a policy is at least as strict as another in a key when its value is:
  `share_links` allow < password < forbid; `share_link_max_days`, `share_link_max_views` no higher; `min_client` no
  lower; `device_storage` `hardware` or both `any`; `ssh_confirm` true or both false; `breach_check`, `export` and
  `admin_access` false or both true (false keeps passwords, items and admin rights inside); `icons` `forbid` or both
  `allow`; `idp` present when the other is, with the same issuer and client id, a `max_age` no longer and the same
  group (or the other without a group). A key the client does not know (PO-4) is compared by its encoded value and
  whether it is listed in `optional`: any change counts as a tightening, because the client cannot judge it. A fork
  resolution keeps every key that the abandoned branch tightened (03 FR-8 (iv)), and its carry-over takes those keys
  from the abandoned branch's `set-policy` into the kept branch's policy, leaving the other keys as they are.

## 4. Admin views

Everything an admin view shows comes from validated logs, except where marked as a server hint or assertion.

- AV-1 (members): every member with role, group memberships and managed groups, its pin state (PN-1) and, from its
  validated account log, the number of active device authorities by storage class, passkeys and recovery codes, and
  whether an emergency access (12) is set up; it is not a recovery code. Removed authorities do not count.
- AV-2 (invitations): open and recently redeemed invitations (server hint, 05 SH-3) and the accounts waiting for
  admission.
- AV-3 (proposals): the relay proposals with status, change (values before and after, 03 QU-4a), approvers and
  threshold (QR-4). A change the client cannot show offers no approval.
- AV-4 (policy): the current policy with defaults and every key (also unknown ones), the position of the last `set-policy`, `threshold` and whether
  the policy is supported (PO-4, PO-5).
- AV-5 (access matrix): for every org vault whose log the viewer can validate (the server lets only vault members
  read a vault log), the principals with their role, whether they are current org members (OL-5 "former member still
  has access") and the groups they came through (`via`). Org vaults the viewer cannot read are listed by id as "not
  visible" from the server's list of vaults (a hint) only if the viewer is a member; nothing else is claimed about
  them. With `admin_access = true` an owner or admin sees all of them once the grants exist.
- AV-6 (audit): the access records of a vault for its admins (05 §15.3, a server assertion, AU-6).
- AV-7 (UI contract): the desktop contract has an optional `AdminBackend` (`ui/src/backend/types.ts`) with these
  views and the actions approve and withdraw; the UI shows the admin screen only when the backend provides it. The
  desktop bindings implement it (`internal/vaultapp`, OI-111): approving signs only a proposal the last admin view
  showed, and only while the relay serves exactly that payload (a server that swaps the change under the same id gets
  no signature, QU-4); the CLI's `org approve` does the same (`internal/devicelayer.RelayGuard`).
- AV-7a (contacts in the desktop app, OI-8): the desktop contract has an optional `ContactsBackend`
  (`ui/src/backend/contacts-types.ts`): `listContacts` returns every account the device pinned (02 PN-1) with its
  name (the CLI's contact record, else the short account id), its pin (`verified`, `tofu`, `seen`), the time of the
  verification and the safety number of 01 §11 (A11); `verifyContact(account, number)` marks the pin verified only
  when the typed number equals the safety number (whitespace ignored, `sync.Engine.VerifyContact`, as `symbolon
  contact verify`), else it answers `invalid` and changes nothing. The UI shows the own number and asks the user to
  compare it with the contact in person or by a call and to type the number the contact reads out; the members list
  of the admin view offers the same check for a member that is not verified. Adding a contact by handle stays with the
  CLI.
- AV-7b (a contact at the server, OI-8, OI-189): the same dialog checks on request what the server serves for the
  contact (`checkContact`, `sync.Engine.PeerForkOf`): `current` (the served log holds the pin's position),
  `key-changed` (another genesis kid, 02 PN-3) or `uncomparable` (a fork this device's copy does not reach, 03 FR-12)
  with the safety number of the served genesis, or `forked` with the first differing entry, both heads and the
  resolution that holds against the pin. A changed key or an uncomparable fork is re-pinned only with the number the
  contact reads out (`acceptKeyChange`, `sync.Engine.AcceptKeyChange`, as `contact verify --accept-change`); a fork
  moves the pin only to the resolution the check showed, named by its hash, after the UI asked the user to confirm
  with the contact in person or by a call (`acceptContactResolution`, `devicelayer.Session.AcceptPeerResolution`: a
  server that serves another resolution by then gets `invalid`, a branch that does not resolve the fork under 03
  FR-5 `integrity`); the switch is acknowledged in the transparency view in the same step (20 TL-7a). Nothing of
  this happens on a sync.

## 5. Offboarding

`org offboard <org> <member>` is one guided operation (konzept 7.6: "Beim Austritt fallen die Team-Tresore weg").

- OB-1 (steps): (1) remove the member from the org: `remove-member` (quorum if the member is owner or admin; above
  threshold 1 this creates a relay proposal and the operation waits for it, QR-3); its groups drop it (pruning in the
  log); (2) for every org vault in which the member is still a principal and the own account is a vault admin:
  `revoke` and `rotate` (05 §9) with the list of items it could read; org vaults the own account does not
  administer are listed with their admins, who finish them; (3) the rotation list: every item of those vaults with
  SSH keys named by type, fingerprint and `authorized_keys` line (05 §9 step 3, 09 SA-17). The member's own account,
  devices and personal vault are not touched (no admin power over them, konzept 7.6).
- OB-2 (resumable): progress is derived from the validated logs, never from the server's word: a member who is no
  longer in the org log and no longer a principal of an org vault the client administers is done there. The rotation
  list of the vaults already revoked is kept in an encrypted record in the personal vault of the operator (tag
  `symbolon:offboarding`), so that a later run, also on another device, shows it again. Running the command again
  continues where it stopped (waiting for approvals, a vault whose revoke failed) and finally prints the full list.
  Whether a vault needs a record is derived from the validated log as well, not from whether this run revoked: an
  org vault whose last revoke of the member the own account signed, and for which no record of this member exists,
  gets one with every item of the accepted head (05 RV-1; items added after the revocation are included, a safe
  superset). A run that broke off between the revoke and the record therefore does not lose the list (OI-217); a
  vault another admin revoked stays in that admin's records.
- OB-3 (limits): vaults that are not org-owned (an account's own shared vault that it granted to the member) are
  outside the org's reach; the offboarding names those in which the operator is admin as a hint. What the member
  decrypted before is not recoverable (G7: only rotated secrets help).

## 6. Emergency access and the team (spec/12)

- TE-1 (decision): a device that emergency access added to a member's account (12 EA-25) is a device of that account
  like any other. The org's policy binds it unchanged: `device_storage = "hardware"` excludes it unless it registered
  with storage class `hardware` (the CLI registers `software`, so the CLI never uses the vaults of such an org),
  `min_client`, share links, export, the SSH agent and the breach check apply as for every device (PO-6). There is no
  exception for emergency devices: a policy that admitted them would be a way around the policy for anyone who holds
  `k` shares. An org that must keep a vault available when a member is gone does so by its own means (a second admin
  of the vault, `admin_access`), not through the member's emergency access.
- TE-2: until it is confirmed the emergency device is read-only and cannot propose or approve (QR-5a). Once confirmed,
  it acts as the member's account: its approvals count as that member's. Other members see the activation only in the
  member's account log (an `add-authority` signed by an emergency authority, 03 AL-14); if the org does not want a
  trustee to act for an owner or admin, it demotes or removes the account by quorum (OL-6).

## 7. Optional external CA (specified, not implemented)

- OC-1: an org MAY name a CA with `set-ca {ca: bytes | null}` (quorum); members' memberships then carry a certificate
  `ca_cert` in `add-member` that binds (org id, account id, genesis kid) under the CA's key, issued by the
  organisation's own offline CA (konzept 7.6). Clients would accept a membership for key material (OL-4) when the
  certificate verifies, in addition to or instead of `tofu` pins.
- OC-2: until the format and the trust decision (a CA instead of pins, or in addition) are fixed together with the
  broker of phase 4 (SSH and PKI certificates use the same CA handling), `set-ca` and `ca_cert` are rejected with
  `logs.ErrNotSupported`: an org that tried to rely on a CA fails closed on every client (OI-110).

## 8. Temporary grants, access requests, break-glass

Grants with an expiry, signed access requests and break-glass (pre-authorised emergency grants released by a vault
admin's client after a waiting period unless vetoed) are specified in [15-temporary-access.md](15-temporary-access.md)
(TG-, AR-, BG- rules, model M11). They are team features: requests and break-glass apply to org-owned vaults only.
