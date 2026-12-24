# 03 Signed logs

Draft 1. Three kinds of append-only, hash-chained, signed logs carry all trust-relevant state: **account** (a sigchain
of authorities, review C1), **org** and **vault**. Group logs of draft 0 are removed: groups are expanded on the client
into direct grants (review D). Clients replay a log from genesis (or from a state they validated earlier, 07) and
derive the current state. The server only stores and serves entries.

## 1. Entry format

```
Entry = {
  v:          1,
  g:          1,                                              # generation (01 §1.1): hash and encoding of the entry
  log:        { kind: "account" | "org" | "vault", id: id },   # account id, org id or vault id
  seq:        uint,                                           # 0 for genesis, then strictly +1
  prev:       hash | null,                                    # entry_hash of seq-1; null only for genesis
  time:       uint,                                           # author's clock, informational (EN-5)
  type:       text,
  body:       map,                                            # schema per type, unknown keys rejected
  ?signers:   [ { account: id, ref: LogRef } ],               # org and vault logs only (§7), sorted by account
  ?org_ref:   LogRef,                                         # vault logs of org-owned vaults only (§5)
  ?proposal:  { id: id, expiry: uint },                       # quorum entries only (§8)
  sigs:       [ SignerSig ]                                   # ≥ 1, strictly ascending by kid
}
EntryCore  = Entry without the key "sigs"
entry_hash = H(LABEL("log-entry") ‖ CBOR(EntryCore))           # review H2: signatures are not hashed
sig        = Sign(signer, "log/" ‖ log.kind, EntryCore)        # quorum entries: §8
```

Because signatures are outside the hash, a third party cannot change `entry_hash` by adding, removing or re-encoding
signatures, and two clients that saw different signature sets still agree on the chain. The signature set is still
validated strictly (LV-5, LV-6).

## 2. Generic validation (every client, every entry)

- LV-1: the entry decodes strictly (EN-1…EN-6, ≤ 1 MiB); `v` is in the client's allow-list (§2.1, checked before the
  strict decoding); `g` is a generation the client implements (01 GN-5; an unknown `g` is `logs.ErrUnsupportedVersion`
  with `crypto.ErrGeneration` as its cause, checked with `v`, so it reaches the same "update needed" path)
  and, after a `set-generation` in the log of the account concerned, not lower than it (AL-16); `log` equals the log
  being replayed. In generation 1 every entry has `g = 1`. Each signature is checked under its signer's bundle and
  that bundle's generation (01 GN-3).
- LV-2: genesis has `seq = 0` and `prev = null`; every other entry has `seq` = previous `seq` + 1 and `prev` =
  `entry_hash` of the previous entry.
- LV-3: `type` is valid for `log.kind` and the current state (for example not while a rotation is pending, §4.3);
  `body` matches the type's schema exactly; `signers`, `org_ref` and `proposal` are present exactly when this section
  requires them.
- LV-4: `sigs` is non-empty and strictly ascending by `kid` (bytewise), which excludes duplicates.
- LV-5: every signature verifies (01 §6, both components) under the bundle that the signer-resolution rules of this log
  kind assign to its `kid` in the state after entry `seq − 1` (§4.1, §7).
- LV-6: the set of signer kids is **exactly** an authorised signer set for the type: every required signer is present
  and no signature from an unauthorised key is present (review H2). For quorum types every signer is an authorised
  admin or owner and their number is ≥ the threshold (§8).
- LV-7: all text is NFC (EN-4): the entry's `type` and every text string of its body, map keys included, at any
  nesting depth (checked with `core/text` before the type-specific rules; identifiers and hashes are byte strings).
- LV-8: the type-specific rules below hold.
- LV-9: the entry is applied to the state.

Any failure stops processing of this log with a typed error (`logs.ErrMalformed`, `logs.ErrChain`,
`logs.ErrUnauthorised`, `logs.ErrSignature`, `logs.ErrFork`, `logs.ErrRollback`, `logs.ErrBinding`,
`logs.ErrAnchorPending`, `logs.ErrStaleIdentity`, `logs.ErrEnvelope`, `logs.ErrTKCommit`,
`logs.ErrUnconfirmed`, `logs.ErrUnsupportedVersion`). The client shows an integrity warning
(for `logs.ErrUnsupportedVersion`: "update needed", EV-2) and does not use state derived after the last valid entry.

### 2.1 Format versions (OI-154)

- EV-1 (writers): `v` is the lowest entry format version that defines the entry's type and every key of the entry
  and of its body (EV-3), and at least the writer's built-in minimum (EV-4). An entry that uses nothing a later
  version added keeps the lower version, so a client that predates an addition stops only at entries that use it.
- EV-2 (readers): the allow-list is the client's built-in minimum up to the highest version it implements. A `v`
  above it is `logs.ErrUnsupportedVersion` ("update needed"), found before the strict decoding, so that keys and
  types a later version adds never reach it; a `v` below it as well (G5). A `v` the client implements whose format
  does not define the entry's type or a key (unknown, or added by a later version than `v`) is `logs.ErrMalformed`:
  the writer claimed a format the reader knows completely, so this is an integrity failure, not a newer client.
  Both stop the log (fail closed, 15 TG-3). `logs.ErrUnsupportedVersion` is not evidence that an entry is
  authentic: `v` is checked before signatures, so a server can serve such an entry as it can serve any invalid
  one; a client that is the newest release shows it as an integrity failure.
- EV-3 (versions): version 1 is the format of this document without the additions below. Version 2 adds the keys
  `until` and `request` of `grant` and the types `breakglass` and `end-breakglass` in vault logs (spec/15). From
  1.0 on, every type or body key added to a known log kind comes with a new version (the entry formats are frozen
  otherwise); a new log kind or a changed meaning of an existing key is a new version as well. Version 3
  (OI-308) adds the key `head` to `revoke`, `rotate`, `set-role`, `resolve-fork` and `anchor` in vault logs (§5.1); an
  older client stops at such an entry with `logs.ErrUnsupportedVersion`. All devices and machines of a vault must
  therefore be updated before one of them writes such an entry (docs/betrieb.md).
- EV-4 (minimum): the lower bound of the allow-list is the client's built-in minimum (07 CS-1). A forced migration
  (R6) that retires a format raises it in a release; writers then write at least it. `min_version` of the account
  log (AL-7) makes a client that does not implement it stop and ask for an update; it does not reject entries with a
  lower `v`, because `v` names the lowest version that defines the entry (EV-1), not the writer's.

## 3. Freshness and forks

- FR-1: clients persist per log the highest validated `LogRef` (high-water mark, HWM) and the entries themselves (07).
- FR-2: a served log that ends below the HWM is a **rollback** (`logs.ErrRollback`): the client keeps its own state,
  does not regress and warns. A served entry at `seq ≤ HWM.seq` whose hash differs from the client's copy is a
  **fork** (`logs.ErrFork`). One rollback is explained by the server: an account that is invited again to an org it was
  removed from reads the genesis alone (05 SH-3, `sync.ErrInvited`).
- FR-3: device pairing hands the HWMs to the new device (05 §3, 07 §5). Own devices cross-check heads and HWMs from
  phase 1 (07 §7); a device that joined without pairing must have its head confirmed (07 §4).
- FR-4 (account log fork): the client stops all writes for the account, shows both entries at the first differing
  `seq` with the names of their signing authorities, and requires a recovery code to resolve (05 §5). Resolution is the
  entry `resolve-fork` (§4.2).
- FR-5 (security review of phase 1): a client never switches branches on its own; a fork stays a hard stop (FR-4)
  even when the served branch carries a `resolve-fork`. Only the user, on this device, after the client showed both
  entries at the first differing seq `f` with their signers, can accept a served branch B (`logs.AccountLog.Resolve`,
  `account.Device.AcceptResolution`, `sync.Engine.AcceptResolution`). The client's own branch A is its acknowledged
  copy. B is accepted only if all of the following hold, otherwise the copy is unchanged (`logs.ErrFork`):
  - B replays from genesis (LV, AL) and contains a `resolve-fork` whose `abandoned` is **exactly** A's entry at `f`;
  - its signer is a recovery authority that is **active at A's head** (never removed in A) and was active after
    `f − 1`;
  - no entry of B from `f` to B's head is signed by an authority that A lists as removed (formal finding F3: not
    only up to the `resolve-fork`);
  - every `remove-authority` of B from `f` on that removes an authority active at A's head is signed by an authority
    active at A's head (05 §5 therefore has the recovery authority sign the removals);
  - no authority whose kid A lists as removed is active on B in the state after the first `rotate` after the
    `resolve-fork` or after any later entry (after B's head while B has no such `rotate` yet): the resolution carries
    A's removals over (05 §5 step 4, formal finding F3).

  The client then discards state derived from A after the fork point and replays B. It keeps its high-water mark
  check (the mark must be held by its copy before the switch) and records the switch in the client state (07 §2,
  `switches`). A is the copy the client persists with its high-water mark (07 CS-13), so the comparison also holds
  after a restart (CLI `symbolon fork`, OI-40). The served branch is validated from genesis before its entry at `f`
  and its signers are shown, so that the server cannot present an entry with made-up signers (`sync.Engine.
  AcceptResolution`). Org and vault logs that A's rotations re-anchored (05 §6 step 5) keep marks on entries signed
  at positions of A; the syncs after the switch drop them under FR-9 (OI-65). Every authority that A lists as removed stays
  **distrusted** on this device (`account.Saved.Distrust`): its rotations never seal an AK to it, a served entry
  signed by its kid is refused (`logs.ErrUnauthorised`, also when the kid is re-added under another id, which AL-2
  allows) and an AK delivered by an entry it signed is not adopted (`logs.ErrEnvelope`).
  Without these conditions a removed authority (a stolen device, a used recovery code) and the server could make
  up-to-date clients switch to a forged branch that re-activates the removed authority, removes the owner's devices
  and installs an attacker identity (`TestRule_FR_ResolveForkRemovedAuthority`). Without the last condition the
  server could withhold a removal from a second device and let the user keep that device's branch, on which the
  removed authority is still active (formal finding F3, `TestRule_FR_ResolutionCarriesRemovals`).
- FR-6 (org and vault log forks, OI-16): a served org or vault log that does not hold the client's high-water mark
  (another entry at or before it: `logs.ErrFork`; a log that ends below it: `sync.ErrRollback`) stops the use of
  that log: the client keeps its state, appends nothing to the log and, when its copy of the log (07 CS-16) reaches
  the first differing seq `f`, shows both entries there with their signer accounts. The client's branch A is its
  copy: the served entries before `f` followed by the copy from `f` on. A client never switches on its own (the
  principle of FR-5): a served branch replaces A only through FR-8 (a resolution its user accepts) or FR-9 (its own
  abandoned entries after an account switch its user accepted). A fork whose `f` lies before the copy's first entry
  (the copy is bounded) or a log without a copy stays a hard stop; the admins then create a new vault or org and
  grant again.
- FR-7 (resolution of an org- or vault-log fork, 05 §5.1): the entry `resolve-fork` `{abandoned: LogRef}` (VL-10,
  OL-8) is appended to the branch B that the server keeps; `abandoned` is A's entry at `f`. In a vault log it is
  signed by one vault admin, in an org log it is a quorum entry (OL-6). The resolver is a vault admin (org: owners
  or admins) whose device holds A, normally because its own client stopped on A, and who holds the rights on both
  branches (FR-8 (ii)). After the `resolve-fork` it appends the carry-over, so that B keeps every restriction A
  has at its head (FR-8 (iv)): for every account whose rights A reduced (FR-8 (iii)) and that holds more rights on
  B, a `revoke` or `set-role` (vault) or a `remove-member` or `set-role` (org) that leaves it at most the rights of
  A's head (a `revoke` when B's `until` of the account is later than A's: a `set-role` keeps it, 15 TG-2); in a
  vault log an `end-breakglass` for every setup A ended that is active on B; in an org log a `set-group` per group
  that still lists a member or manager A removed from it (without them and without the accounts the carry-over
  removes before it) and a `set-policy` when B's policy is less strict than A's in a key A tightened (B's policy
  with those keys taken from A's `set-policy`, 13 PO-10); in a vault log then a `rotate` (the `resolve-fork` sets
  `pending_rotation`: members of A may hold TKs that B never gave them). A threshold A raised makes the
  `resolve-fork` a relay proposal (FR-8 (ii) needs A's threshold of signers, QU-5) even when B's threshold is 1; B's
  admins then carry the threshold and the other restrictions over as separate changes. The relay appends at B's
  threshold, so when A's threshold exceeds B's by more than one, B's admins raise B's threshold first. The
  principle is that of FR-5 (v), (vi): a resolution never widens rights or relaxes a restriction without the user
  seeing it; the carry-over re-appends what A restricted. Only the branch the server serves can
  be kept, since the server appends to one log; keeping the other branch requires the operator to restore it on the
  server, after which the roles of A and B swap. By §5.1 the `resolve-fork`, the
  `revoke` and `set-role` to read of the carry-over and the `rotate` name the end of B's head chain (04 HD-12).
  Personal vaults have no `resolve-fork` (VL-2): their only signer
  is the owner's identity, so a fork of a personal vault comes from an account-log fork and is handled by FR-9.
- FR-8 (accepting a resolution): with `f` and A as in FR-6 and B the served log, the client switches the log to B
  only when its user accepts on this device after the client showed both entries at `f` with their signers, every
  entry of A from `f` on with its type and signers (B lacks them all), the accounts whose rights A reduced, A's
  other restrictions, the accounts that held rights only on A and, when A raised the threshold, B's quorum entries
  from `f` on that fewer owners or admins signed than A's threshold (B's admins made them under B's threshold; they
  are shown, not refused, since B's members could not know A's threshold) (`sync.Engine.AcceptLogResolution`), and
  only if all of the following hold (otherwise the copy is unchanged, `logs.ErrFork`):
  - (i) B replays from genesis (LV, VL or OL) and contains, at a seq `≥ f`, a `resolve-fork` whose `abandoned` is
    **exactly** A's entry at `f`;
  - (ii) its signers hold the rights on A as well: the signer of a vault log's `resolve-fork` is an admin in A's
    state after `f − 1` and at A's head; of an org log's, the signers that are owners or admins in A's state after
    `f − 1` and at A's head number at least A's threshold at its head;
  - (iii) no entry of B from `f` on is signed by an account whose rights A reduced: whose rights at A's head do not
    cover those after `f − 1`, with the roles ordered none < read < write < admin (vault) and none < member < admin
    < owner (org); rights cover others when their role is at least as high and, in vault logs, for a role their
    `until` (15 TG-1) is not earlier (no `until` is the latest), so a grant A made temporary or shorter is a
    reduction; and no `set-group` of B from `f` on is signed, as manager (OL-3: not an owner or admin in the state
    after its `seq − 1`), by an account that A removed as manager of that group;
  - (iv) carry-over: no such account holds rights on B that A's head does not cover, and B keeps A's restrictions
    that are not roles: no break-glass setup that was active after `f − 1` and that A ended (by `end-breakglass` or a
    grant to the responder, 15 BG-2) is active on B (a new setup of the same responder on B is a decision of B's
    admins); B's threshold is at least A's when A raised it; in every policy key in which A's policy is stricter
    than after `f − 1` or not comparable with it (13 PO-10), B's policy is at least as strict as A's; no member or
    manager that A removed from a group (or every one, when A deleted it) is back in that group on B. Each holds in
    the state after the first `rotate` that follows the `resolve-fork` and after every later entry (vault logs; at
    B's head while B has no such `rotate`), or at B's head (org logs).

  A's roles are taken from the copy's entries without replaying them: they were validated when the client added
  them and are part of its sealed state (07 CS-2), and entries of A whose signers resolve only through an abandoned
  account branch (FR-9) would no longer replay. On acceptance the client moves the mark and the copy to B's head,
  records the switch (07 `switches`, with the log), forgets the TKs of the vault's epochs above the epoch after
  `f − 1` (A's epochs) and drops the vault's head state (FR-10). Unlike FR-5 there is no distrust list: org and vault
  signers hold rights only through entries of the log itself, so an account that held rights only on A holds none
  on B, an account whose rights A reduced keeps the reduction through (iii) and (iv), and a later grant on B is a
  decision of B's admins that every member sees. Without (iv) the server could withhold A's revoke from the
  resolver and keep the revoked admin active on the accepted branch, which then receives the TK of the resolver's
  rotation; without (iii) an entry of the revoked admin on B (a grant to a principal of the attacker) would stand;
  without (ii) the revoked admin could sign the resolution itself (formal model M13, S1–S3). Restrictions that are
  not roles are part of (iv) for the same reason: before, FR-8 compared roles only, so a server that withheld an
  `end-breakglass` from another admin could have a client that saw the veto switch to a branch on which the setup
  was active again and the responder's request released (15 T7), withhold a `set-threshold` so that one admin
  alone signs quorum entries again, or a `set-policy` so that an older policy applied (13 PO-8)
  (`TestVaultForkBreakGlass`, `TestOrgForkThreshold`, `TestOrgForkPolicy`, `TestOrgForkGroups`,
  `TestRule_FR_LogForkRestrictions`). Because (iv) is checked at B's head for org logs and after every entry from
  the rotation on for vault logs, a later relaxation of a carried restriction on B (a re-grant, a lower threshold,
  a looser policy) stops a member still on A until it accepted; members accept before B's admins relax.
- FR-9 (abandoned entries after an account switch, OI-65, OI-189): after the user accepted an account-log resolution
  on this device (FR-5) or moved the pin of another account (FR-12), a sync of an org or vault log that stops under
  FR-6 checks the copy once more: if the served log, fetched from genesis, holds the copy up to `v − 1` and every
  entry of the copy from `v` on is signed only by one switched account (the own, or an account whose pin the user
  moved) at a signer position (SR-2) at which that account's switched log holds another entry (a position of the
  abandoned branch: these entries no longer validate; a position beyond the switched log's head is not enough, it
  may be a newer position not synced yet) and has a type that reduces nobody's rights (`anchor`,
  `rotate` or `grant` in vault logs, `anchor` or `add-member` in org logs), the client sets the mark and the copy back
  to `v − 1` without a `resolve-fork` and validates the served log from there as usual (FR-2). These are the
  re-anchorings of A's rotations (AN-2) and what the user added on A before the fork showed; the server cannot make
  such entries (they carry the switched account's signature) and cannot make the client drop any other: an entry of
  an account that did not switch would be dropped without that account's decision (M13, S4), a dropped `revoke`
  would undo a removal. For another account the decision is its resolution, which FR-12 checked and the user
  accepted. Such a suffix stays stopped (FR-6); the user then resolves the log under FR-7 from this device, which
  holds A, and carries the reduction over. The drops are reported (`sync.Engine.Dropped`; the CLI prints them after
  `symbolon fork accept` and `symbolon contact fork accept`).
- FR-10 (heads after a switch): head chains have no resolution entry. When a vault log switches (FR-8, FR-9), and at an
  account switch whose abandoned entry is at seq `g` for every vault whose head state records an author position of that
  account (07 CS-9 `authors`) with seq `≥ g` (heads written on the abandoned branch: by the device itself, which was on
  it until then, or, at a pin move of FR-12, by the other account), the client drops the vault's head state, its
  in-memory copy and its keys and accepts the served head chain like a client that never saw the vault (07 §8): until
  the gossip of its own devices (07 XC-2) shows a higher head, the server can serve an older head chain of that vault
  (the freshness limit G7). A head-chain fork without a log switch stays a hard stop (HD-2). By 04 HD-11 the served
  chain must satisfy every barrier of B, so it reaches at least the head that the resolution names. Barriers that only A
  holds do not count on B: a head they excluded can become valid there. Keeping them would stop honest vaults after a
  server restore (28 W-B), so the client lists such heads before its user resolves the fork or accepts a resolution
  (`LogFork.Readmitted`). The list of a resolver belongs to exactly the end that its entries name (04 HD-12). If the
  served chain does not validate, the list ends at the first head that cannot be read, and the client says so
  (`LogFork.HeadsErr`): a resolution that names such an end after the confirmation of 04 HD-12 may make heads valid that
  nobody was shown. A member may accept a resolution in that state, or it could never follow one whose resolver
  confirmed such an end.
- FR-11 (limits): a malicious server can still withhold a resolution or the log (denial of service); roll a client
  that has not seen a resolution back to before it (G7); and show different branches to different members for as
  long as their objects never meet (a partition). A member detects a partition through any object of the other
  branch: an entry, head or grant that names a position it cannot validate (FR-2, SR-2, HD-2), the marks its own
  devices exchange (07 XC-2), or an out-of-band comparison of the log head that `symbolon vault fork` and `symbolon
  org fork` show; head gossip with contacts (07 XC-5) would detect it automatically. Entries of an abandoned account
  branch that the server keeps in its single copy of a shared log (instead of dropping them with that branch) stop
  every member that validates the account's accepted branch; no client can remove them, only the operator (the log
  is then a rollback for clients that saw them, which FR-8 and FR-9 handle; OI-188). A fork of another member's
  account log stops the pin of that account (FR-2) until the user moves it (FR-12).
- FR-12 (fork of a pinned account's log, OI-189): a client keeps a copy of the log of every account it pinned (02
  PN-1), the last entries up to the pin's position `seen` (07 CS-16). A served log of a pinned account that does not
  hold `seen` (a fork, or a log that ends below it) stops the pin (FR-2): no signature of that account validates and
  no key material goes to it, so the vaults and orgs that need its log stop as well. A client never moves a pin on its
  own: no sync, no vault or org operation and no key gate (20 TL-8) does. Only the user, on this device, moves the pin
  to the served branch B (`sync.Engine.AcceptPeerResolution`), after the client showed both entries at the first
  differing seq `f` with their signing authorities (resolved on A), the heads of both branches, the `resolve-fork`
  with its signer and the safety number of the account (01 §11), and asked the user to confirm with the contact in
  person or by a call that the contact resolved a fork of its account (the contact's client shows its switch:
  `symbolon fork`). The pinned branch A is the served entries before `f` followed by the copy from `f` on, replayed
  from genesis (LV, AL); it ends at `seen`. B is accepted only if it replays from genesis and every condition of FR-5
  holds with A as the client's own branch (`logs.AccountLog.Resolve`: the `resolve-fork` abandons exactly A's entry
  at `f`, its signer is a recovery authority active at A's head and after `f − 1`, no entry of B from `f` on is
  signed by an authority A lists as removed, removals of authorities active at A's head are signed by one, and A's
  removals are carried over); otherwise the pin is unchanged and the user is not asked (`logs.ErrFork`). On
  acceptance the client moves `seen` and the copy to B's head, records the switch (07 `switches`, with the account's
  log), keeps the pin's state (the genesis kid, and with it the safety number, is unchanged: B is authenticated from
  the pinned genesis like any rotation, PN-2), drops the head states that FR-10 names, lets FR-9 drop the account's
  abandoned entries from org and vault logs, and acknowledges the account's conflicts in its transparency view in the
  same step (20 TL-7a). Limits: A is what this client validated, up to `seen`; entries of A it never saw cannot be
  compared, so a resolution by an authority that the account removed after `seen` passes the check (the freshness
  limit G7: the server could as well have served such an authority's entries as an extension of `seen`, which FR-2
  accepts without a question; the out-of-band question to the contact covers both). Unlike the account's own
  devices, a co-member keeps no distrust list: an authority A removed that a later entry of B adds again (AL-2, signed
  by an authority active on B) is accepted like any addition. A fork before the copy's first entry or a pin without a
  copy (a state written before the copies existed, or a copy shortened by `MaxLogCopies`) cannot be compared
  (`sync.ErrNoCopy`) and stays stopped; the only way forward then is the explicit re-pin of PN-3 (`symbolon contact
  verify --accept-change`, `sync.Engine.AcceptKeyChange`), which takes the served log from genesis after the user
  typed the safety number, without comparing it with A: a user decision, never a sync.

## 4. Account log

### 4.1 State and signer resolution

The state after each entry holds: `account`, `genesis_kid`, account epoch `e`, `ak_commit_e`, the identity bundle per
epoch with the seq at which it became current, the **active authorities** (records by id), the ids of removed
authorities (never re-added), login-only credentials, `min_version`, `personal_vault`, `personal_epoch` and the flag
`pending_rotation`.

- SR-1: in the account log a `kid` resolves to an active authority of the state after `seq − 1`, or, for `genesis` and
  `rotate`, to the identity bundle in the entry's body. No other key signs account-log entries.

### 4.2 Entry types

| Type | Body | Authorised signers (exactly) |
|---|---|---|
| `genesis` | `{account: id, identity: Bundle, authority: AuthorityRecord, ak_commit: hash, personal_vault: id, min_version: uint}` | the identity in the body **and** the authority in the body |
| `add-authority` | `{authority: AuthorityRecord}` | one active authority; an emergency authority only for a device record (AL-14) |
| `remove-authority` | `{authority: id}` | one active authority other than the removed one, not an emergency authority |
| `rotate` | `{epoch: uint, ak_commit: hash, ak_prev: hash, identity: Bundle, identity_wrap: hash, personal_epoch: uint, reason: "removal" \| "recovery" \| "fork" \| "scheduled"}` | one active **device** authority **and** the new identity in the body |
| `set-min-version` | `{min_version: uint}` | one active authority, not an emergency authority |
| `add-credential` | `{credential_id: bytes, name: bytes}` | one active authority, not an emergency authority |
| `remove-credential` | `{credential_id: bytes}` | one active authority, not an emergency authority |
| `resolve-fork` | `{abandoned: LogRef}` | one **recovery** authority that is active now and was active in the state after `abandoned.seq − 1` |

Hashes in bodies are `H(bytes)` of the referenced server-stored wrap blob. AK envelopes are not referenced by entries;
they name their entry instead (AK-3).

### 4.3 Rules

- AL-1 (`genesis`): `body.account = log.id`; the authority has kind `device` and no `bind`; `min_version ≥ 1`;
  epoch is 0; `genesis_kid = kid(body.identity)`. The genesis authority holds `AK_0` locally, so there is no
  envelope.
- AL-2 (records): an `AuthorityRecord` satisfies AU-1 (02 §3) and BV-1…BV-5; its id is neither active nor removed; its
  kid differs from every active authority kid and every identity kid of this log; at most 64 authorities are active;
  a passkey's `credential_id` is unique among active passkeys and login-only credentials.
- AL-3 (`add-authority`): the signer stores `SC(signer → new authority, ctx {op: "ak", account, entry: entry_hash of
  this entry [, pairing]}, {ak: AK_e …})` with the server. Only the recipient can check it; it does so when opening
  (SC-1…SC-6, AK-2, AK-3) and stops if the entry, the sender or `ak_commit_e` do not match (`logs.ErrEnvelope`).
- AL-4 (`remove-authority`): the target is active; at least one device authority remains active; sets
  `pending_rotation`.
- AL-5 (pending rotation): while `pending_rotation` is set, only `remove-authority` and `rotate` are valid. Clients
  that hold a device authority complete a pending rotation immediately (05 §6). Removed authorities still know `AK_e`
  until the rotation is appended; the UI shows the pending state.
- AL-6 (`rotate`): `epoch = e + 1`; the signing device stores one envelope for every authority active after this
  entry except itself, each `SC(signer device → authority, ctx {op: "ak", account, entry: entry_hash of this entry},
  {ak: AK_{e+1}})` (a missing envelope only denies service to that authority); `identity` is a bundle never seen in
  this log (BV-1…BV-5);
  `identity_wrap` references `Wrap(AK_{e+1}, "identity", {account, epoch: e+1, identity: kid}, seed)`; `ak_prev`
  references `Wrap(AK_{e+1}, "ak-prev", {account, epoch: e}, AK_e)`; `personal_epoch` = previous personal epoch + 1.
  Clears `pending_rotation`. The personal vault log MUST then contain a `rotate` to `personal_epoch` signed by the new
  identity (§5); until it does, the personal vault shows "rotation pending".
- AL-7 (`set-min-version`): strictly greater than the current value. A client whose maximum supported version is lower
  stops with `logs.ErrUnsupportedVersion` and asks for an update (G5).
- AL-8 (credentials): `add-credential` names a credential id not in use; `remove-credential` names an existing
  login-only credential. These entries do not trigger a rotation (no key material was ever bound to them).
- AL-9 (`resolve-fork`): `abandoned.seq < seq` and `abandoned.hash` differs from this log's entry hash at
  `abandoned.seq`; sets `pending_rotation`. AL-9 is checked on the branch that carries the entry; whether a client
  on the abandoned branch accepts that branch is decided by FR-5 against the client's own copy.
- AL-10 (removed authorities, review C1): after `remove-authority(X)` at seq `s`, no entry at seq `> s` may be signed by
  X (LV-5, SR-1), and the following `rotate` gives `AK_{e+1}` only to authorities active after it. M4 proves both for clients that have
  seen the rotation (R1–R3); towards fresh clients a removed authority is contained by AL-12 and 07 §4 (finding F1).
- AL-11 (notification, G9): clients notify the user on every `add-authority`, `remove-authority`, `rotate`,
  `add-credential`, `set-min-version`, `resolve-fork`, and (from the version that allows them) `rekey-authority` and
  `set-generation`, naming the signing authority; an `add-authority` signed by
  an emergency authority is shown as "emergency access was used by your trustees" (12 EA-22).
- AL-13 (emergency authorities, phase 3, 12 §2): a record of kind `emergency` carries `emergency` (and only `bind`
  besides the common keys, AU-1) with `2 ≤ threshold ≤ len(trustees) ≤ 16`, `trustees` strictly ascending by account
  id and never the log's own account, `wait` between 259 200 and 7 776 000 seconds; at most one emergency authority
  is active; it is not added by an emergency authority.
- AL-14 (emergency signer, phase 3): an emergency authority signs only `add-authority` of a record of kind `device`
  (the activation entry, 12 EA-25). Any other entry it signs, or an addition of another kind, is
  `logs.ErrUnauthorised`.
- AL-12 (unconfirmed devices, formal finding F1): a device authority that joined through a passkey or recovery
  authority (not through pairing) appends nothing except its own `add-authority` until its head is confirmed (07 §4).
  Other clients cannot tell confirmed from unconfirmed devices from the log; the rule binds the device's own client.

### 4.4 Reserved for a change of generation

These types are fixed now so that format v1 has a place for them; they are valid only from the entry format version
that introduces generation 2 (EV-3). Until then a client meets them only behind a higher `v`, which is
`logs.ErrUnsupportedVersion` ("update needed", EV-2), never `logs.ErrMalformed`. 28 §4 uses them.

| Type | Body | Authorised signers (exactly) |
|---|---|---|
| `rekey-authority` | `{authority: AuthorityRecord}` | the active record with this id **and** the new record in the body |
| `set-generation` | `{generation: uint, ?history: hash}` | one active authority of at least that generation, not an emergency authority |

- AL-15 (`rekey-authority`): the body's record has the id of an active authority of kind `device`, `passkey` or
  `recovery` and is byte for byte equal to it except `bundle` and `bind`; the new bundle is of a later generation the
  client implements and its kid satisfies AL-2. Emergency authorities are not rekeyed (they sign nothing but AL-14 and
  their secret is deleted after the split, 12 §2): their setup is replaced. Machines are not account authorities; they are granted
  anew (28 CM-6).
  - Signers: SR-1 resolves the old kid to the active record and the new kid to the record in the body; each signature
    is checked under its own bundle (01 GN-3). The entry has the new generation.
  - Effect: the bundle is replaced in place. The authority keeps its id, name, AK envelopes of earlier epochs and its
    place in head confirmation. The signers store one `ak` envelope of the current epoch from the old bundle to the
    new one (AL-3, sender = the old kid). `pending_rotation` is not set: the key holder is the same.
  - A passkey or security key derives both bundles from one assertion with two PRF salts (`first` of the old
    generation, `second` of the new, GN-7); a recovery-code set needs its codes, which no device keeps, so in practice
    it is replaced by a new set (28 CM-6). Records with `bind` carry a fresh one for this entry's position (AB-1).
  - Every kid an authority id ever had counts as that authority for AL-10, FR-5 and the distrust list: removing the
    id removes all of them, also on a branch forked before the rekey.
- AL-16 (`set-generation`): `generation` is strictly greater than the account's current generation (initially 1),
  every active authority and the current identity (and with it the personal vault's TK epoch) already have bundles
  of at least that generation, so nobody is cut off and nothing older keeps signing. From the next entry on, writers
  write only objects of at least that generation for this account (entries, wraps, items of its personal vault,
  envelopes addressed to it), and readers refuse entries, bundles and envelopes of a lower generation that appear
  after it (G5). Objects written before it stay readable under GN-4 as long as the client implements their generation
  (28 CM-11). `history` is present exactly when the new generation changes `H` (28 CM-13). It is independent of
  `min_version` (AL-7): a newer generation does not make older entry formats unreadable.

## 5. Vault log

State: `vault`, `owner`, `kind`, current `epoch`, `tk_commit` per epoch, principals (id → principal, role, bundle,
grant epoch, `until`), `pending_rotation`, last `org_ref`, the request hashes named by grants and the active
break-glass setups (15 §3).

```
Owner     = { account: AccountRef } | { org: OrgRef }
Principal = { account: AccountRef } | { machine: id }          # principal id = account id or machine id
Role      = "read" | "write" | "admin"
```

| Type | Body | Authorised signers |
|---|---|---|
| `genesis` | `{vault: id, owner: Owner, kind: "personal" \| "shared" \| "secrets", tk_commit: hash}` | creator's identity |
| `grant` | `{principal: Principal, bundle: Bundle, role: Role, epoch: uint, envelope: hash, ?via: [id], ?until: uint, ?request: hash}` | one vault admin |
| `set-role` | `{principal: id, role: Role}` | one vault admin |
| `revoke` | `{principal: id}` | one vault admin |
| `rotate` | `{epoch: uint, tk_commit: hash, envelopes: [{principal: id, envelope: hash}]}` | one vault admin |
| `anchor` | `{?release: [id]}` | one vault admin (§7, AN-4) |
| `breakglass` | `{responder: AccountRef, role: "read" \| "write", wait: uint, duration: uint}` (15 §3) | one vault admin |
| `end-breakglass` | `{responder: id}` (15 §3) | one vault admin |
| `resolve-fork` | `{abandoned: LogRef}` (FR-7) | one vault admin |

- VL-1 (`genesis`): `body.vault = log.id`; the creator becomes principal with role `admin`. If the owner is an account,
  the signer is that account. If the owner is an org, `org_ref` is present and the signer is an owner or admin of the
  org at `org_ref`. `kind = personal` requires an account owner and that `vault` is the `personal_vault` of its
  account log.
- VL-2 (personal vaults): only `genesis`, `rotate` (with empty `envelopes`) and `anchor` are valid, all signed by the
  owner's identity. TKs are held only in the owner's keyring (TK-2).
- VL-3 (`grant`): the principal is not active; `epoch` is the current epoch; `role` is `read` for machines; for an
  account principal `bundle` is an identity bundle that appears in that account's log (current or superseded, the
  verifier fetches the log from the principal's genesis kid); for a machine `bundle` is the machine's bundle (MK-2);
  `envelope` references `SC(signer identity → bundle, ctx {op: "tk", vault, epoch, principal: id}, {first, tks})`.
  For org-owned vaults an account principal is a member of the org at `org_ref`. `via` lists the groups whose expansion
  produced the grant (informational, §6). A principal id keeps its kind: an id that an earlier grant named as an
  account is granted again only as an account, one named as a machine only as a machine (else `logs.ErrMalformed`;
  review 2026-12-21: the role history of a principal id spans its grants, and a machine that took over the id of a
  revoked account would own that account's former `write` without an account reference for SR-5). Verifiers treat a
  principal without an account reference wherever SR-5 needs one as unauthorised (`logs.ErrUnauthorised`), never as
  a fault.
- VL-3a (how much of a principal's account log, OI-59): a verifier needs an account principal's log only as far as the
  vault log references it: up to the bundle of its `grant` (VL-3), the position of its org membership's `AccountRef`
  (SR-5) and the `ref` of each signature it made (SR-2). It validates whatever the server serves from the pin and its
  copy, exactly as any account log (PN-1, PN-3; FR-2: a log that ends below the verifier's high-water mark is
  `sync.ErrRollback`, another entry at or before it a fork), and never takes the end of a served log for the end of that
  account's log. A former co-member, and a member of a vault the principal has left, is served only a prefix (05 SH-2a,
  SH-2b); for a principal that was revoked before the sharing or its vault membership ended, the prefix holds every
  position the vault log references, so the log of a revoked grantee need not be current (the same holds for a removed
  member of an org log). An account that signed entries or heads of the vault or org stays readable in full (05 SH-2:
  authors), so the copy that AN-1 checks for staleness is never cut short by SH-2a or SH-2b.
  A prefix that is too short fails closed: the granted bundle is not in it (`logs.ErrMalformed`, VL-3) or it ends below
  the high-water mark (`sync.ErrRollback`); more than the prefix is validated as usual (privacy, not security). Nothing
  changes for active principals: the client acts towards them (05 SH-5 grant, RV-1 envelopes) with the current identity
  of its newest validated copy, and a server that withholds a suffix of an active principal's log is the freshness limit
  of AN-3 and G7. The server's `truncated` flag is not trusted and changes nothing in validation.
- VL-4 (`set-role`, `revoke`): the principal is active; at least one admin remains. `revoke` sets
  `pending_rotation`.
- VL-5 (`rotate`): `epoch` = current + 1; `envelopes` sorted by principal id, exactly one for every active principal
  except the signer's own account (which keeps the new TK in its keyring); each envelope is an SC with ctx `tk` for the
  new epoch whose payload carries only that epoch. Clears `pending_rotation`.
- VL-6 (TK reception, review H4): a principal that opens a TK envelope checks the sender (SC-2, SC-5), that the sender
  signed the referencing entry, and `tk_commit` of every epoch in the payload. A mismatch stops with
  `logs.ErrTKCommit`.
- VL-7 (`org_ref`): present exactly for org-owned vaults; non-decreasing along the log; equal to a position in the
  client's validated copy of the org log.
- VL-8 (epochs, G7): new item revisions MUST use the newest epoch (04 IT-6). After `revoke` the admin's client appends
  `rotate` in the same operation; while a rotation is pending, clients show it, and an admin's client completes it
  before it writes anything else (05 RV-7).
- VL-9 (phase 3, spec/15): `until` and `request` of a grant follow 15 TG-1, TG-2 and AR-7 (an account principal with
  role `read` or `write`, `time < until ≤ time + 365 days`, no `set-role` to `admin` while `until` is set, `request`
  unique in the log). `breakglass` and `end-breakglass` follow 15 BG-1 and BG-2 (org-owned vaults only; the state
  holds the active setups by responder, at most 16; a grant to a responder ends its setup). Verifiers never compare
  `until` with a clock (EN-5); what expiry changes is client behaviour (15 TG-5, TG-6). A client that predates these
  keys and types rejects the entry (LV-3), which fails closed (15 TG-3).
- VL-10 (`resolve-fork`, FR-7): not in personal vaults (VL-2); `1 ≤ abandoned.seq ≤ seq`, and if `abandoned.seq <
  seq`, `abandoned.hash` differs from this log's entry hash at `abandoned.seq` (as AL-9; `abandoned.seq = seq` lets a
  resolution follow a rollback directly: the `resolve-fork` is then itself B's entry at `f`); sets
  `pending_rotation`. VL-10 is checked on the branch that carries the entry; whether a client on the abandoned branch
  accepts that branch is decided by FR-8 against its copy.

### 5.1 Entries that name a head (OI-308)

Clients check VL-11, VL-12 and 04 HD-11 and write every entry of VL-11 with `head` (04 HD-12; `core/logs`, `core/items`,
`core/sync`). Reasons and alternatives are in docs/entwurf-kopfbindung.md (German).

An entry that ends a right or an epoch, or releases waiting objects, names the end of the head chain (04 §2) at the
moment it was signed. Such an entry is a **barrier**: 04 HD-11 says which heads it admits, HD-12 what its signer checks,
SY-10 what the server checks.

```
HeadRef = { seq: uint, hash: hash }          # seq and head_hash (04 §2) of a head of this vault

revoke        body = { principal: id, head: HeadRef | null }
rotate        body = { epoch: uint, tk_commit: hash, envelopes: [ … ], head: HeadRef | null }
set-role      body = { principal: id, role: "read", head: HeadRef | null }
resolve-fork  body = { abandoned: LogRef, head: HeadRef | null }
anchor        body = { release: [id], head: HeadRef | null }
```

- VL-11 (`head`): in a vault of kind `shared` or `secrets` an entry of version 3 carries `head` exactly when it is a
  `revoke`, a `rotate`, a `set-role` with `role = "read"`, a `resolve-fork` or an `anchor` with `release`; type, body and
  the vault's kind alone decide it, also when the entry changes nothing (a machine, a principal that already reads). No
  other entry carries it, and none of a personal vault does (04 HD-10: a single author; its `rotate` waits in the journal
  of an account rotation, 05 RB-6, and must not race with a write). `null` means that the chain has no head, never that
  the signer knows none. Along the log `head.seq` never decreases, an equal `seq` has the equal `hash`, and `null` stands
  only while no earlier entry named a head. Otherwise `logs.ErrMalformed`; in the types that do not define the key at all
  (`grant` and the others) and in org and account logs it is an unknown key (LV-3), in version 1 and 2 it is EV-2, all
  `logs.ErrMalformed` too. `hash` is the hash of the named head in that
  head's own generation (01 GN-4).
- VL-12 (transition): an entry of the kinds of VL-11 without `head` (version 1 or 2) is valid only while no earlier entry
  of the log carries `head`; afterwards it is `logs.ErrMalformed`. A client that omits `head` therefore cannot undo the
  protection of a log that has it. A client that cannot write `head` refuses its own such entry before the upload with
  `logs.ErrUnsupportedVersion` ("update needed"): nothing is damaged. For that reason no release may read version 3
  without writing it once another client writes it (waves W2 and W4 ship together).
- VL-11 and VL-12 depend on the log alone. Whether the named head exists is not a question of the log's validity: a
  dispute about heads must not make a removal invalid, and every verifier of the log reaches the same result, also one
  without heads.

## 6. Org log

State: `org`, owner, members (account id → `AccountRef`, role ∈ {owner, admin, member}), groups (id → members,
managers), quorum `threshold`, policy (OL-7), CA (phase 4).

| Type | Body | Authorised signers | Phase |
|---|---|---|---|
| `genesis` | `{org: id, owner: AccountRef, threshold: 1}` | the owner's identity | 2 |
| `add-member` | `{member: AccountRef, role: "admin" \| "member", ?ca_cert: bytes}` | one owner or admin; **quorum** if `role = admin` | 2 |
| `remove-member` | `{member: id}` | one owner or admin; **quorum** if the member is owner or admin | 2 |
| `set-role` | `{member: id, role: "owner" \| "admin" \| "member"}` | **quorum** | 2 |
| `set-group` | `{group: id, members: [id], managers: [id]}` | one owner or admin; or one manager of the existing group if `managers` is unchanged | 2 |
| `delete-group` | `{group: id}` | one owner or admin | 2 |
| `set-threshold` | `{threshold: uint}` | **quorum** | 3 |
| `set-policy` | `{policy: {* text => any}, optional: [text]}` (13 §3) | **quorum** | 3 |
| `set-ca` | `{ca: bytes \| null}` | **quorum** | 4 (13 §7; rejected with `ErrNotSupported` until then) |
| `anchor` | `{?release: [id]}` | one owner or admin (§7, AN-4) | 2 |
| `resolve-fork` | `{abandoned: LogRef}` (FR-7) | **quorum** | 2 |

- OL-1: `genesis.org = log.id`; the owner is the only member, role `owner`. Members pin the org by `OrgRef`.
- OL-2: at least one owner remains; `threshold` is between 1 and the number of owners and admins after every entry
  (13 QR-1): `set-threshold` sets it within that range, and a `remove-member` or `set-role` that would leave fewer
  owners and admins than `threshold` is invalid. The genesis has `threshold: 1`.
- OL-3 (groups, review D): a group is a list of member ids, sorted and unique, all current members. Groups carry no
  keys. Group display names are items in a vault owned by the org. Granting a vault to a group means: the granting
  client expands the group and appends one `grant` per member (with `via`). On `set-group` the client of a vault admin
  adds and revokes the resulting grants in every vault it administers; vault access exists only through vault-log
  grants. There are no nested groups.
- OL-4 (org anchoring, review M2): a client MUST NOT send key material to a principal whose membership it learned from
  an org log unless the org's genesis owner and every signer of the entries that establish that membership
  (`add-member`, and `set-group` for group expansion) are pinned (PN-4) with state `tofu` or `verified` (PN-1:
  accounts only `seen` while validating signatures do not count). A policy MAY require `verified` pins
  (phase 3).
- OL-5: removing a member from the org does not revoke vault grants by itself. The client of each vault admin lists and
  revokes the grants of former members (the UI shows "former member still has access" until done).
- OL-6 (quorum): types marked quorum use the proposal format (§8) in every phase and need `threshold` distinct
  owners or admins in the state after `seq − 1` (QU-2). Clients create such entries with a fresh proposal id, `time`
  their clock and expiry seven days later, and show the decoded change before signing (QU-4). With `threshold = 1`
  one owner or admin appends the entry at once; above 1 the proposal goes through the relay of QU-5 (13 §2).
  Implemented in `core/logs` (`OrgLog.CheckProposal`, `CheckApproval`, `Proposal.Entry`), `core/sync` (`SetOrgRole`,
  `RemoveMember`, `SetThreshold`, `SetPolicy`, `Proposals`, `Approve`, `Withdraw`) and the CLI (`org role`, `org
  remove`, `org propose`, `org proposals`, `org approve`, `org withdraw`).
- OL-7 (policy, 13 §3): the state holds the policy of the last `set-policy` (empty before the first): known keys
  decoded strictly (13 PO-2, PO-3), and whether it is supported (PO-4: no unknown key outside `optional`; PO-5:
  `min_client` ≤ `logs.PolicyLevel`). An unsupported policy does not stop the log; it stops every use of the org's
  vaults (`logs.ErrUnsupportedPolicy`).
- OL-8 (`resolve-fork`, FR-7): `1 ≤ abandoned.seq ≤ seq`, and if `abandoned.seq < seq`, `abandoned.hash` differs from
  this log's entry hash at `abandoned.seq` (as VL-10); no other effect on the state. Whether a client on the
  abandoned branch accepts that branch is decided by FR-8.

## 7. Signer resolution and anchoring (org logs, vault logs, heads)

Objects signed by account identities (org- and vault-log entries, item revisions, vault heads) name the signer's
account-log position, so that every verifier evaluates the same identity.

- SR-2: org- and vault-log entries carry `signers`: one element per signature with the signer's account id and an
  account-log position `ref`. The verifier validates that account's log from its genesis (pinned or learned, PN-1) up
  to at least `ref.seq`, checks `ref.hash` (else `logs.ErrFork` in that account log) and requires the identity current
  at `ref.seq` to have the signature's `kid`. Signatures and `signers` correspond one to one.
- SR-3: per signer account, `ref.seq` never decreases along one log or one head chain (04 HD-6).
- SR-4: the signer's authority in the log (admin, owner, writer) is evaluated in the log's state after `seq − 1`.
- SR-5 (signer binding, security review of AP 2.5): the account log that resolves a signer (SR-2) or a head's author
  must have the genesis kid of the `AccountRef` under which the log admitted that account: in an org log the
  genesis owner or the member's `add-member` (for every signer of a non-genesis entry, quorum entries included); in
  a vault log the principal's `grant`, or the creator in the genesis (for every admin signer and every writer of an
  item or head); the creator of an org-owned vault and an account granted in it must have the genesis kid of their
  org membership at `org_ref`. Otherwise `logs.ErrUnauthorised`. The admitting entry is anchored in the pinned
  genesis (owner `AccountRef`, `OrgRef`), so every signer's identity chains back to a pin. Without SR-5 a server
  could serve a forged account log for an org admin that the verifier has not validated before and sign org entries
  (members, groups, org-owned vault geneses) in that admin's name; OL-4 still kept key material from such members,
  because the forged admin was only `seen` (`TestRule_SR5_SignerBinding`). For vault logs SR-5 held implicitly
  (VL-3 checks the grantee's genesis kid when the grant is replayed, and clients keep one copy per account) and is
  now explicit.
- AN-1 (staleness): if the verifier's validated copy of account A's log shows that the identity A used at `ref` was
  superseded by a `rotate` at seq `r > ref.seq`, the object is accepted only when the same log or head chain contains a
  later object signed by A with `ref.seq ≥ r` (an anchor), or a later entry by another principal that removes A's
  signing rights or releases A (AN-4). If a signer of that entry used a superseded identity itself, A's objects
  are not cleared but wait for that signer's anchor (the obligations pass to it): otherwise a removed authority of
  the signer could make them usable while its own entry waits. Until then the verifier does not use state after
  the object (`logs.ErrAnchorPending`). An entry of
  an org-owned vault whose org log waits for an anchor references org state that may not be used yet: it waits as
  well (`logs.ErrAnchorPending`, rule VL-7), and the replay of the vault log stops before it. Such a prefix is not
  the vault log's own pending state: a client never compares it with its high-water mark (that would be a false
  rollback alarm, FR-2) and builds no entry or head on it (OI-216).
- AN-2 (re-anchoring): after a `rotate` in its account log, A's rotating client appends `anchor` to every org log and
  vault log in which A holds owner or admin rights, and writes a new head (possibly without item changes) in every
  vault in which A holds write (04 §2). It anchors the org logs before the vault logs, also when it resumes an
  interrupted re-anchoring: an org-owned vault validates only against an org log that does not wait for A's anchor
  (AN-1, VL-7). Before anchoring a log, the client compares it with the position it validated
  **before** the rotation (05 §6 step 1). If objects signed with A's superseded identity were added after that
  position, it does not anchor that log and shows them as possible forgeries by the removed authority
  (`logs.ErrStaleIdentity`). A device that joined with a recovery code or the emergency secret holds no older
  position: its position is the one its pre-rotation sync validated after the confirmation (05 §4 step 9, OI-83);
  objects the removed authority signed before that sync are the residual of AN-3. A log for which the client holds
  no position at all is not anchored: every object of the superseded identity after the genesis counts as stale.
  A device that leaves the abandoned branch of an org- or vault-log fork (FR-7, FR-8) shows such objects of the kept
  branch before its user decides, and does not refuse: a refusal would keep the device on the abandoned branch for good,
  since nobody can take the objects away. Entries count from the fork point on, heads after the accepted head, or all of
  them if the served chain does not hold that head (`LogFork.Stale`, `LogFork.StaleHeads`). The entries of the resolution
  anchor the resolver's stale entries; stale heads keep waiting for an anchor (04 HD-3) until another admin removes the
  account.
  A device that leaves the abandoned branch of an account-log fork with its own resolution takes its positions from
  the kept branch, validated before it writes the resolution (05 §5, OI-271); a head chain up to such a position is
  accepted against the account log before the resolution. A head that a device signed itself before it learned of a
  rotation by another own device is such a position as well, also if the device could not read it back before (07
  CS-13b): it signed it as the successor of the chain it had accepted. It accepts the chain up to exactly that head
  against the account log it signed it with, and anchors it; for every other device the head waits (AN-1).
- AN-3 (residual limit): objects that a removed authority signed before the rotation started are indistinguishable
  from legitimate ones. Verifiers that have not seen A's rotation (stale copy, withheld by the server) accept objects
  with the old identity; this is the same freshness limit as G7 (00).
- AN-4 (release, OI-272): an account that holds no right to anchor a log cannot clear its own obligations: in an org
  log one that is neither owner nor admin (a member, also a group manager, or a former member), in a vault log one
  that is not admin (also a former principal). This happens when an owner or admin sets its own role to member or
  removes itself and later rotates, or when a manager's `set-group` was signed before its rotation. Its objects would
  wait forever and stop the log for every member, the account itself included. An owner or admin (vault: an admin)
  releases such accounts with `anchor {release: [id]}`: the ids are sorted and unique, and each names a current or
  former member (vault: principal) of the log (else `logs.ErrMalformed`) that holds no right to anchor in the state
  after `seq − 1` (else `logs.ErrUnauthorised`). The release clears their obligations as a removal by another
  principal does (AN-1); it changes no role. Its validity depends only on the log, never on the verifier's copy of
  the released account's log: a verifier that has not seen the rotation has nothing to clear (AN-3). Why it keeps
  authority: (i) only an account that may anchor signs it (SR-4), so a demoted or removed account releases neither
  itself nor anybody else; (ii) an account that may still anchor cannot be released, its objects keep waiting for its
  own anchor (AN-2) or its removal by quorum (OL-6); (iii) it accepts no more than the releasing admin could already
  accept by removing the account (`remove-member` of a member, `revoke`), which needs no quorum, so it is not a
  quorum type either; every released object passed SR-4 and QU-2 when it was appended, so a quorum entry among them
  carries its threshold; (iv) a release signed with a superseded identity (a removed authority of the admin, with
  the server) clears nothing (AN-1: the obligations pass to its signer). The client of the admin lists the objects a
  release accepts (position, type, signer), asks, and builds the release only on the position it showed (05 §6 step
  6, RV-2b); in a vault log these include all heads that wait for an author holding neither `write` nor `admin` (04
  HD-3, OI-297). Residual: as with a removal, a release accepts objects that a removed authority of the released account forged
  after that account's rotation started; only that account's client holds the position validated before the
  rotation (AN-2) and can tell. The admin decides on what it is shown; until it releases, the log stays stopped
  (fail closed). In a vault log a release names the last head shown (§5.1) and makes no head after it usable (04 HD-11), so
  it covers the list and nothing else. A release without `head` by an older client clears whatever the head chain holds for
  the named accounts until a closing head stands (04 HD-10). Formal models M17 and M20 (spec/formal). Rejected alternatives:
  letting the account append its own anchor without a role (the server mirror
  lets only owners, admins and managers append, SH-1; opening it to every member would let any member stop the log
  with bytes the server cannot check, and a member that removed itself is not served the log at all), and dropping
  the obligation once the signer holds no role (a removed authority of an admin, with the server, could forge entries
  and then a self-demotion, and every verifier would accept them without an anchor).

## 8. Quorum (phase 3, review M1)

```
Proposal = { v: uint, g: uint, log: { kind, id }, type: text, body: map, base: LogRef, proposal: id, expiry: uint,
             time: uint }
quorum signature = Sign(identity, "quorum", { proposal: Proposal, signer: { account: id, ref: LogRef } })
```

- QU-1: a quorum entry carries `proposal: {id, expiry}`; the verifier reconstructs `Proposal` from the entry with
  the entry's `v` and `g`, `base = {seq: seq − 1, hash: prev}` and the entry's `time`, and verifies every signature
  over it together with that signer's `signers` element. `time`, `v` and `g` are in the proposal so that a relayed
  entry cannot be varied by the server (13 QR-8, QR-9): a quorum entry has no other signature that covers them, and
  every reader accepts each `v` of its allow-list (EV-2), so without them one set of approvals would give entries
  with different hashes (review 2026-12-21; changed before the first release, relay proposals keep `v: 1`). A
  proposal whose `g` or `v` the reader does not implement is refused like such an entry (LV-1, EV-2).
- QU-2: signers are distinct owners or admins in the state after `seq − 1`; their number is ≥ `threshold` in that
  state (`logs.ErrUnauthorised` otherwise).
- QU-3: `proposal.id` is unique within the log (no replay of a proposal at another position; `base` already binds the
  position).
- QU-4: a client MUST show the full decoded proposal before signing and MUST refuse to sign or append after `expiry`
  (own clock). Verifiers do not check `expiry` against their clock (EN-5).
- QU-4a (what "full" means): the display names everything the change alters, with the value before it (the state at
  `base`) and after it: the role and the threshold with their old value, for `add-member` the whole account id and the
  first key, compared with the pin (02 PN-1), for `resolve-fork` the abandoned entry, and for `set-policy` every key
  that changes, with the members of structured values, keys the client does not know and the list `optional`. A value
  that is not plain text is shown escaped or by its encoding, never left out. A client that cannot decode or show a
  change this way (`OrgLog.Review` fails, e.g. for an unknown type) says so and MUST NOT sign it. The settings come
  from one table (`logs.PolicyKeys`), from which every front end displays; a test fails when a field of the policy has
  no row in it. The same display precedes the policy that a fork resolution carries over (FR-7).
- QU-5: the server stores proposals and approvals outside the log and relays them (13 §2: `RelayProposal`,
  `Approval`, QR-2…QR-9); any signer may append the entry once the threshold is reached.

## 9. Open points

- OI-3: checkpoint format and whether signed checkpoints speed up new devices.
- OI-16 (closed): fork resolution for org and vault logs is FR-6…FR-11.
