# Surviving mutants

Mutants that survive mutation testing in the strict packages, with a one-line justification each
(docs/engineering.md, testing standard 9). Code is not contorted to kill an equivalent mutant. Line numbers and
mutant ids refer to the state of the tree when a list was last updated; re-run the tool and update the list when a
package changes. The sections "mutonce" and "TypeScript" are maintained; the gremlins sections at the end are the state of
2026-11-22, kept for reference (gremlins is no longer used).

## mutonce

`make mutonce MUTONCE_DIRS="core/<pkg>"` (or `mutonce -j 4 -mem-budget 4G -recheck ./core/<pkg>`; called mutonce before 2026-11-25). Mutant ids
are the ids mutonce prints (`#n`); they change when the production code of the package changes. State: 2026-11-22; core/logs, core/sync and
core/machine re-run on 2026-11-23 after AP 2.5 was completed (SR-5, follow-ups, org roles, OI-41, OI-42), ids of
those packages as of that run; core/logs, core/sync and core/health re-run after AP 3.5 (team).
The entries of core/logs, core/items, core/crypto, core/importer, core/tlog, core/account, core/cbor and
core/sshagent carry the lines and ids of the full run of 2026-11-25 (production code unchanged by the follow-up
tests, except the removed map check in `items.checkShape`, whose ids are those of the re-run), whatever the heading
of their section says.

| Package | Before | After | Survivors after (all equivalent) |
|---|---|---|---|
| core/crypto | 95.8 % (27 of 639) | 98.3 % (723 mutants since CAEAD-GCM and PBKDF2, ids of 2026-11-23); 97.7 % after AP 3.7 (2117 mutants); full run 2026-11-25: 98.2 % → 98.5 % (3092 mutants) | 12; 49 after AP 3.7; 47 |
| core/cbor | 87.8 % (5 of 41) | 95.1 % (also in the full run of 2026-11-25) | 2 |
| core/text | 100.0 % (0 of 9) | 100.0 %; with `Display` (2026-12-24) one equivalent | 0; 1 |
| core/items | 87.5 % (136 of 1091) | 98.3 % (1087 mutants); full run 2026-11-25: 98.3 % → 98.5 % (1715 mutants) | 19; 25 |
| core/machine | 87.4 % (111 of 896) | 97.9 % (909 mutants, 2026-11-23); 97.9 % (921 mutants, 2026-11-26, ids updated) | 19 |
| core/account | 89.3 % (130 of 1217) | 99.0 % (1212 mutants); 99.1 % in the full run of 2026-11-25 (1268 mutants) | 12 |
| core/sync | 92.2 % (183 of 2357) | 98.9 % (3021 mutants, 2026-11-23, after AP 3.5); 98.8 % → 99.1 % (5034 mutants, 2026-11-26) | 32; 60 → 44 |
| core/logs | 91.9 % (196 of 2435) | 97.3 % (2766 mutants, 2026-11-23, after AP 3.5); full run 2026-11-25: 97.6 % → 97.8 % (3380 mutants) | 76; 76 |
| core/sharelink (2026-11-23) | 94.6 % (16 of 297, with core/text) | 98.2 % (283 mutants) | 5 |
| core/health (AP 2.8, 2026-11-23) | 89.8 % (70 of 690) | 98.9 % (637 mutants after AP 3.5, 3 timeouts counted as killed) | 7 |
| core/importer (AP 3.7, 2026-11-23) | 81.4 % (484 of 2613) | 98.4 % (2536 mutants); full run 2026-11-25: 98.4 % → 99.3 % (2538 mutants) | 40 (28 guards and error paths, 12 others; +3 flaky); 17 |
| core/emergency (AP 3.6; 2026-11-26) | 90.7 % (23 of 248) | 97.2 %; 99.3 % (2026-11-26, 274 mutants) | 6; 2 |
| core/tuf (AP 2.10, 2026-11-24) | 86.3 % (120 of 879) | 99.1 % (677 mutants) | 6 (#372 flaky in one run) |
| core/tufpq (spec/16 §10.2, PQ-1, 2026-12-20) | 92.8 % | 98.7 % (236 mutants, one memory-killed) | 3 |
| core/tufpq, core/tuf (review of the hybrid tools: credentials by key id, root password check, strict JSON; 2026-12-20) | – | 97.2 % / 98.8 % | 7 / 11 |
| core/crypto, SSHSIG (AP 2.10, `-diff main`) | 96.5 % (6 of 170) | 100.0 % (170 mutants, one memory-killed) | 0 |
| core/requestlink (AP 3.9, 2026-11-24) | 89.4 % (51 of 479) | 99.4 % (482 mutants, 4 timeouts counted as killed) | 3 |
| core/crypto, CTAP2 primitives (AP 2.3, `-diff main`, 2026-11-25) | 91.2 % (16 survivors) | 98.8 % | 2 |
| core/oidc (AP 4.4, 2026-11-25) | 80.3 % (115 survivors of 584) | 99.7 % (644 mutants, 8 timeouts and 1 memory kill counted as killed) | 2 |
| core/logs, core/sync (AP 4.4, `-diff main`, 2026-11-25) | 100.0 % / 90.4 % | 100.0 % (33 mutants) / 100.0 % (81 mutants) | 0 |
| core/logs, core/sync (OI-272, `-diff main`, 2026-12-02) | 96.4 % (6 survivors) | 97.0 % (167 mutants) | 5 |
| core/logs, core/sync (OI-154, OI-271, `-diff main`, 2026-12-02) | 90.5 % (44 survivors) | 97.9 % (425 mutants) | 9 (4 killed since by tests, 4 equivalent, 1 reported though killed by hand) |
| core/oidc, core/agent, core/sync (OI-240…OI-254, `-diff main`, 2026-12-02) | 99.2 % (3 survivors of 379) | 99.7 % | 1 |
| core/account, core/sync (OI-75 desktop, `-diff main`, 2026-12-02) | 89.7 % (7 survivors) | 96.9 % (64 mutants) | 2 |
| core/tlog, core/sshagent (full run 2026-11-25) | 97.4 % / 99.6 % | 97.4 % (718 mutants) / 99.8 % (542 mutants, 24 timeouts counted as killed, 1 flaky) | 19 / 1 |
| core/tlog (tree and proofs on transparency-dev/merkle, 2026-12-21) | 97.4 % (15 survivors) | 98.8 % (588 mutants, one timeout and one memory kill counted as killed) | 7 |
| core/tlog, core/crypto (C2SP checkpoints, spec/20 §2, `-diff c2sp-spec`, 2026-12-22) | 90.7 % / 93.1 % (37 and 12 survivors) | 95.6 % (390 mutants) / 97.7 % (173 mutants) | 17 / 4 |

Size limits are tested by allocation where the decoder behind a limit rejects the input with the same error: an
oversized input must be rejected without a single allocation, an input of exactly the limit must reach the decoder
(`TestParseLimitsBeforeDecoding`, `TestDecodeLimitsBeforeDecoding`, `TestStoredFileLimitsBeforeDecoding`). Guards
behind which a later check would catch the same attack (the items hash HD-7, the CAEAD AD) are tested with inputs
that defeat the later check (`TestCommittedChainAttacks`, `TestCommittedSnapshotAttacks`, `TestStoredFilesStrict`).

Two guards turned out to be redundant code and were removed instead of being listed: the type and key checks in
`items.isVersion1` (comma-ok with the zero value gives the same result) and the "no head" early returns in
`machine.(*Machine).collect` and `machine.(*Machine).fresh` (the zero value of the lookup takes the same path); on
2026-11-25 also the map-assertion check of `items.checkShape` (a non-map is the nil map, whose length differs from
every key list).

For core/account, core/sync and core/logs the same approach applies. Attack tests build inputs that pass every
other check: a malicious E that registers N's bundle under another id, names a later rotate or an earlier add of
the same kid as the pairing head (`TestPairingFinishGuards`), saved states whose wraps are consistent under a
foreign id (`TestRestoreIdentityGuards`), fork resolutions that violate exactly one FR-5 condition
(`TestResolveGuards`), bodies with an extra key that the strict decoder fills before it reports the key
(`TestVaultGuards`, `TestOrgGuards`), payloads that decode but are not canonical (`TestOpenAKCauses`,
`TestTKPayloadGuards`, `TestNonCanonicalState`), and an org grant on a device without an accepted pin of the
owner (`TestGrantAnchoredPins`, OL-4). Where several checks report the same sentinel, the tests check the exact
error (no wrapped cause), the cause in the chain, or the rule and seq of the `logs.RuleError`. Guards that only
avoid a fetch are tested with a spy transport that fails the fetch a correct engine does not make
(`core/sync/guards_test.go`); size limits by allocation (`TestLimitsBeforeDecoding`).

Further redundant code was removed: in core/account the `len(p.Abandoned) > 0` guard of `ResolveFork` (replaying
no entries gives an empty log), the `new(snapshot)` before the old base is copied over the fresh snapshot, and the
log and acked assignment in `adoptServed` (now `dropPending`), which `AcceptResolution` makes right after; in
core/sync the `fetched` mark at the end of `AcceptKeyChange` (nothing in that operation resolves the account
afterwards); in core/logs the error check in `ForkPoint` (`compare` returns `noFork` with every error), the
`!forked` check in `Resolve` (`ForkPoint` reports 0 without a fork, which the `f == 0` check rejects with the same
FR-5 at seq 0) and the field `AccountLog.abandoned` (written, never read).

### Umgehbare Prüfungen (equivalent)

- crypto/shamir.go:131 `checkShares` #2122 ROR `size == 0` → `size <= 0` (AP 3.6): a length is never negative.
- crypto/caead.go:130 (`caeadOpenBody` since 2026-12-21, formerly :111 #668) and crypto/caeadgcm.go:60 #716 ROR `ConstantTimeCompare(...) != 1` → `< 1`, crypto/code.go:122 #855 ROR
  `ConstantTimeEq(...) != 1` → `< 1`, crypto/ed25519.go:20 #1050 ROR `Equal(...) == 1` → `>= 1`: these functions
  return only 0 or 1.
- items/pad.go:44 #637 ROR `n <= padStep` → `<`: for `n == padStep`, `smallClass(padStep)` and
  `padStep % padStep == 0` are both true.
- items/plain.go:300 #793 ROR `have&required != required` → `<`: `have&required` is a subset of `required`, so it
  is never greater.
- items/shape.go:15 #1085 ROR `len(top) != len(keys)` → `>` (`checkShape`): a map with fewer keys (a non-map is the
  nil map) misses one of `keys` in the loop below, with the same `ErrUnknownFormat`.
- items/state.go:249 #1381 ROR `h.Seq == s.head.Seq` → `<=` and 252 #1387 ROR `h.Seq > s.head.Seq+1` → `!=`:
  `h.Seq < s.head.Seq` returned before, and after the equality check `h.Seq >= s.head.Seq+1`.
- items/trash.go:18 #1692 ROR `p.Trashed > now` → `>=` (`TrashExpired`): for `p.Trashed == now` both versions go on to
  `now - p.Trashed = 0 >= TrashRetention`, which is false.
- machine/machine.go:555 #707 ROR `head.Seq > old.Seq` → `!=` (`fresh`): `head.Seq < old.Seq` returned before.
- account/confirm.go:120 #59 ROR `u.Added != seq` → `<`: `ActiveAt(kid, device, seq)` returns an authority added
  at or before seq.
- account/device.go:404 #262 ROR `match == d.log.Len()` → `>=` and 408 #267 ROR `match < acked.Len()` → `!=`
  (`syncPending`): match counts from `d.acked` while both logs hold the entry, so it never exceeds either length.
- account/device.go:460 #312 ROR `d.acked > s.acked` → `>=` (`Discard`, also listed for gremlins) and #313 → `!=`:
  for equal values both branches give a log with the same entries; `d.acked` never drops below the snapshot's
  while a non-wholesale snapshot exists (only a fork resolution can lower it, and it marks its snapshot wholesale).
- account/device.go:497 #335 ROR `d.akEpoch != d.log.Epoch().Epoch` → `<` (`akCurrent`): for an AK epoch beyond
  the log's, `holds` finds no such epoch and returns false as well.
- account/device.go:506 #340 SBR (`if !ok` in `holds`): the zero epoch's zero `ak_commit` never equals a computed
  commit.
- sync/authority.go:44 #483 SBR (`if !info.Superseded`): for an identity that is not superseded both paths return
  the bundle without superseded flag and rotate position.
- sync/engine.go:191 and 192 SBR (`CheckStored`: the `if !errors.Is(changed, ErrStateChanged)` and its `return changed`,
  OI-324): without them an error still ends at `raw == nil`, which returns the same `changed`, and an unchanged file is
  decoded and compared before the same nil is returned. The branch only saves decoding a state of up to 16 MiB on every
  check.
- sync/gossip.go:233 #1423 SBR (`reachAccount`, zero target): `contains` ignores the zero position, and the own
  account copy of an engine is never empty, so nothing is fetched either.
- sync/gossip.go:293 #1485 ROR `cur.Seq > target.Seq` → `!=`: `cur.Seq < target.Seq` returned before.
- sync/org.go:717 #2539 ROR `replayed.Len() < uint64(len(served))` → `!=` (`anchorPendingOnly`, OI-216): a replay
  never holds more entries than it was given.
- sync/handover.go:89 #1575 ROR `a.Seq < b.Seq` → `!=`: `a.Seq > b.Seq` returned before.
- sync/share.go:145 #2980 SBR, #2985 ROR (own account in `GrantGroup`): the granting account is an admin principal
  of the vault, so the role check skips it as well.
- sync/share.go:429 #3226 ROR `Epoch < cur` → `!=` (`staleHeads`) and sync/org.go:729 #2547 ROR
  (`superseded`): no epoch is beyond the current one.
- sync/share.go:524 #3306 SBR (`if !ok` after `EnvelopeFor`): no envelope hashes to the zero hash, so the lookup
  fails and the loop continues as well.
- sync/share.go:572 #3333 ROR `i >= len(s.list)` → `==`: i grows by one from 0.
- sync/state.go:321 #3533 ROR `len(b)%items.IDSize != 0` → `> 0`: a remainder is never negative.
- logs/account.go:444 #184 SBR, #188 ROR (type check in `resolutionOf`) and 524 #239 SBR, #244 ROR (type check in
  `removalAllowed`): the strict decoder rejects the bodies of other entry types for `ResolveForkBody` and
  `RemoveAuthorityBody` (unknown keys), and the zero values decide the same way (no own entry has seq 0 after a
  fork, the zero authority id is unknown).
- logs/account.go:464 #195 SBR, #201 ROR, 465 #202 SBR (the resolver is a recovery authority) and 467 #196 SBR, 468
  #205 SBR (the resolver was active after f − 1, `checkResolution`): the candidate's replay requires the resolve-fork's signer to be a
  recovery authority active after f − 1 (AL-9), in the prefix both branches share; the own copy's active authority
  with that kid is that same record, unless the own branch removed it, and then `signedByRemoved` rejects the
  resolve-fork itself (the same FR-5 at the same seq `rf`). Kept as stated in FR-5 (defence in depth).
- logs/account.go:721 #423 (`anySigner`), logs/vault.go:358 #2908 (`Append`) ROR `len(e.Sigs) != 1` → `> 1`,
  logs/org.go:358 #1994 (`genesis`) and 437 #2054 (`checkSigners`) ROR `len(rs) != 1` → `> 1`: LV-4 rejects an entry without signatures before, and there is one signer
  element per signature (LV-3).
- logs/account.go:863 #590 ROR `>= MaxActiveAuthorities` → `==`: the count grows by one per add-authority and is
  checked before each, so it never exceeds the limit.
- logs/account.go:1186 #888 ROR `ep.Since <= a.Added` → `<` (`LatestAKDelivery`, listed for gremlins as account.go:933).
- logs/account.go:1209 #898 SBR (`if !ok` after `Find` in `deliveryFor`): the zero seq is the genesis, which is no
  add-authority or rotate, so the switch returns false as well.
- logs/chain.go:31 #1156 ROR `n == 0` → `<= 0`: a length is never negative.
- logs/chain.go:173 #1300 ROR `seq >= c.Len()` → `==`: seq starts at most at the length and steps by one.
- logs/vault.go:864 #3394 SBR, #3404 ROR (`n == 0` in `checkTKs`): for an empty list n − 1 wraps to 2⁶⁴ − 1, which
  `epoch − First` never reaches once `First > epoch` is refused (the next check), so the range check returns the
  same TK-3 at the same seq. The `First > epoch` check itself is not equivalent: with `First = 2⁶⁴ − 1` the
  difference wraps to `epoch + 1`, which a list of `epoch + 2` TKs matches (`TestTKPayloadGuards`, "wrapped first").
- logs/vault.go:874 #3421 ROR `n != 1` → `> 1`: n == 0 returned before.
- logs/vault.go:892 #3434 SBR (`if !ok` in `CheckTK`): the zero `tk_commit` never equals a computed commit.

- sharelink/sharelink.go:182 #77 ROR `m.Expires <= m.Created` → `==`: for `Expires < Created` the unsigned
  difference in the next check wraps around and exceeds `MaxLifetime`, so the meta is rejected with the same
  `ErrMeta`.
- sharelink/sharelink.go:261 #146 ROR `(…)%PadBlock == 0` → `<= 0`: the dividend is positive, so the remainder is
  never negative.
- health/estimate.go:156 #167 ROR `classOf(last) != c` → `>` (`sequence`): the classes of a sequence (lower, upper,
  digit) are bordered by symbols on both sides, and the symbol class is the highest of them, so a run that leaves its
  class always ends in a higher class.
- health/estimate.go:178 #190 ROR `len(s) != 4` → `> 4` (`year`): a digit string shorter than 4 is below 1900 (with
  leading zeros as well); the leading-zero case `01999` that needs the check is longer than 4.

- items/sshkey.go:121 #1233 ROR `nPub == 0` → `<= 0` (`Plain.SSHKey`): a field count is never negative.

### Ungetestete Fehlerbehandlung (equivalent)

- machine/cache.go:107 #85 SBR, #110 ROR, 108 #111 SBR (`openCache`) and machine/state.go:225 #888 SBR, #906 ROR,
  226 #907 SBR (`openState`): on a CAEAD failure `crypto.CAEADOpen` returns a nil plaintext, which the next strict
  decode rejects with the same `ErrState`.
- machine/identity.go:115 #149 SBR, #162 ROR, 116 #163 SBR (`openIdentity`): on an unwrap failure the seed is nil
  and `crypto.AuthorityKeysFromSeed(nil)` fails with the same `ErrState`.
- machine/identity.go:244 #250 SBR, #255 ROR, 245 #256 SBR (`DecodeRequest`) and 287 #273 SBR, #278 ROR, 288 #279
  SBR (`DecodeGrant`): `decodeLine` returns nil bytes with every error, which the next strict decode rejects with
  the same `ErrMalformed` (`decodeLine` itself is tested directly in `TestLineGuards`).
- sync/engine.go:430 #1095 ROR `err == nil` → `false` (`adopt`, listed for gremlins as engine.go:388): after the
  envelope that adopted the rotation, further `AdoptRotation` calls return `nil, nil`.
- sync/gossip.go:166 #1359 SBR, #1375 ROR, 167 #1376 SBR (`openGossip`): a failed `CAEADOpen` returns a nil
  plaintext, which `decodeGossipPayload` rejects; the record is ignored the same way.
- sync/org.go:514 #2404 SBR, #2412 ROR, 515 #2413 SBR (`ParseInvitation`): on an invalid character base32 returns
  only the whole 5-byte groups before it, never 64 bytes (no multiple of 5; the 4-byte rest is written only at a
  valid end), so the length check returns `ErrInvalid` as well.
- logs/directory.go:29 #1377 ROR `err != nil` → `true` (`PinAccount`, equal pin): `AddAccount` and `PinAccount` keep
  pins and stored logs consistent, so a log stored under an equal pin passes the second check as well.
- logs/signers.go:114 #2373 ROR `err != nil` → `true` (`verifyAll`): it is only called with exactly one resolved
  signer (vault entries, LV-6; org entries outside a quorum); quorum signatures are verified by `checkQuorum`.
- logs/vault.go:687 #3236 ROR `err != nil` → `true` (machine role in `setRole`): machines hold only role read
  (MK-3, checked at the grant), so a set-role that passes has nothing to change.
- logs/vault.go:865 #3405 SBR: see vault.go:864 above.
- logs/vault.go:893 #3436 SBR: see vault.go:892 above.

- sharelink/sharelink.go:441 #270 SBR, #277 ROR, 442 #278 SBR (`Opener.Open` after `ParseMeta`): `ParseMeta`
  returns the zero `Meta` with every error; its nil id never equals the link's id, so the next check rejects with the
  same `ErrMeta`.
- health/cache.go:103 #18 SBR, #31 ROR, 104 #32 SBR (`openHealth`): as for machine/cache.go above, a failed CAEAD
  yields a nil plaintext, which the strict decoder rejects, so the file is discarded the same way.

- crypto/ssh.go:167 #2255 SBR, #2258 ROR, 168 #2259 SBR and 179 #2248 SBR, #2268 ROR, 180 #2269 SBR (`parseOpenSSHKey`,
  2.11a): `x/crypto/ssh` returns a nil key with every parse error, and `checkPrivate(nil)` rejects it with the same
  `ErrSSHKey` (the passphrase case keeps its own `ErrSSHPassphrase` branch before).

### Team (AP 3.5, ids of 2026-11-23)

- logs/team.go:298 #2607 ROR `o.adminCount(e.Seq-1) > o.thresholdAt(e.Seq-1)` → `!=` (`adminsRemain`): OL-2 keeps the
  number of owners and admins at or above the threshold after every entry (set-threshold, removals and demotions
  check it), so the count is never below the threshold.
- logs/team.go:270 #2581, 292 #2603, 298 #2609, #2610 AOR `e.Seq-1` → `e.Seq + 1`: state
  "after seq − 1" lookups (see the gremlins section "State after seq − 1"): nothing is recorded at `e.Seq` before
  the entry is applied.
- sync/org.go:448 #2362 ROR `o.Threshold() > 1` → `!= 1` (`orgOp`): a validated org has a threshold of at least 1
  (genesis 1, OL-2), so the threshold is never 0.

### Temporary grants, access requests, break-glass (AP 3.10, ids of 2026-11-24)

`make mutonce MUTONCE_DIRS=<pkg> MUTONCE_FLAGS="-diff main"`: core/access 100.0 %, core/logs 99.1 % (2 survivors),
core/sync 99.7 % (1 survivor).

- logs/breakglass.go:134 #1076 ROR `v.openSetups() >= MaxBreakGlassSetups` → `==` (`breakGlass`): the count never
  exceeds the limit, because the check refuses at the limit; both forms refuse exactly the 17th setup (tested).
- logs/breakglass.go:128 #1068 AOR `e.Seq-1` → `e.Seq + 1` (`breakGlass`, the role of the responder): a "state after
  seq − 1" lookup like the others of this section; at append time the state after the last entry is the same.

### Emergency access review (AP 3.6 review, ids of 2026-11-24)

`make mutonce MUTONCE_DIRS="core/emergency core/sync" MUTONCE_FLAGS="-diff main"`: 98.5 % (2 survivors).

- emergency/request.go:249 #268 ROR `len(pick) == k` → `>=` (`subsets`): the recursion adds one share per level and
  stops at `k`, so `pick` never holds more than `k` shares.
- emergency/request.go:212 #243 SBR `secret.Wipe()` (`Combine`): wiping a candidate secret that derived another kid
  has no observable effect in a test; it is kept as hygiene (12 EA-26).

### Fork resolution of vault and org logs (OI-16, OI-65, ids of 2026-11-24)

`make mutonce MUTONCE_DIRS=<pkg> MUTONCE_MIN=95 MUTONCE_FLAGS="-diff main"`: core/logs 99.6 % (1 survivor),
core/sync 98.6 % (6 survivors).

- logs/fork.go:212 #1929 ROR `r.rank == 0` → `r.rank <= 0` (`onlyOwn`): role ranks are indices of validated
  roles, never negative (ids of 2026-12-08, before: fork.go:141 #1650).
- sync/logfork.go:296 #6158 ROR `need > 1` → `need != 1` (`resolveOrg`): a validated org has a threshold of at
  least 1 (OL-2), as #2362 above (ids of 2026-12-08, before: logfork.go:280 #1988).

Restrictions that are not roles and the binding of a break-glass request to its setup (security review 2026-12,
`make mutonce MUTONCE_DIRS="core/access core/logs core/sync" MUTONCE_FLAGS="-diff main"`, ids of 2026-12-08): 97.7 %
(439 mutants), the two above and:

- logs/fork.go:127 #1876 and :426 #2056 ROR `rank == 0` → `rank <= 0` (`covers`, `OrgLog.Carry`): role ranks are
  never negative, as #1929.
- logs/fork.go:540 #2101 ROR `bg.Seq == fk.ended[r]` → `<=` (`endedActive`): the setup A ended is the one in force
  at f − 1; a setup active on B later is that one or one made at a seq ≥ f, never an older one.
- logs/forkteam.go:45 #2158 LCR `e.Proposal != nil && n < threshold` → `==` (`restrict`): the mutant differs only
  for an entry without proposal and with at least A's raised threshold (≥ 2) of signers; such an entry has exactly
  one signer (LV-6).
- logs/forkteam.go:69 #2178 ROR `len(…)+len(…) > 0` → `!= 0` (`restrict`): lengths are never negative.
- logs/forkteam.go:133 #2212 SBR, #2216 ROR and :134 #2217 SBR (`signedAsRemoved`, type check removed or
  weakened): only a set-group may be signed by an account that is no owner or admin (SR-4 with a manager, QU-2);
  every other entry fails the `isAdmin` check below for each signer.

Pending rotation and closing head (OI-309, 2026-12-22, `scripts/mutonce.sh 95` with `MUTONCE_FLAGS="-diff main"`):
core/cbor, core/tlog and core/logs 98.1 % (314 mutants):

- logs/vault.go:285 #3382 ROR `i > 0` → `i != 0` (`RevokedSinceRotate`): the loop counts down by one from the
  length, never below zero.
- logs/vault.go:293 #3394 AOR `v.Len()-1` → `v.Len() + 1`: no role changes after the last entry, so a later
  position gives the same role.

core/sync 99.2 % (380 mutants, `-diff` against the state before):

- sync/store.go:184 #4634 ROR `>` → `>=` (`room`): one byte at a bound that only decides when a vault or tree stops;
  not equivalent, not tested.
- sync/transparency.go:553 #5304 ROR `v.Size == t.View.Size` → `<=` (`scan`): a smaller tree is refused before.
- sync/gossip.go:306 #1577 ERR (`reachOrgLog`): `floor` cannot fail there, since the copy holds both the mark and
  the reported position.

### Other survivors (equivalent)

- sync/emergencyops.go:53 #814 SBR (`SetupEmergency`; formerly :46 #575) `defer secret.Wipe()` (AP 3.6): wiping
  the local copy of the emergency secret has no observable effect in a test; it is kept as hygiene (12 EA-7).
- sync/emergencyops.go:120 #851 SBR, #866 ROR and :121 #867 SBR (`pendingEmergency`): without the check after
  `CAEADOpen` the empty plaintext fails to decode, so the file is `ErrState` all the same and nothing of it is used; only
  the reason in the error differs (12 EA-7).
- crypto/shamir.go:56 `SplitSecret` (inside `Erase` since 2026-12-21: #2222, formerly :54 #2045) AOR `k-1` → `k + 1` (AP 3.6): `split` reads only `k − 1` coefficient bytes
  per secret byte, so extra random bytes are never used.
- logs/account.go:912 `validEmergency` #644 ROR `i < len(p.Trustees)` → `i != len(p.Trustees)` (AP 3.6): the loop
  starts at 1 and runs only for lists of at least two trustees (a shorter list fails the threshold check before).
- health/report.go:258 #434 SBR (`rand.Read` of the per-run reuse key) and 259 #435 SBR (`defer key.Wipe()`): the
  grouping depends only on equality of the tags, not on the key; wiping is hygiene without an observable effect.

- sync/vault.go:137 #4750 SBR (`return false` after `errors.As` in `refused`): without it the zero `refusal` has a
  nil error, which matches neither `ErrForbidden` nor `ErrNotFound`; the result is the same `false`.

- crypto/code.go:72 #795 and crypto/fingerprint.go:14 #1061 ROR `j%codeGroup == 0` → `<= 0`: `j` is
  non-negative, so the remainder is never negative.
- crypto/code.go:73 #801 and crypto/fingerprint.go:15 #1067 ROR `j > 0` → `j != 0`: `j` is non-negative.
- crypto/code.go:78 #806, crypto/fingerprint.go:20 #1072, items/attach.go:131 #282, machine/identity.go:180 #219 ROR
  `i < bound` → `i != bound`: the loop variable starts below the bound and steps onto it exactly (by 1, or by 4 from
  0 to 28).
- crypto/safety.go:22 #1868 ROR `> 0` → `>= 0`: for `a == b` swapping the two identical kids changes nothing.
- crypto/totp.go:64 #2988 ROR `len(s) < digits` → `!=`: `code % 10^digits` has at most `digits` decimal digits.
- cbor/cbor.go:33 #2 SBR `eo.Time = fx.TimeUnix`: `TimeUnix` is the zero value of `fx.TimeMode` (kept for
  explicitness).
- cbor/cbor.go:36 #5 SBR `eo.IndefLength = fx.IndefLengthForbidden`: `fx.CoreDetEncOptions()` already sets it, and
  `Marshal` never emits indefinite lengths (kept so that an fxamacker upgrade cannot relax it silently).
- items/attach.go:146 #301 ROR `i == ref.Chunks-1` → `>=` (`sealChunk`) and 204 #353 ROR
  `index == len(ref.Hashes)-1` → `>=` (`openChunk`): the index is always below the chunk count (`OpenChunk` checks
  it first).
- items/pad.go:31 #618 ROR `c < padStep` → `<=`: the extra iteration `c = padStep` returns `padStep` for
  `n <= padStep`, which the rounding after the loop also returns. #619 ROR → `!=`: `c` steps 256, 1 KiB, 4 KiB onto
  `padStep` exactly.
- items/pad.go:47 #641 ROR `n%padStep == 0` → `<= 0`: `n` is positive.
- items/plain.go:216 #706 SBR, #721 ROR (the `keyFields` flag in `present`): the types that do not allow fields
  (TOTP, file, tombstone) have no field kinds, so the kinds check rejects every field anyway; no type requires
  fields.
- items/state.go:315 #1444 ROR `>` → `>=` (`noteAuthor`): for equal positions the assignment writes the same value.
- machine/identity.go:98 #140 and 118 #150 SBR `defer seed.Wipe()`: `AuthorityKeys.Seed` returns a copy, so wiping
  it is memory hygiene without observable effect.
- account/device.go:393 #255 ROR `match < d.log.Len()`, sync/engine.go:528 #1155 ROR (`notices`), sync/share.go:522
  #3304 ROR, sync/state.go:325 #3539 ROR `i < bound` → `i != bound`: the loop variable starts at or below the bound
  and steps onto it (by 1, or by 16 onto a multiple of 16).
- account/device.go:435 #291 ROR `d.acked == d.log.Len()` → `>=` (`Acknowledge`): head is a position of the log,
  so `head.Seq + 1` never exceeds its length.
- account/device.go:458 #311 SBR (return after the wholesale restore in `Discard`): the code after it assigns the
  same log and acked again (`d.acked == s.acked` then).
- account/device.go:507 #341 SBR: see device.go:506.
- account/device.go:533 #361 ROR `epoch < d.akEpoch` → `<=` (`SetAK`, listed for gremlins as device.go:464).
- sync/authority.go:45 #489 SBR: see authority.go:44.
- sync/gossip.go:234 #1425 SBR: see gossip.go:233.
- sync/handover.go:117 #1601 ROR `>` → `>=` (`mergePins`): for equal ranks the assignment writes the same state.
- sync/org.go:32 #2086 ROR `pinRank(...) > 0` → `!= 0`: the rank is never negative.
- sync/share.go:522 #3303 ROR `seq < v.Len()` → `<=`: `EnvelopeFor` beyond the copy reports no envelope.
- sync/vault.go:183 #4763 SBR (fresh blob map in `syncHeads`): the map is refilled with the blobs of the accepted
  triples, and only those are ever looked up; old entries only cost memory.
- logs/account.go:328 #101, 1184 #882 ROR `i > 0` → `i >= 0` (`epochAt`, `LatestAKDelivery`, listed for gremlins)
  and #102, #883 → `i != 0`, logs/account.go:442 #182, 470 #208, 488 #222, logs/chain.go:207 #1337,
  logs/signers.go:42 #2317, logs/org.go:691 #2285: the loop variable steps by one onto the bound (down to 0, or from
  a start at or below the length up to it).
- logs/account.go:345 #119 ROR `next < len(epochs)` → `!=`: next is an epoch number plus one, never beyond the
  number of epochs.
- logs/account.go:442 #180 AOR `ab.Seq + 1` → `ab.Seq - 1` and 467 #204 AOR `f - 1` → `f + 1`: listed for gremlins
  (account.go:419, 444).
- logs/account.go:488 #221 ROR `s < cand.Len()` → `<=` (`removalsCarried`): the state after the length is the
  state after the last entry.
- logs/account.go:525 #245 SBR: see account.go:524 above.
- logs/account.go:1210 #899 SBR: see account.go:1209 above.
- logs/signers.go:169 #2400 ROR `o.seq < n` → `<=` (`limit`, listed for gremlins).
- logs/vault.go:259 #2834, 263 #2836 AOR `v.Len() - 1` → `+ 1` (`Active`, `LastEpoch`): a history lookup beyond
  the last entry returns the state after the last entry.
- logs/vault.go:408 #2940, 409 #2941 SBR (epoch and pending rotation of the genesis): a history without a value
  returns the zero value, epoch 0 and no pending rotation.
- "State after seq − 1" lookups, AOR `e.Seq - 1` → `e.Seq + 1` (see the gremlins section): logs/vault.go:513
  #3065, 599 #3146, 715 #3263, 726 #3273, 730 #3280, 774 #3330; logs/org.go:451 #2068, 490 #2100, 494 #2106, 530
  #2139, 560 #2163, 575 #2179, 589 #2191 (`pruneGroups`), 609 #2209, 634 #2230, 665 #2267, 668 #2270, 672 #2273,
  709 #2301.

- items/sshkey.go:139 #1247 ROR `n == 0` → `n <= 0` (`fieldOf`): a counter that starts at 0 and only increases.

- sshagent/agent.go:490 #210 ROR `fwd == 1` → `fwd >= 1` (`(*Agent).bind`, 2.11b; line and id after 2.12): values above 1 are refused
  before (`fwd > 1`), so only 0 and 1 reach the comparison.

### core/agent (AP 4.6, ids of 2026-11-25)

Size limits are tested by allocation (`TestDecodeTrailingAndLimits`), non-canonical and trailing input by the decoders'
own refusals; two guards that a later check covered with the same error were removed (`Check`: an unknown handle is
the zero secret, which allows no host; `Value`: a missing field is the empty value). 347 mutants, 346 killed.

- agent/record.go:52 #281 ROR `len(out) > 1` → `!= 1` (`FindRecord`): `len(out) == 0` returned before, so the
  length is at least 1 and both conditions are the same.

### core/items, agent records (AP 4.6, `-diff main`, ids of 2026-11-25)

Two guards of `ValidAgentHost` and one of `portOK` that later checks covered were removed (an empty name has one
label; `strconv.ParseUint` refuses signs and non-digits). 237 mutants, 229 killed; core/sync (`-diff main`, 94) and
core/machine (12) have no survivors.

- items/agent.go:93 #46 and :129 #79 ROR `i == 0` → `i <= 0` (`AgentRecord.ok`, `hostsOK`): a range index is never
  negative.
- items/agent.go:150 #101, :234 #191, :252 #204 ROR `i < len(x)` → `i != len(x)` (`ValidAgentHandle`, `labelOK`,
  `allDigits`): the index starts at 0 and grows by one.
- items/agent.go:210 #158 ROR `p[0] == '0'` → `<= '0'` (`portOK`): a first byte below `0` makes `ParseUint` fail
  with the same result.
- items/agent.go:228 #181 and :231 #185 ROR `l[…] == '-'` → `<= '-'` (`labelOK`): a byte below `-` is refused by
  `labelByte` in the loop that follows, with the same result.

### core/requestlink (AP 3.9, ids of 2026-11-26)

Decoders and the state carry the failing step's error in the chain (`cause`), so a guard whose input a later check
would reject with the same class is killed by checking the cause (`TestDecoderCauses`, `TestStateCauses`); size limits
are tested by allocation (`TestLimitsBeforeDecoding`) or with authentic ciphertexts of oversized, otherwise valid
plaintexts (`TestFormSizeLimit`, `TestPayloadSizeLimit`). The request-link part of core/crypto (`request.go`) has no
survivors (`-diff main`, 42 mutants).

- requestlink/requestlink.go:213 #82 ROR `t.Expires <= t.Created` → `==` (`checkTerms`): as sharelink.go:182, for
  `Expires < Created` the unsigned difference in the next check wraps and exceeds `MaxLifetime`, same `ErrTerms`.
- requestlink/requestlink.go:338 #206 ROR `(…)%PadBlock == 0` → `<= 0` (`padLen`): the dividend is positive.
- account/ops.go:245 #877 SBR `defer got.Wipe()` (`RecoverySet.Contains`, OI-75): wiping the parsed copy of a typed
  code is not observable; account/ops.go:248 #881 ROR `ConstantTimeCompare(…) == 1` → `>= 1`: it returns only 0 or 1.
- requestlink/requestlink.go:622 #399 ROR `subtle.ConstantTimeCompare(…) != 1` → `< 1` (`Submitter.Open`):
  `ConstantTimeCompare` returns only 0 or 1.

### core/tlog (ids of the run of 2026-12-21, after the tree and proof arithmetic moved to transparency-dev/merkle)

`scripts/mutonce.sh 95 ./core/tlog`: 98.8 % (588 mutants, 7 survivors, all equivalent; 97.4 % with 718 mutants on
2026-11-25, before the library). The verifiers are pinned by inputs only the targeted check refuses (an index beyond
a one-leaf tree with an empty path, `m > n` with a proof the algorithm would accept for the swapped sizes, a proof
that is one hash short), by the reference algorithms of RFC 9162 in `reference_test.go` (every generated proof and
every verdict on mutated proofs is compared with them), the decoders by non-canonical encodings of valid values and
by allocation tests of the size limits (`TestDecoderBoundAllocations`). The bound `len(p) > MaxProof` of the
verifiers refuses a proof the library would refuse as well; it is pinned by allocation (`TestLongProofs`: no
allocation for an over-long proof) and by a valid proof of exactly 64 hashes in a tree of 2^63 + 1 leaves
(`TestMaxProofReached`).

- tlog/tree.go:128 #161 ROR `uint(len(t.levels)) <= id.Level` → `==` (`(*Tree).store`): the compact range reports
  a node of level l + 1 only after one of level l, so the levels grow by at most one per node.
- tlog/view.go:87 #339 ROR `i > 0` → `i != 0` (`checkTag`) and :125 #402 ROR `i == 0` → `i <= 0`
  (`checkConflicts`): loop indexes.
- tlog/view.go:92 #349 ROR `len%32 != 0` → `> 0` (`checkTag`): a remainder of a length is never negative.
- tlog/view.go:190 #467 ROR `len(Conflicts) < MaxConflicts` → `!=` (`add`): the list never grows beyond the cap.
- tlog/view.go:193 #470 ROR `l.Seq > n` → `l.Seq >= n` (`add`): `l.Seq == n` returned before.
- tlog/view.go:344 #561 ROR `len(validated) < len(logged)` → `!=` (`Covers`): the longer case returned before.

### core/tlog, core/crypto, C2SP checkpoints (spec/20 §2; `-diff c2sp-spec`, ids of 2026-12-22)

note.go (core/tlog): most survivors are explicit error checks in front of the comparison that decides anyway: what was
parsed must encode to the same text. They stay, because code that ignores a decoder's error reads like a mistake.

- `parseCheckpoint` :203 #432, #436, #437 (a size that does not parse is 0 or 2^64 − 1; the first encodes differently,
  the second is above the limit), :207 #440, #444 (a root with an invalid base64 digit encodes differently).
- `parseLine` :225 #468, #469, #472, `ParseVerifierKey` :113 #368, #372: the same for the base64 of a line and of a key.
- `originHost` :81 #349, #352, #353: the zero `netip.Addr` prints as "invalid IP", whose space `ValidNoteName` refuses.
- `Origin` :61 #332: `||` → `!=`; a port that does not parse is 0 only without digits, which `url.Parse` refuses.

cosigner.go: `NewCosigner` :31 #18 (`||` → `!=`: no co-signer has a log key, so both cannot hold), `Cosigned` :89 #76
(there are never more times than keys), `Quorum.Check` :127 #117 (K > 0 without co-signers is refused above).

note.go (core/crypto): `ValidNoteName` :72 #1664 (a name is not empty and too long at once), :76 #1682 (no rune is a
control character and "+"), #1684 (U+0020 is a Unicode space), `NoteKey.Verify` :129 #1722 (a line with a time and no
signature does not verify either).

### core/sync, transparency (AP 4.2, `-diff main`; lines and ids of 2026-11-26)

`make mutonce MUTONCE_DIRS=core/sync MUTONCE_FLAGS="-diff main"` over the lines of AP 4.2: 98.9 % after the rebase on b24e3d3 with TL-7a (721 mutants, 8 survivors,
all equivalent). Fault-free paths that only save work (no fetch of an unchanged peer log, no second scan per
operation, no proof for a co-signature of the view's own size) are pinned by transports that fail the call that must
not happen.

- sync/transparency.go:267 #4101 ROR `len(Compact(…)) != len(sorted)` → `<` (`SetWitnesses`): compacting never
  lengthens.
- sync/transparency.go:522 #4305 ROR `i < end` → `i != end` (`leaves`): pages never exceed what was asked for
  (checked), so `i` never passes `end`.
- sync/transparency.go:561 #4348 ROR `h.Size < v.Size` → `!=` (`compareHead`): a larger head returned before.
- sync/transparency.go:609 #4384 ROR `size > old.Size` → `>=` (`newerCosig`): reached only with `size != old.Size`.
- sync/transparency.go:677 #4435 ROR `n <= acknowledged` → `==` (`reachOwn`): `n < acknowledged` cannot happen after
  TL-4a (the acknowledged entries at the start are logged) and the own log only grows within an operation.
- sync/transparency.go:717 #4475 ROR `checked == logged` → `>=` (`monitorPeers`): `SetChecked` bounds the counter by
  the logged entries, and a cut lowers it.

### core/sync, C2SP checkpoints (spec/20 §5; `-diff 78c3603`, lines of 2026-12-24)

98.7 % (318 mutants, 4 survivors):

- sync/transparency.go:805 LCR `||` → `!=` (`cosigned`): one error is not both.
- sync/transparency.go:856 ROR `>` → `>=` (`keepSigned`): a checkpoint of the same size that fits the view is the same.
- sync/transparency.go:1253 ROR `>` → `!=` (`mergeTlog`): a lower generation returned before.
- sync/transparency.go:867 SBR (`prove`, an error that is no alarm): not equivalent, not tested; it differs only when
  the server first refuses the proof and then serves one that contradicts it.

### core/sync (full run, ids of 2026-11-26)

`make mutonce MUTONCE_DIRS=core/sync`: 98.8 % → 99.1 % (5034 mutants, 60 → 44 survivors); the entries for
core/sync in the sections above carry the lines and ids of this run. Killed since the run of 2026-11-25: the error paths of `ApproveEmergency` and `FinishConfirmation` whose
saves the earlier tests failed together with every later save (a store that fails only the saves made inside
`SeeEmergency`, `EmergencyReleased` or `SetStatus`: nothing is released when the first sight cannot be persisted),
the error results of `openRelease` (tested directly), the first failure that `staged` keeps, the fetch after a drop
in `syncVaultLog` (its failure is returned) and the guards of `syncVaultLog` and `syncOrg` that save a fetch (a spy
counts the fetches of the log). Remaining, equivalent:

- sync/emergencyops.go:350 #834 SBR, #837 ROR (`CombineEmergency`, `continue` after a release that does not open):
  `openRelease` returns the zero share with every error, and `emergency.Combine` skips a share of index 0.

### core/logs, release of accounts that cannot anchor (OI-272, `-diff main`, ids of 2026-12-02)

`make mutonce MUTONCE_DIRS="core/logs core/sync" MUTONCE_FLAGS="-diff main"`: 96.4 % → 97.0 % (167 mutants). Killed
since the first run: the sorting in `anchors.waiting` (`TestRule_AN4_WaitingOrder`: obligations that pass to a
superseded releaser keep their earlier positions). Remaining, equivalent:

- logs/signers.go:208 #2438 ROR (`checkRelease`, `i > 0` → `i != 0`): `i` is a slice index, never negative.
- logs/org.go:593 #2193 and logs/vault.go:724 #3319 AOR (`anchor`, role after `e.Seq-1` → `e.Seq+1`): while an
  entry is validated, the role histories hold nothing after `seq − 1`, so the role at `seq + 1` is the same.
- logs/org.go:607 #2201 and logs/vault.go:737 #3326 AOR (`Waiting`, role after `Len()-1` → `Len()+1`): nothing is
  recorded after the last entry; on an empty copy there is no obligation, so the role is never asked.

### core/autotype (ids of 2026-11-26)

`make mutonce MUTONCE_DIRS=core/autotype`: 90.5 % → 98.6 % (221 mutants, 3 survivors). The grammar is pinned by
inputs only one check refuses (a name after an opening byte other than `{` on both sides of it, digits without the
`DELAY:` prefix, a delay of 2^64 + 1 ms that the int arithmetic would wrap to 1 ms without the digit limit, a
sequence of exactly 256 bytes, the digit `9`); `token` is tested directly for its own error results, and a sequence
whose first token is invalid must be rejected without an allocation (a dropped error would make `Parse` re-read the
same input up to the token limit, with the same `ErrSyntax`).

- autotype/sequence.go:96 #139 ROR `values == 0` → `<= 0` (`Parse`): a counter that starts at 0 and only grows.
- autotype/sequence.go:108 #156 ROR `end < 0` → `<= 0` (`token`): `s[0] == '{'` was checked, so `}` is never at 0.
- autotype/sequence.go:134 #186 ROR `s[0] == '0'` → `<= '0'` (`delay`): a first byte below `0` is refused by the
  digit loop with the same `ErrSyntax`.

### core/icons (AP 3.11, ids of 2026-11-26)

`make mutonce MUTONCE_DIRS=core/icons`: 98.4 % (504 mutants, 8 survivors, all equivalent). Guards that a later
check would mirror are pinned by inputs only they refuse (a valid request or response padded to another length, an
unknown key that sorts after the known ones so the decoder fills the struct first, a sealed file of another version,
an origin with `:443`) and the size limits by allocation (`TestResponseGuards`, `TestCacheGuards`); the Punycode
encoder by 81 vectors of Python's codec, one of which reaches the loop bound of `adapt` exactly.

- icons/cache.go:111 #18 SBR, #31 ROR, 112 #32 SBR (`openIcons`): as health/cache.go above, a failed CAEAD yields a
  nil plaintext, which the strict decoder rejects, so the file is discarded the same way.
- icons/host.go:88 #197 ROR `RuneCountInString(s) == len(s)` → `>=` (`isASCII`): the rune count never exceeds the
  byte count.
- icons/host.go:170 #250 ROR `b > 0` → `!= 0` (`punycode`): `b` is a length.
- icons/host.go:174 #254 ROR `h < len(runes)` → `!=` (`punycode`): `h` grows by one from `b ≤ len(runes)`.
- icons/host.go:186 #278 ROR `h == b` → `<=` (`punycode`): `h` starts at `b` and only grows.
- icons/wire.go:140 #450 ROR `len(b)%ResponseBlock != 0` → `> 0` (`DecodeResponse`): the remainder of a length is
  never negative.

### core/crypto, import primitives (AP 3.7, ids of the full run of 2026-11-25)

`make mutonce MUTONCE_DIRS=core/crypto` after AP 3.7: 97.7 % (2117 mutants, 49 survivors, of them 31 in the new files
`argon2.go`, `kdbx.go`, `legacy.go`, `ppk.go`). PPK files are checked against an independent writer in the test
(`ppk_known_test.go`), so that the key derivation, the MAC input and the line format of `ppk.go` are not tested
against themselves. The full run of 2026-11-25 (3092 mutants, 98.2 %, 56 survivors) left more that were not equivalent
and are killed since: the size bound of `CheckPasskeyKey` (legacy.go:164 #1452, #1454, #1456, 165 #1457)
by an allocation test (an oversized PKCS#8 key is refused without an allocation, one of exactly 512 bytes reaches the
parser, `TestCheckPasskeyKey`), the padding bound of `ppkRestOK` (ppk.go:222 #1630 `<` → `!=`) by a MAC-valid file
with 28 bytes after the key, the failure mark of a blob count past the end (ppk.go:328 #1696) by a file whose
`Private-MAC` line directly follows such a count (without the mark it was read as the next field), and the line
wrapping of the test writer (ppk.go:426 #1763, #1766, #1768) by `TestPPKWriteBlob`. Guards and error paths that survive are equivalent:

- kdbx.go:75 #1209 ROR `rounds > MaxAESKDFRounds` → `>=`: a test at exactly the limit would run 2·10⁹ AES block
  operations; the limit above it is tested.
- kdbx.go:133 #1240 ROR `ConstantTimeCompare(...) != 1` → `< 1` (`EqualMAC`): it returns only 0 or 1.
- legacy.go:71 #1342 ROR `len(data)%aesBlock != 0` → `> 0` and 83 #1358 ROR `n == 0` → `n <= 0`: a remainder and a
  byte are never negative.
- ppk.go:143 #1586 and 399 #1745 ROR `version == 2` → `<= 2`, `version == 3` → `>= 3` (`keys`, `ppkKDFOf`), and
  likewise ppk.go:70 #1528 (`ParsePPK`) and 168 #1599 (`macOf`): only versions 2 and 3 get past `ParsePPK`.
- ppk.go:218 #1625, 219 #1627 SBR (`ppkRestOK`, a truncated private blob): the components read as zero values, which
  never match the public key (Ed25519 seed, ECDSA scalar, RSA `Validate`), so the key is refused with `ErrSSHKey`.
- ppk.go:295 #1673 ROR `r.pos >= len(r.lines)` → `==`: the position grows by one line at a time, and `blob` never
  moves it beyond the last line.
- ppk.go:327 #1692 ROR `r.pos+n > len(r.lines)` → `>=`: a blob that ends at the last line leaves no line for the
  field that always follows it (`Private-Lines`, `Key-Derivation`, `Private-MAC`), whose name check then fails.

The other survivors are loop bounds that cannot be passed (argon2.go:225 #158 `index < segments`, 357 #282 and 361
#302 `i < argonBlockLength(/8)`, legacy.go:50 #1321 `i < len(pt)` → `!=`), argon2.go:323 #257 `n < blake2b.Size` →
`<=` (BLAKE2b-512 and a 64-byte BLAKE2b are the same function), argon2.go:358 #285 `i+0` → `i-0`, wiping the AES-KDF
state (kdbx.go:86 #1200), the salsa buffer growing earlier (kdbx.go:221 #1292, #1293) and the random padding of the
test writer `MarshalPPK` (ppk.go:383 #1732: zero padding decrypts and verifies the same).

`MUTONCE_FLAGS="-diff main" make mutonce MUTONCE_DIRS=core/crypto` for WebPush (AP 3.8, `webpush.go`): 96.7 % (mutants of the
changed lines), survivors equivalent:

- webpush.go:121 #3038, #3071, 122 #3072 (`aead.Open` failure → ErrAuth): without the check the nil plaintext of the
  failed open reaches `webPushUnpad`, which rejects it with the same ErrAuth (no delimiter). The explicit check stays.

### core/crypto, test generation (spec/28 CM-17, `-diff HEAD`, ids of 2026-12-21)

`MUTONCE_FLAGS="-diff HEAD" scripts/mutonce.sh 95 ./core/crypto`, with and without the tag `symbolon_testgen`: one
survivor, equivalent:

- authority.go:146 (formerly :141 #407) SBR `defer seed.Wipe()` (`UnwrapAuthority`): `AuthorityKeysFromSeedOf` keeps a copy of the
  seed (`clone`), so wiping the unwrapped buffer changes nothing a caller can see; it shortens the time the seed
  lies in memory twice (as machine/identity.go:98 above).

### core/crypto, CTAP2 primitives (AP 2.3, `-diff main`, ids of 2026-11-25)

Two guards of the first run were redundant and removed (the length of `y` in `CTAPKey.Shared`: with a 32-byte `x`
a wrong `y` makes the point encoding the wrong length, which `ecdh.NewPublicKey` refuses; the protocol-1 key size in
`ctapAESKey`: AES-256-CBC refuses every other size with the same `ErrKeySize`). `CTAPVerify` compares through
`EqualMAC`. The length of `x` is tested with the same 64 bytes split 31 + 33; the protocol-2 key size with a 16-byte
key, which would otherwise panic on the slice.

| Location | Id / operator | Why equivalent |
|---|---|---|
| ctap.go:148 `CTAPDecrypt` (formerly :139) | #943 ROR `len(ct) < aesBlock` → `<=` | with exactly 16 bytes (only the IV) the next check rejects the empty ciphertext with the same `ErrMalformed` |
| ctap.go:174 `ctapAESKey` (formerly :164) | #971 ERR `return nil, ErrKeySize` → `return nil, nil` | the nil key then fails AES-256-CBC's size check with the same `ErrKeySize`; removing the guard is killed (slice panic) |

### core/crypto, PIN of the TPM2 key store (07 KS-19, OI-72; ids of 2026-12-22)

The two survivors of `tpm.go`. The session cryptography of TPM 2.0 is go-tpm's since 2026-12-21
(docs/entscheidungen.md); core/crypto keeps the derivations from the PIN.

| Location | Id / operator | Why equivalent |
|---|---|---|
| tpm.go:36 `tpmAuth` | #3342 SBR `defer k.Wipe()` | wiping the HKDF output after its hex encoding has no observable effect |
| tpm.go:59 `DeriveTPMPIN` | #3347 SBR `defer k.Wipe()` | wiping the Argon2id output after the two derivations has no observable effect |

### core/tuf (AP 2.10; lines and ids of 2026-11-26)

The first run left 120 survivors. Redundant guards were removed (the length check before the hash check of a
referenced file, the "role present" check before the role validation that refuses the zero role, the separate
checks of the base64/hex/armor decoders' errors where a short decode fails later anyway, the format check that
`ssh.PublicKey.Verify` repeats; the canonical encoder joins parts instead of testing for the first element), the
signed data of an SSHSIG is now built from the blob's own fields (as OpenSSH does), so each field check is the one
that refuses a forged field (`forgeSSHSIG` in `core/crypto/sshsig_test.go`), `roleKey` uses `slices.Contains`,
`Latest` iterates in sorted order, and the tests add the
missing boundaries (sizes exactly at the limit, mismatches in both directions, a root replayed under the next
version, a snapshot rollback with the stored targets lost). Remaining, all equivalent:

- client.go:177 #142 (`updateTimestamp`, `ts.Version == old.Version` → `<=`): the case `<` returned `ErrRollback`
  one line before.
- metadata.go:314 #373 (`validateRoot`, `len(m.Roles) > 5` → `!= 5`, flaky by map order): fewer roles always miss
  one, which is the zero role and refused by `validateRole`.
- metadata.go:323 #383 (`validateRoot`, release `Threshold > 1` → `!= 1`): threshold 0 was refused by
  `validateRole`.
- metadata.go:355 #420 (`validateMeta`, `len(m.Meta) > 1` → `!= 1`): an empty meta map yields the zero entry, refused
  by its version.
- metadata.go:389 #463 (`checkFileInfo`, `len(hashes) != 1` → `> 1`): without hashes `sha256Of` sees `""` and
  refuses its length.
- release.go:41 #545 (`versionPart`, `len(p) > 1` → `!= 1`): for `len(p) == 0` `HasPrefix(p, "0")` is false and
  `ParseUint("")` fails.

SSHSIG moved to `core/crypto/sshsig.go` (depguard: `x/crypto/ssh` only in core/crypto); its tests forge every field
with a valid signature over it and emulate FIDO2 signatures (flags, counter).

### core/importer (AP 3.7, ids of the full run of 2026-11-25)

Most of the first survivors were mapping code that the tests ran without checking the result; the format tests now
compare the whole result with a golden text (`golden_test.go`), the KDBX test writer computes the composite key
independently of the code under test, and every rejection test feeds an input that is valid except for the one
property the check guards (`mutants*_test.go`). Redundant guards were removed (a failed frame read now yields the
zero record that every caller refuses; the header-hash, stream-start and block-hash comparisons use
`crypto.EqualMAC`; invalid hex and base64 decode short and fail the length check).

The full run of 2026-11-25 (2538 mutants) scored 98.4 % with 41 survivors; 24 of them, listed here before as
equivalent or not listed, were not and are killed since (`mutants4_test.go`, 99.3 % after): a malformed KDBX 3.1
header (truncated, a repeated field, a cipher id or compression flag of the wrong size, kdbx.go:159, 166, 175, 185) is
refused before the KDF is offered for confirmation (`TestKDBX3HeaderBeforeKDF`); a damaged hashed block stream of KDBX
3.1 is `ErrFormat` even when the inner stream id read after it is unsupported (`open3`, kdbx.go:502, and
`hashedBlocks`, 535–546, also tested directly with `hmacBlocks` and `gunzip`, `TestBlockStreams`); an inner header
field whose length runs past the payload is refused although the bytes after the length read as the end of the header
and a valid document (`inner4`, kdbx.go:445); a stream that ends one byte early is refused when the missing byte is a
zero (`next`, stream.go:188, 189); only `String` and `Binary` elements of an entry are read (kdbxxml.go:54,
`children`); a third part of the KeeTray settings is ignored (kdbxxml.go:370); a path tag of exactly `MaxTag` bytes
stays whole (common.go:109); and the CXF export writes no empty values, no person name without a name and no passkey
with a counter (export.go:245, 259, 262 `>=`, 278). Remaining, all equivalent:

- kdbx.go:244 #1281 SBR, #1307 ROR, 245 #1308 SBR and 248 #1282 SBR, #1311 ROR, 249 #1312 SBR (`open4`, the errors
  of the HMAC block stream and of the decryption): a failed step returns a nil payload, which decrypts to nothing
  (ChaCha20) or fails the decryption (AES), and the empty payload fails `gunzip` or the inner header reader with the
  same `ErrFormat` (KDBX 4 has nothing after the inner header that could report another error).
- stream.go:191 #2324 ROR `s.r.N == 0` → `<= 0` and 205 #2335 ROR `n != 0` → `n > 0`: `io.LimitedReader.N` and a
  read count are never negative.
- importer.go:208 #1107 ROR `r.count() < MaxItems` → `!=` (`room`): the count grows by one, so it reaches the limit
  before it could pass it.
- common.go:133 #391 ROR `b.notesLen > MaxPlain` → `>=` (`note`): notes of exactly `MaxPlain` bytes (counted with
  their separators) already make the plaintext larger than `MaxPlain`, so the item is skipped either way.

Other survivors (equivalent or without observable effect): export.go:175 #909 and 262 #992 (`len(c) > 1` → `!= 1`
with a type key always present), 205 #937 (`len(y) <= 2`: a year of 0 or 1 digits still fails the length check),
kdbx.go:559 #1572 (`len(file) <= 64`: a shorter file is no 64-digit hex key and is hashed either way), onepux.go:162
#2119, #2139 (closing a reader of an in-memory archive), stream.go:316 #2438 (`<` → `!=`: the overflow check keeps
the buffer at most `size`).

Own export (OI-57, OI-102, 2026-12-02; `-diff main`, 396 mutants, 99.7 %): symbolon.go:409 #2836
(`buf.Grow(len(data))` removed: the buffer only grows in more steps). The first run (91.5 %) found counters compared
with `> 0` (now separators), checks that the following refusal made redundant (the header frame read, the code
parse, the header decode of the document, the error check of a writer behind the base64 encoder: removed), and
untested paths (writes after the first error, write errors seen by an attachment's content, an unknown header key
after the known ones, attachment data with a valid prefix or too long; tested in `symbolon_test.go`).

### internal/eso (AP 4.5, ids of 2026-11-24)

`mutonce -j 4 -mem-budget 4G -recheck ./internal/eso` (not a strict package; run for the security-relevant
checks): 84.9 % in the first run, **97.5 %** (755 mutants, 44 timeouts, 19 survivors) after the fixes. Redundant
guards were removed (the length and hex checks of a token hash, the error checks of `SplitHostPort`, of the seed
copies and of an absent reuse entry, the `fresh == 0` case), loops and ranges no longer use comparisons that a step
of one makes equivalent, the reference parser has a single return path, and the tests check messages, boundaries
(exact limits, the first and last character of every range) and a clock that steps back. The 19 survivors are
equivalent or have no observable effect:

- handler.go:163 #215 ROR `len(q) != 1` → `> 1` (`request`): an empty query has no `ref`, which the next check
  refuses.
- handler.go:265 #270 ROR `d > 0` → `>= 0` (`allow`): a zero interval adds zero tokens.
- run.go:213 #476 SBR `ready.Store(false)` (`Serve`): readiness turns off immediately before both servers shut
  down; the health listener closes in the same step, so no probe can observe the window.
- seed.go:55 #659, #660 (`Seed`, the error of `wipe` ignored) and seed.go:114 #713–#715, 118 #710, #717–#719, 128
  #722 (`wipe`, its errors ignored or dropped): `wipe` fails only when the directory cannot be created, listed or
  changed, and then writing the seed into it fails as well (`FileStore.Save` creates a file and syncs the
  directory), so `Seed` returns an error either way.

### internal/broker, internal/broker/job, internal/broker/pgroles, core/crypto (AP 4.1, ids of 2026-11-25)

`mutonce -j 4 -mem-budget 4G -recheck`: core/crypto on the lines of the broker (`-diff main`: `jose.go`,
`scram.go`, `sshcert.go`) **100 %** (213 mutants) after a redundant length check (y of a P-256 JWK, fixed by the
point's length) and a redundant error check (`ParseSSHCertificate`, an error leaves no certificate) were removed and
the tests got the cases that only a single check rejects (a point split 31/33, a zero byte before `s`, a line of
exactly the limit). internal/broker: 82.5 % in the first run, **98.5 %** (2438 mutants, 81 timeouts, 36 survivors)
after the fixes: the token, key-set and policy tests compare the exact reason of every rejection (each check is the
one that rejects), a maximal policy sits on every upper limit, exact sizes are accepted (token, header, key set,
policy, body, response, reference), string comparisons get values on both sides, and redundant guards were removed
(`UseNumber`, the error of `json.Unmarshal` after the strict walk, the `ok` of `jsonString` where an empty string is
refused anyway, the owner `*` check that `checkClaim` already makes, the host-certificate `return`, the vault filter
of the own-key check, the read error of the body, the ticker branch, the size arithmetic of the audit tail).
internal/broker/job **96.9 %** (160 mutants, 5 survivors). internal/broker/pgroles 88.5 % against the test cluster
(not a gate: `-j 2` test processes share one cluster, whose role list is global, so counting and reaping mutants
interfere; the statement tests decide the SQL text). The broker's survivors are equivalent or have no observable
effect:

- audit.go:61 #11 ROR `len(v) > maxAuditValue` → `>=` (`clean`): cutting a value of exactly the limit to the limit
  changes nothing.
- audit.go:137 #61 ROR `n > 0` → `n != 0` (`VerifyChain`): `n` counts records and is never negative.
- issue.go:117–119 #152, #168, #169, #171, #172 (`RefreshPolicy`, resetting the template cache on a new revision):
  the cache key contains the policy hash, so entries of older revisions are never hit; the reset only frees memory.
- issue.go:459 #478 ROR `ref.Field == ""` → `>=` (`caKey`): an explicit field of the CA reference is replaced by the
  kind `ssh-private-key`, which selects the same field of an ssh-key item.
- json.go:22 #503, 23 #504, 45 #533, 64 #546 (an error of the strict walk dropped): the walk stops inside the
  document, so the following `Token` is not `io.EOF` and `checkJSON` fails anyway.
- json.go:68 #550 LCR `lower && k != "jwks"` → `lower == (k != "jwks")`: differs only for `lower == false` and a
  member named `jwks` in a JWK set or a token, where member names are not restricted anyway below that point.
- json.go:92 #567, ratelimit.go:55 #1807 ROR `i < len` → `i != len`: the index grows by one from zero.
- jwks.go:131 #697 SBR `return nil, nil` (`parseJWK`, another curve): without an `alg` the function returns
  `nil, nil` after the switch as well; with an `alg` the key is skipped by `usable` before.
- policy.go:818 #1731 ROR on the sum of the host-certificate options: a sum of lengths is never negative.
- replay.go:35 #1923, #1924, 38 #1927 (`Insert`): the map never grows beyond the capacity, so `>=` and `==` agree;
  sweeping on every insert only costs time.
- jwks.go:251 #793 (`defer cancel()`), run.go:280 #2177, #2198 (closing files): resource releases without an
  observable result in a test.
- run.go:340 #2215 SBR `stopping.Store(true)`, 342 #2217 SBR `wg.Wait()` (`run`): readiness turns off and the
  periodic tasks end immediately before both servers shut down; nothing observes the window.

### internal/machinehost, internal/eso, internal/broker (`-diff integration`, ids of 2026-12-24)

What the machine services share moved to internal/machinehost: 95.8 % (191 mutants, 8 survivors); internal/eso
98.2 % (109), internal/broker 97.8 % (135). The survivors are equivalent or have no observable effect:

- machinehost/files.go:34 #4, #12, host.go:96 #126, 116 #132, 126 #135, source.go:84 #161, 113 #185 (`f.Close()`,
  `defer cancel()`, `res.Body.Close()`): resource releases without an observable result in a test.
- eso/run.go:209 #390, broker/run.go:412 #2707 ROR `code == 2` → `>= 2` (`healthcheck`): the codes are 0, 1 and 2.
- The windows before the shutdown (`ready.Store(false)`, `wg.Wait()`) as in the sections of both packages above.

Not equivalent, without a test: host.go:97 #127 ERR (`Shutdown`, its error dropped), which needs a request that
outlives the 10 seconds.

### core/oidc (AP 4.4, ids of 2026-11-25)

- json.go:50 #95 ERR (`walk`, `return err` → `return nil` in the array loop) and json.go:69 #109 ERR (`walkObject`,
  the same in the member loop): an early return leaves the rest of the document unread, so `checkJSON`'s check for
  trailing data (the next token must be EOF) rejects it with the same `errJSON`; there is no input on which the
  first error is the last token.

### core/oidc, core/agent, core/sync (OI-240, OI-242, OI-244, OI-254; `-diff main`, 2026-12-02)

`make mutonce MUTONCE_DIRS="core/oidc core/agent core/sync" MUTONCE_FLAGS="-diff main"`: 379 mutants, 99.2 % in the
first run; the two survivors of `segment` (core/oidc/token.go, alphabet checked before the size) are killed since by
an oversized segment with a newline. One equivalent survivor:

- sync/engine.go:277 #2106 SBR (`c.Agents = slices.Clone(s.Agents)` in `clone`, OI-240): no code changes an entry
  of `Agents` in place; `decided` builds a new slice, which replaces the list of the working copy.

### core/logs, core/sync (OI-154, OI-271; `-diff main`, ids of 2026-12-02)

`make mutonce MUTONCE_DIRS="core/logs core/sync core/account core/machine" MUTONCE_FLAGS="-diff main"`: 90.5 % in the
first run, 97.9 % (425 mutants) after simplified conditions and further tests; the survivors of `keptServed` for an
empty log and a log shorter than the position by more than one entry are killed since (`TestKeptPositionsFailures`
"vault empty", `TestKeepPositionsFailures` "shorter"). Remaining:

- logs/version.go:86 #4944 ROR and :87 #4945 SBR (`peekVersion`, top-level decoding failure ignored): a failed
  strict decoding leaves no `v` in the map, so the decoding of `v` fails next with the same `ErrMalformed` (LV-1).
- sync/resolve.go:380 #9079 SBR and :381 #9093 SBR (`keptServed`, `!ok` without position): the zero position has
  a zero hash, which no served entry has, so the next check leaves the log out as well.

### core/crypto, core/logs, core/account, core/items: generations and bind over the log position (01 §1.1, 02 §3.4; `-diff main`, ids of 2026-12-20)

`MUTONCE_FLAGS="-diff main" scripts/mutonce.sh 95 ./core/crypto ./core/logs ./core/account ./core/items
./core/crypto/forge`: 96.9 % (162 mutants) in the first run; the generation checks of `Verify` and `SCOpen` (ROR
`!=` → `<`) and the wipe of K_bind in `addRecords` are killed since (`TestVerifyGenerationMismatch`,
`TestSCOpenRejects` "recipient bundle of a lower generation", `TestBindKeysWiped`). Remaining:

- logs/version.go:101 #10443 SBR (`peekVersion`, top-level decoding failure ignored): as #4945 above (the line moved
  with the generation): the decoding of `v` fails next with the same `ErrMalformed` (LV-1).
- account/join.go:56 #637 SBR `defer kb.Wipe()` (`checkDerived`): K_bind is a local value derived for the comparison
  only; wiping it has no observable effect.

### core/cbor, core/crypto, core/account, core/logs, core/sync: review of 2026-12-21 (full runs, ids of 2026-12-21)

Full runs after the hardening of the review of 2026-12-21 (S1–S3, H1, R1-1…R1-10): core/cbor 96.1 % (128 mutants,
after the scan of `scan.go` replaced a second, schema-less decoding),
core/crypto 98.4 % (3273), core/account 98.4 % (1404), core/logs 97.2 % (3868), core/sync 99.0 % (5741). No
survivor lies on a line of core/logs the review changed. Two survivors of core/cbor are the two of the table above
(encoder options for time and indefinite lengths, which no value of the package reaches). New equivalent survivors:

- cbor/scan.go:25 #54 LCR (`&&` → `==`) and #61 LCR (`||` → `!=`) in `b[0] >= 0xe0 && (b[0] < 0xf4 || b[0] > 0xf6)`:
  the mutants differ only for a byte below 0xe0 that lies in 0xf4…0xf6, or for a byte below 0xf4 and above 0xf6;
  neither exists.
- cbor/scan.go:30 #72 ROR `size != shortestSize(n)` → `>`: an argument always fits in the bytes its head gives it,
  so `size` is never below the shortest size (the `!=` form kills the boundary mutants of `shortestSize`).

- crypto/sc.go:114 #1997 SBR `defer clear(raw)` (`SCOpen`), account/ops.go:115 #808 and :146 #832 SBR
  `defer seed.Wipe()` (`LoadIdentity`, `IdentityOf`), ops.go:121 #824 and :152 #849 SBR `id.Wipe()` (keys of a
  kid mismatch), restore.go:172 #1361 SBR `defer kek.Wipe()` and :177 #1363 SBR `defer seed.Wipe()` (`Restore`),
  join.go:173 #728 SBR `keys.Wipe()` (`findRecovery`, keys of another recovery authority): best-effort wiping of
  local values that are not used after the statement (01 §2, R1-8); as #637 above, wiping has no observable effect.
  `AuthorityKeys.Wipe` itself is killed by `TestAuthorityKeysWipe`. After the merge with the test generation
  (2026-12-21) the seeds are unwrapped by `crypto.UnwrapAuthority`, which wipes them itself (authority.go:146, see
  the test generation above); the survivors of `MUTONCE_FLAGS="-diff 597e25f"` on the merged branch are ops.go:117
  and :144 SBR `id.Wipe()`, restore.go:172 SBR `defer kek.Wipe()` and join.go:174 SBR `keys.Wipe()`, the same
  equivalent wipes: 68 of 72 mutants killed (94.4 %), every survivor equivalent.
- sync/authority.go:90 #587 SBR, #590 ROR `e.Type != logs.TypeAnchor` → false, :91 #591 SBR (`releases`): without
  the type check the body of any other entry type is decoded as `AnchorBody`; the strict decoder refuses every
  other body (unknown keys), so the release list stays empty and the result is false as with the check.

### core/crypto/slhdsa (spec/16 §10.1, ids of 2026-12-20; removed 2026-12-21)

The trimmed copy of circl's `sign/slhdsa` and its equivalent mutants are gone: `core/crypto/slh.go` calls circl
itself (docs/entscheidungen.md 2026-12-21). `MUTONCE_FLAGS="-diff haertung-gesamt" scripts/mutonce.sh 95
./core/crypto` over the new wrapper: 100.0 % (42 mutants, no survivor); the error of circl's reader on a short seed
and its context error are pinned by `TestSLHSeedOrder` and `TestSLH`.

### core/tuf, hybrid signatures (spec/16 §10.3–§10.4, ids of 2026-12-20)

`scripts/mutonce.sh 95 ./core/tuf`: 96.0 % (877 mutants) in the first run. The tests of broken hybrid keys reused the
halves of a root key, so the rule against shared halves refused them first; they now use a key that shares nothing
and also call `Key.parse` directly, so the mix rule does not hide a missing check either. The error check after
decoding an SLH signature was removed (`lowerHex` returns nil, which verifies nothing), and so was a map capacity
hint. 99.1 % (872 mutants). Remaining, the five of 2026-11-26 above (lines moved) and three new ones, all equivalent:

- metadata.go:303 #357 ROR `hex.EncodeToString(b) != text` → `>` (`lowerHex`): with the length right, text that
  decodes but is not the encoding differs only by upper-case letters, which sort before the lower-case encoding.
- metadata.go:443 #507 ROR `hybrid > 0` → `!= 0` and :447 #510 ROR `hybrid != len(m.keys)` → `<` (`checkHybrid`):
  `hybrid` counts some of the keys, so it is never negative and never above their number.

### core/tufpq, derivation of the SLH-DSA keys (spec/16 §10.2, ids of 2026-12-20)

`scripts/mutonce.sh 95 ./core/tufpq`: 92.8 % in the first run. Name characters are now a lookup in a constant,
`ParsePassword` folds upper case through the position in a second alphabet, `Groups` is a loop, and the tests add
size limits reached by whitespace, a newline inside an SSH half, a nonce of odd length (`lowerHex` decodes the even
part) and the replacement of the first entry by `Put` (names that sort after it stay). 98.7 % (236 mutants).
Remaining, all wiping secrets that no output depends on:

- tufpq.go:92 #184 and :98 #189 SBR `p.Wipe()` (`ParsePassword`): the parsed prefix of a refused password is
  overwritten before it is dropped; the caller gets nil and an error either way.
- tufpq.go:150 #223 SBR `defer seed.Wipe()` (`DeriveKey`): the HKDF output is cleared after the key pair is made
  from it; the key pair is the same.

After the review of the hybrid tools (credentials name the hybrid key id, the check value of the root password,
`tuf.DecodeStrict`), ids of 2026-12-20: core/tufpq 97.2 %, core/tuf 98.8 % (the survivors of the sections above
with new ids, and):

- tufpq.go:98 #199, :104 #204 SBR `p.Wipe()`, :69 #166 SBR `clear(b)` (`GeneratePassword`), :149 #236 SBR
  `defer clear(b)` and :167 #241 SBR `defer seed.Wipe()`: wiping, as above.
- credentials.go:96 #49 LCR `c.Password != "" && len(…) != HashSize` → `==`: for the empty string the length is 0,
  so both sides are true or the left is false and the right true; the result is the same for every input.
- credentials.go:188 #135 ROR `ConstantTimeCompare(…) != 1` → `< 1`: the function returns only 0 or 1.
- strict.go:20 #891 SBR `return ErrFormat`, :55 #927 and :62 #935 ERR `return err` → `return nil` (`walkJSON`
  errors not passed up): every early return leaves the decoder inside the value, so the end-of-input check of
  line 22 refuses it with the same `ErrFormat`. The tests with the repeated name two objects deep, in an array
  followed by another element and in an array in an array kill the other mutants of `walkJSON`.

### core/sshagent, confirmation cache of unbound logins (SA-18; `-diff main`, ids of 2026-12-08)

`make mutonce MUTONCE_DIRS="core/sshagent" MUTONCE_FLAGS="-diff main"`: 95.0 % (20 mutants, 19 killed). Remaining:

- sshagent/agent.go:705 #351 LCR `!fwd && (…)` → `!fwd == (…)` (`(*Agent).confirmed`): a forwarded request always
  has a session binding, so with `fwd` true the bracket is true and both forms are false.

### core/logs, core/sync: one way for own vault-log entries (OI-308 W0; `-diff sammel`, ids of 2026-12-23)

`make mutonce MUTONCE_DIRS="core/logs core/sync" MUTONCE_FLAGS="-diff sammel"`: 99.0 % (311 mutants, 3 survivors; one of
them, the read-back in `resolveOrg`, is killed since by `TestOrgLogFork`). Remaining:

- sync/resolve.go:298 #7771 ROR `n == 0` → `n <= 0` (`lastHead`): a length is never negative.
- sync/vaultwrite.go:110 #10762 LCR `waits != nil && !errors.Is(…)` → `waits != nil == !errors.Is(…)` (`send`): they differ
  only for an error that is nil and an `ErrAnchorPending`, which does not exist.

### core/logs, core/items, core/sync: entries that name a head (OI-308 W2; `-diff sammel`, ids of 2026-12-23)

`make mutonce MUTONCE_DIRS="core/logs core/items core/sync" MUTONCE_FLAGS="-diff sammel"`: 99.0 % (390 mutants, 4 survivors):

- logs/barrier.go:58 #3010 ROR `e.V >= headVersion` → `==` (`withoutHead`): 3 is the newest version; a later one is refused
  before (EV-2). `>=` stays right for version 4.
- logs/barrier.go:81 #3030 ROR `r.Seq > before.Seq` → `>=` (`follows`): an equal seq returned before.
- items/barrier.go:38 #578 ROR `h.Seq < b.Head.Seq` → `<=` (`admits`): an equal seq returned before.
- sync/barrier.go:38 #6974 ROR `v.log.Len() == known` → `<=` (`syncHeads`): a validated copy never gets shorter there.

### core/logs, core/sync: own entries name the end of the chain (OI-308 W4; `-diff c949015`, ids of 2026-12-24)

`make mutonce MUTONCE_DIRS="core/logs core/items core/sync" MUTONCE_FLAGS="-diff c949015"`: 98.2 % (886 mutants, 16
survivors; #7178 in `brokenEnd` got its test afterwards, and `giveEnvelope` came later with 100 % of its 24 mutants):

- logs/barrier.go:62 #3047, sync/vault.go:552 #13603 ROR `en.V >= HeadVersion` → `==`: as #3010 above.
- sync/access.go:124 #6354, bind.go:222 #7219, rotation.go:40 #10933 ROR `c.lost > 0` → `!=`: a count of lost races is
  never negative.
- sync/bind.go:81 #7107 LCR `err != nil && !beyond(err)` → `==`, logfork.go:299 #9049 and rotation.go:241 #11091 LCR
  `err != nil && !errors.Is(err, ErrBrokenHeads)` → `==`: they differ only for a nil error that is one of these errors.
- sync/bind.go:158 #7169 ROR `len(page.Records) == 0` → `>= 0` (`brokenEnd`): a page with heads states the same end as the
  page from the first head on; the check saves the request.
- sync/logfork.go:369 #9092, #9098, #9099 (`readmitted`, no entry of the branch named a head): no head is ruled out by an
  empty list; the check saves the request for the whole chain.
- sync/mirror.go:23 #9221 AOR `l.Len() - 1` → `+ 1` (`lastRole`): no role changes after the last entry.
- sync/mirror.go:68 #9252 LCR `id == own || !canWrite(…)` → `!=` (`disarm`): they differ only if the own account cannot
  write; whoever removes or resolves is an admin.
- sync/vaultwrite.go:99 #13788 LCR `isStaged(…) || neverLanded(…)` → `!=` (`upload`): the entries of this attempt landed.

### core/items, core/sync: what the clients show (OI-308 W5; `-diff 454ee59`, ids of 2026-12-24)

`make mutonce MUTONCE_DIRS="core/items core/sync" MUTONCE_FLAGS="-diff 454ee59"`: 99.4 % (170 mutants, 1 survivor; all of
core/items: 98.6 %):

- sync/show.go:96 #7628 SBR `return c, true` removed (`Contradicted`): a served or missing head puts no accepted item in
  doubt, so the comparison that follows finds none; the return saves the request.

### core/sync: a stopped vault gives nobody back what the logs do not allow (OI-308 W5, after the review; `-diff 463ab2c`)

`make mutonce MUTONCE_DIRS="core/sync" MUTONCE_FLAGS="-diff 463ab2c"`: 100 % (17 mutants, no survivor).

### core/text: showing texts of others (`Display`, moved from the CLI and the app; `-diff ee9ce4b`, ids of 2026-12-24)

| Place | Mutant | Why it is equivalent |
|---|---|---|
| text.go:70 `hidden` | #18346 LCR `IsControl(r) \|\| Is(Bidi_Control, r)` → `!=` | no rune is both: control characters have the category Cc, the bidirectional ones Cf |

### core/sync: what the user agrees to is what is signed (OI-308 W4, after the review; `-diff 1ab8af9`, ids of 2026-12-24)

97.6 % (253 mutants, 6 survivors). bind.go:158 #7169 and logfork.go:369 (`readmitted`) above no longer exist.

- bind.go:185 #893 LCR `has && (…)` → `has == (…)` (`brokenEnd`): without an accepted head the right side is true, because no
  record has the zero hash. #899 ROR `end.Seq == cur.Seq` → `<=`: the check before it leaves no lower number.
- bind.go:250 #953 ROR `c.lost > 0` → `!=`, logfork.go:380 #2843 and :389 #2854 LCR
  `err != nil && !errors.Is(err, ErrBrokenHeads)` → `==`: as #7219 and #9049 above.
- share.go:457 #5248 ROR `EpochAt(…).Epoch < Epoch().Epoch` → `!=` (`staleHead`): no position has a later epoch than the
  current one.

### core/sync: roles without an entry (OI-342; `-diff kopfbindung-w6`, ids of 2026-12-24)

98.2 % (55 mutants), 1 survivor:

- sync/mirror.go:73 #3044 LCR `err != nil && !errors.Is(err, ErrOldServer)` → `==`: the same for no error, this one and any other.

### core/sync: joining an org again (OI-338, `-diff kopfbindung-w6`, ids of 2026-12-24)

96.0 % (50 mutants, 2 survivors):

- gossip.go:350 #2218 LCR `errors.Is(err, ErrAnchorPending) || errors.Is(err, ErrInvited)` → `!=` (`reachOrgLog`): no error is
  both.
- gossip.go:358 #2228 LCR `err != nil && !errors.Is(err, ErrInvited)` → `==`: without an error both give false, as #7219 above.

## TypeScript

Stryker, `scripts/stryker.sh extension|share|ui` (docs/engineering.md, "TypeScript"). State: 2026-12-23. "Before" is
the test suite before the property tests; class names are not mutated (they were in the first runs of `extension` and
`share`). The gate of each package is `break` in `tools/stryker/stryker.config.mjs`.

| Package | Before | After | Gate |
|---|---|---|---|
| extension (without the texts of the popup) | 83.5 % (2010 mutants) | 95.8 % (1989 mutants, 8 timeouts counted as killed; 82 survived) | 95 % |
| share | 85.5 % (1535 mutants) | 94.7 % (1510 mutants, 4 timeouts counted as killed; 80 survived) | 94 % |
| ui (logic, bridge, screens that show secrets or take an approval) | about 89 % | 91.6 % (2839 mutants, 238 survived) | 91 % |

Lists name the place, not a line: ids and lines of Stryker change with every edit. The HTML report shows each mutant.

### All three packages (no effect a caller can see)

- **Text and name of error classes** (`CryptoError`, `CborError`, `ShareError`, `RequestError`, `AppError`,
  `PairingError`, …) and the reason inside a `CborError`: the callers decide by class and by the typed reason, both
  tested; the text only helps while debugging.
- **Look and hints of the pages and the popup**: icon paths, `inputmode`, `rows`, `size`, `role="status"` next to a
  live region, `type="submit"` of the only button of a form (the default), the value of a boolean attribute
  (`required`, `novalidate`), clearing a line that is empty at that moment.

### extension/

- forms.ts, `visible`: `top === el || el.contains(top)`: an element contains itself, so the first half is implied;
  `top !== null` before it: `contains(null)` is false. The optional chain of `setValue`: every input prototype has the
  setter.
- crypto.ts, length checks before an operation (`peer.length !== 32`, `sealed.length < gcmOverhead`): the import of
  the key and the comparison of the commitment refuse the same inputs with the same `CryptoError`; the checks save
  the work. `extractable` of an imported public key: it is public.
- wire.ts, inner.ts: a type check followed by a stricter one on the same value (`typeof c !== 'number'` before
  `Number.isInteger`, `typeof code !== 'string'` before the list of codes, `every` before each field is read by name);
  the `catch` of `JSON.parse`: `undefined` is no object and is refused in the next line.
- origin.ts, `url === undefined`: `new URL(undefined)` throws, which is handled. bytes.ts: one more turn of a loop
  adds nothing for `undefined`.
- service.ts: optional chains and branches for states in which the next call does the same.

### share/

- cbor.ts, `take` beyond the end: the position is then behind the end, and either the next read or the check for
  trailing bytes refuses the input. `undefined` as a map key start and the first key (`prev !== null`): the major type
  check and the comparison with `null` give the same result. Mapping an exception of the UTF-8 decoder to `CborError`:
  every caller treats all exceptions of `decode` alike.
- link.ts, request/link.ts: `typeof password !== 'boolean'` before the comparison with the boolean of the link; `>` or
  `>=` at the size of meta and terms, which never reach the limit; a copy (`slice`) of a key that nobody changes.
- api.ts: an answer that is no object has none of the expected members and is refused by the reader of the members.
- page.ts, request/page.ts: `/^#/` or `/#/` for a fragment, which starts with `#`; optional chains on elements that
  exist at that moment. hpke.ts: `extractable` of a public key.

### ui/

Not equivalent in the strict sense, but without a consequence for a secret or a decision, so no test was written:

- **Cleanup of effects** (`active = false`, `clearTimeout`, `clearInterval`, `off()`) and dependency lists of hooks:
  after unmounting, React ignores the late state change; the backend objects do not change while a screen is open.
- **Loading and empty states** (`<LoadingState />` for a moment, an empty list beside the empty text), tones and icons
  of badges, the ring of the TOTP countdown, clearing an error text at the start of the next attempt.
- `event.preventDefault()` of a form: the webview's CSP has `form-action 'none'`, and jsdom does not navigate.
- `disabled` of a button whose action the backend refuses with the same message (empty number, empty name).

Not mutated in `ui/`: everything outside the `mutate` list of the configuration (the test double, lists, settings) and
values computed once on import (`tools/stryker/ignorers.mjs`). A full run with them on 2026-12-23 had 183 such mutants;
46 survived: codes and event names of the bridge (now tested against the texts), the defaults of new items, tones.

## gremlins

Former `make mutation` (gremlins). State: 2026-11-22, no longer updated.

| Package | Efficacy | Killed / lived |
|---|---|---|
| core/logs | 90.20 % | 460 / 50 (after AP 2.5 and the F3 fix; new survivors: `Active`/`LastEpoch` with `Len() ± 1`, the state after the last entry is the same, and `continue`/`break` swaps in `removalsCarried`) |
| core/account | 96.68 % | 233 / 8 (after AP 2.5 and the F3 fix) |
| core/sync | 93.76 % | 391 / 26 (after AP 2.5; new survivors are `continue` → `break` swaps in loops whose remaining iterations change nothing observable in the tests' scenarios; see also "Not killed" below) |
| core/crypto | 97.01 % | 162 / 5 |
| core/items | 94.50 % | 206 / 12 |
| core/machine | 95.48 % | 169 / 8 |

## Equivalent (gremlins)

### Rotation adoption (core/sync, `adopt`, 1 mutant)

- `engine.go:388` `break` → `continue` after the envelope that adopted the rotation: further calls of
  `AdoptRotation` return `nil, nil` because the device then holds the current AK, so `err` stays nil.

### Fork resolution against the own branch (core/logs, `Resolve`, 4 mutants)

- `account.go:419` `ab.Seq + 1` → `ab.Seq - 1` in `resolutionOf`: entries before `abandoned.seq + 1` are the shared
  prefix or the own entry's position, which hold no resolve-fork abandoning that entry (AL-9: `abandoned.seq < seq`).
- `account.go:444` `f - 1` → `f + 1` (two mutants): the resolver found by kid is active at the own head and, by the
  candidate's replay, active after `f − 1` on the shared prefix; an authority with that kid that is active after
  `f + 1` but not after `f − 1` would have to be re-added at `f` or `f + 1`, which AL-5 forbids (removal, rotate,
  then add).
- `account.go:447` `s < rf` → `s <= rf`: the entry at `rf` is signed by the resolver, which is active at the own
  head and therefore not removed there.

### State "after seq − 1" lookups (core/logs, 36 mutants)

`e.Seq - 1` → `e.Seq + 1` (ARITHMETIC_BASE and INVERT_NEGATIVES on the same expression). These calls read a
per-seq history (`history[T].at`, `RoleAt`, `ActiveAt`) while entry `e` is being validated, before anything is
recorded at `e.Seq`; the history therefore holds no value at `e.Seq` or `e.Seq + 1`, and `at(e.Seq + 1)` returns the
same value as `at(e.Seq - 1)`. Genesis (`e.Seq = 0`) never reaches these paths.

- vault.go:449 (`prev`), 524 (`cur`), 617, 628, 632, 667 (`cur`)
- org.go:398, 425, 459, 489, 501, 535, 560, 588, 591, 595, 632
- org.go:515 (`pruneGroups`, `seq - 1` while applying a removal: each group id is visited once, so no value of
  that id is set at `seq` before its lookup)

### Loops and comparisons without observable effect

- logs/account.go:301 `epochAt`, `i > 0` → `i >= 0`: at `i = 0` the check `epochs[0].Since (= 0) <= s` holds and
  returns `epochs[0]`, the same value as the fallback after the loop.
- logs/account.go:931 `LatestAKDelivery`, `i > 0` → `i >= 0`: at `i = 0`, `epochs[0].Since = 0 <= a.Added`, so the
  loop breaks, exactly as when it ends.
- logs/account.go:933 `ep.Since <= a.Added` → `<`: for `i > 0` an epoch starts at a `rotate` entry and an authority
  is added by `genesis` or `add-authority`; one entry is never both, so `Since == Added` does not occur.
- logs/account.go:934 `break` → `continue`: every older epoch also has `Since < a.Added`, so continuing only repeats
  the condition until the loop ends with the same result.
- logs/signers.go:159 `o.seq < n` → `<=`: for `o.seq == n` the assignment `n = o.seq` does not change `n`.
- account/device.go:395 `Discard`, `d.acked > s.acked` → `>=`: for equal values both branches yield a log with the
  same entries (a replay of the acknowledged prefix or the saved copy of it).
- account/device.go:464 `SetAK`, `epoch < d.akEpoch` → `<=`: for `epoch == d.akEpoch` the key matched `ak_commit` of
  that epoch, so it equals the held key; storing it as history or as current leaves the same state.
- items/state.go:259 `noteAuthor`, `>` → `>=`: for equal positions the assignment writes the same value.
- items/pad.go:31 `c < padStep` → `<=`: the extra iteration `c = padStep` returns `padStep` for `n <= padStep`,
  which the rounding after the loop also returns.
- items/pad.go:44 `n <= padStep` → `<`: for `n == padStep`, `smallClass(padStep)` and `padStep % padStep == 0` are
  both true.
- crypto/safety.go:22 `> 0` → `>= 0`: for `a == b` swapping the two identical kids changes nothing.
- sync/state.go:243, 255: capacity arguments of `make`; a different capacity changes no result.

The size limits of crypto/sign.go:35, crypto/bundle.go:56, items/head.go:62, items/revision.go:45 and 118, listed
here before, are killed since 2026-11-22 by the allocation tests (section "mutonce").

## Not killed (gremlins, not equivalent)

- items/snapshot.go:53, state.go:268, 309, 343, 410 (`MaxItems`) and items/attach.go:122 (`MaxChunks`): killed since
  2026-11-22 (`TestCommittedChainAttacks`, `TestChangeCountLimitExact`, `TestNextHeadGuards`,
  `TestRestoreVaultStateGuards`, `TestAttachmentGuards`).
- sync/store.go:127 (`syncDir` error check): killed since 2026-11-22 (`TestFileStoreCleanup`: a missing directory
  keeps `fs.ErrNotExist`, an fsync of `/dev/null` fails).
- sync/engine.go:374 (`notices`, `continue` → `break`) and 385 (`en.Seq - 1` → `+ 1`), sync/authority.go:60,
  sync/gossip.go:198, 231, 278, the exact decode limits sync/store.go:164, vault.go:30, gossip.go:52, state.go:269,
  and `hs.Seq + 1` → `− 1` in `staleHeads` (not equivalent: it re-reads the own accepted head, which after the own
  rotation is reported as stale): killed since 2026-11-22 (`TestAccountMarks`, `TestAlternativeAnchorOwnEntry`,
  `TestUnseenBounds`, `TestGossipFilters`, `TestGossipNoFetch`, `TestLimitsBeforeDecoding`, `TestRotateFetches`).
- crypto/totp.go:43, 49: killed since 2026-11-22 (`TestTOTPExactLimits`).
