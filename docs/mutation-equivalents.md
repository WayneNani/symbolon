# Surviving mutants

Mutants that survive mutation testing in the strict packages, with a one-line justification each
(docs/engineering.md, testing standard 9). Code is not contorted to kill an equivalent mutant. Line numbers and
mutant ids refer to the state of the tree when a list was last updated; re-run the tool and update the list when a
package changes. The section "gomutant" is maintained for the primary tool; the gremlins sections below stay until
the CI is switched.

## gomutant

`make gomutant GOMUTANT_DIRS="core/<pkg>"` (or `gomutant -j 4 -mem-budget 4G -recheck ./core/<pkg>`). Mutant ids
are the ids gomutant prints (`#n`); they change when the production code of the package changes. State: 2026-11-22.

| Package | Before | After | Survivors after (all equivalent) |
|---|---|---|---|
| core/crypto | 95.8 % (27 of 639) | 98.3 % | 11 |
| core/cbor | 87.8 % (5 of 41) | 95.1 % | 2 |
| core/text | 100.0 % (0 of 9) | 100.0 % | 0 |
| core/items | 87.5 % (136 of 1091) | 98.3 % (1087 mutants) | 19 |
| core/machine | 87.4 % (111 of 896) | 97.9 % (891 mutants) | 19 |

Size limits are tested by allocation where the decoder behind a limit rejects the input with the same error: an
oversized input must be rejected without a single allocation, an input of exactly the limit must reach the decoder
(`TestParseLimitsBeforeDecoding`, `TestDecodeLimitsBeforeDecoding`, `TestStoredFileLimitsBeforeDecoding`). Guards
behind which a later check would catch the same attack (the items hash HD-7, the CAEAD AD) are tested with inputs
that defeat the later check (`TestCommittedChainAttacks`, `TestCommittedSnapshotAttacks`, `TestStoredFilesStrict`).

Two guards turned out to be redundant code and were removed instead of being listed: the type and key checks in
`items.isVersion1` (comma-ok with the zero value gives the same result) and the "no head" early returns in
`machine.(*Machine).collect` and `machine.(*Machine).fresh` (the zero value of the lookup takes the same path).

### Umgehbare Prüfungen (equivalent)

- crypto/caead.go:111 #140 ROR `ConstantTimeCompare(...) != 1` → `< 1`, crypto/code.go:122 #243 ROR
  `ConstantTimeEq(...) != 1` → `< 1`, crypto/ed25519.go:20 #272 ROR `Equal(...) == 1` → `>= 1`: these functions
  return only 0 or 1.
- items/attach.go:188 #97 SBR, #106 ROR (→ `false`), and the return at 189 #107 SBR (`MaxChunkCiphertext` in
  `OpenChunk`): an oversized chunk fails the hash comparison with `ErrIntegrity` (or, if committed by a forged ref,
  the size-class checks of the CAEAD plaintext with `ErrIntegrity`); the limit only skips hashing, which does not
  allocate and is not otherwise observable.
- items/pad.go:44 #231 ROR `n <= padStep` → `<`: for `n == padStep`, `smallClass(padStep)` and
  `padStep % padStep == 0` are both true.
- items/plain.go:268 #371 ROR `have&required != required` → `<`: `have&required` is a subset of `required`, so it
  is never greater.
- items/shape.go:15 #623 SBR (`if !ok` after the map assertion) and 18 #635 ROR `len(top) != len(keys)` → `>`: a
  non-map yields a nil map, whose length differs from the non-empty key list (and with an empty list `isVersion1`
  of the nil map is false); a map with fewer keys misses one of `keys` in the loop below. Both give
  `ErrUnknownFormat`.
- items/state.go:193 #816 ROR `h.Seq == s.head.Seq` → `<=` and 196 #822 ROR `h.Seq > s.head.Seq+1` → `!=`:
  `h.Seq < s.head.Seq` returned before, and after the equality check `h.Seq >= s.head.Seq+1`.
- machine/machine.go:429 #679 ROR `head.Seq > old.Seq` → `!=` (`fresh`): `head.Seq < old.Seq` returned before.

### Ungetestete Fehlerbehandlung (equivalent)

- items/shape.go:16 #632 SBR (return after the map assertion): see shape.go:15 above.
- machine/cache.go:107 #67 SBR, #92 ROR, 108 #93 SBR (`openCache`) and machine/state.go:225 #858 SBR, #876 ROR,
  226 #877 SBR (`openState`): on a CAEAD failure `crypto.CAEADOpen` returns a nil plaintext, which the next strict
  decode rejects with the same `ErrState`.
- machine/identity.go:115 #131 SBR, #144 ROR, 116 #145 SBR (`openIdentity`): on an unwrap failure the seed is nil
  and `crypto.AuthorityKeysFromSeed(nil)` fails with the same `ErrState`.
- machine/identity.go:244 #232 SBR, #237 ROR, 245 #238 SBR (`DecodeRequest`) and 287 #255 SBR, #260 ROR, 288 #261
  SBR (`DecodeGrant`): `decodeLine` returns nil bytes with every error, which the next strict decode rejects with
  the same `ErrMalformed` (`decodeLine` itself is tested directly in `TestLineGuards`).

### Other survivors (equivalent)

- crypto/code.go:72 #183 and crypto/fingerprint.go:14 #283 ROR `j%codeGroup == 0` → `<= 0`: `j` is
  non-negative, so the remainder is never negative.
- crypto/code.go:73 #189 and crypto/fingerprint.go:15 #289 ROR `j > 0` → `j != 0`: `j` is non-negative.
- crypto/code.go:78 #194, crypto/fingerprint.go:20 #294, items/attach.go:130 #52, machine/identity.go:180 #201 ROR
  `i < bound` → `i != bound`: the loop variable starts below the bound and steps onto it exactly (by 1, or by 4 from
  0 to 28).
- crypto/safety.go:22 #390 ROR `> 0` → `>= 0`: for `a == b` swapping the two identical kids changes nothing.
- crypto/totp.go:64 #627 ROR `len(s) < digits` → `!=`: `code % 10^digits` has at most `digits` decimal digits.
- cbor/cbor.go:33 #2 SBR `eo.Time = fx.TimeUnix`: `TimeUnix` is the zero value of `fx.TimeMode` (kept for
  explicitness).
- cbor/cbor.go:36 #5 SBR `eo.IndefLength = fx.IndefLengthForbidden`: `fx.CoreDetEncOptions()` already sets it, and
  `Marshal` never emits indefinite lengths (kept so that an fxamacker upgrade cannot relax it silently).
- items/attach.go:145 #71 ROR `i == ref.Chunks-1` → `>=` (`sealChunk`) and 203 #123 ROR
  `index == len(ref.Hashes)-1` → `>=` (`openChunk`): the index is always below the chunk count (`OpenChunk` checks
  it first).
- items/pad.go:31 #212 ROR `c < padStep` → `<=`: the extra iteration `c = padStep` returns `padStep` for
  `n <= padStep`, which the rounding after the loop also returns. #213 ROR → `!=`: `c` steps 256, 1 KiB, 4 KiB onto
  `padStep` exactly.
- items/pad.go:47 #235 ROR `n%padStep == 0` → `<= 0`: `n` is positive.
- items/plain.go:188 #296 SBR, #307 ROR (the `keyFields` flag in `present`): the types that do not allow fields
  (TOTP, file, tombstone) have no field kinds, so the kinds check rejects every field anyway; no type requires
  fields.
- items/state.go:259 #879 ROR `>` → `>=` (`noteAuthor`): for equal positions the assignment writes the same value.
- machine/identity.go:98 #122 and 118 #132 SBR `defer seed.Wipe()`: `AuthorityKeys.Seed` returns a copy, so wiping
  it is memory hygiene without observable effect.

## gremlins

`make mutation` (gremlins, `.gremlins.yaml`), until the CI is switched to gomutant. State: 2026-11-22.

| Package | Efficacy | Killed / lived |
|---|---|---|
| core/logs | 90.20 % | 460 / 50 (after AP 2.5 and the F3 fix; new survivors: `Active`/`LastEpoch` with `Len() ± 1`, the state after the last entry is the same, and `continue`/`break` swaps in `removalsCarried`) |
| core/account | 96.68 % | 233 / 8 (after AP 2.5 and the F3 fix) |
| core/sync | 93.76 % | 391 / 26 (after AP 2.5; new survivors are `continue` → `break` swaps in loops whose remaining iterations change nothing observable in the tests' scenarios, and `hs.Seq + 1` → `− 1` in `staleHeads`, which only re-reads accepted heads) |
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
here before, are killed since 2026-11-22 by the allocation tests (section "gomutant").

## Not killed (gremlins, not equivalent)

- items/snapshot.go:53, state.go:268, 309, 343, 410 (`MaxItems`) and items/attach.go:122 (`MaxChunks`): killed since
  2026-11-22 (`TestCommittedChainAttacks`, `TestChangeCountLimitExact`, `TestNextHeadGuards`,
  `TestRestoreVaultStateGuards`, `TestAttachmentGuards`).
- sync/store.go:127 (`syncDir` error check): only observable with a failing directory sync (no fault injection for
  the file system).
- sync/engine.go:374 (`notices`, `continue` → `break`) and 385 (`en.Seq - 1` → `+ 1`, observable for an entry
  whose signer is removed by the next entry), sync/authority.go:60, sync/gossip.go:198, 231, 278 and the exact
  decode limits sync/store.go:164, vault.go:30, gossip.go:52, state.go:269: killable with targeted tests; open.
- crypto/totp.go:43, 49: killed since 2026-11-22 (`TestTOTPExactLimits`).
