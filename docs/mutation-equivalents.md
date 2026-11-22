# Surviving mutants

Mutants that survive `make mutation` (gremlins, `.gremlins.yaml`) in the strict packages, with a one-line
justification each (docs/engineering.md, testing standard 9). Code is not contorted to kill an equivalent mutant.
Line numbers refer to the state of the tree when this list was last updated; re-run `make mutation` and update the
list when a package changes. State: 2026-11-22.

| Package | Efficacy | Killed / lived |
|---|---|---|
| core/logs | 90.93 % | 451 / 45 (all equivalent) |
| core/account | 97.78 % | 220 / 5 (before the Distrust bound tests; restore.go:122, 126 killed since) |
| core/sync | 94.12 % | 240 / 15 |
| core/crypto | 97.01 % | 162 / 5 |
| core/items | 94.50 % | 206 / 12 |
| core/machine | 95.48 % | 169 / 8 |

## Equivalent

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

### Size limits that no valid input reaches

The limit check and the decoder behind it return the same error, and the largest valid object is smaller than the
limit, so an input of exactly the limit is rejected either way.

- crypto/sign.go:35 `MaxSignatureSize` (4096; a v1 signature container is about 3.4 KiB) and crypto/bundle.go:56
  `MaxBundleSize` (4096; a v1 bundle is fixed-size and smaller), both `ErrSignature`/`ErrPublicKey`.
- items/head.go:62 `MaxHeadSize`, items/revision.go:45 `MaxHeaderSize`, items/revision.go:118 `MaxBlobSize`: v1
  heads and headers have bounded fixed-size fields; the largest blob (header, wrap and a `MaxPadded` ciphertext) stays
  below `MaxBlobSize`; all return `ErrIntegrity`.

## Not killed (not equivalent)

- items/snapshot.go:53, state.go:268, 309, 343, 410: exactly `MaxItems` (65 536) items would need a signed head and
  65 536 triples (and blobs for `applyChanges`); left out for test cost.
- items/attach.go:122: exactly `MaxChunks` chunks means encrypting a 4 GiB attachment; `AttachmentRef.ok` pins the
  same limit for references (`TestExactLimits`).
- sync/store.go:127 (`syncDir` error check): only observable with a failing directory sync (no fault injection for
  the file system).
- sync/engine.go:374 (`notices`, `continue` → `break`) and 385 (`en.Seq - 1` → `+ 1`, observable for an entry
  whose signer is removed by the next entry), sync/authority.go:60, sync/gossip.go:198, 231, 278 and the exact
  decode limits sync/store.go:164, vault.go:30, gossip.go:52, state.go:269: killable with targeted tests; open.
- crypto/totp.go:43, 49: new file of the CLI work (not part of this change); exact-limit tests are its owner's.
