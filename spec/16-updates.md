# 16 Updates and release trust (phase 2, AP 2.10)

Draft 1. How a Symbolon client learns that a new release exists and installs it without trusting the server that
delivers it, the CI that builds it, or a single key. It builds on the release pipeline of AP 1.10 (reproducible build,
cosign, offline signature of `SHA256SUMS` with a FIDO2 key, `docs/betrieb.md` "Release") and adds The Update Framework
(TUF 1.0) for freshness, rollback and key rotation. Implementation: `core/tuf` (verifier, strict package),
`core/crypto/sshsig.go` (SSHSIG), `internal/update` (download and installation), `internal/tufrepo` and
`cmd/symbolon-tuf` (repository tooling), `.github/workflows/tuf.yml` (online roles). Ceremonies: `docs/release.md`.
§10 specifies the switch to hybrid Ed25519 + SLH-DSA signatures (the client side, `symbolon-tuf`, `symbolon-release`
and the workflows are implemented; the ceremony not yet).

Rules are numbered UP-1… .

## 1. Goals and threat model

The adversary controls the network, every mirror of the metadata and the release files (GitHub Pages, GitHub release
assets, a custom domain), and may compromise the CI (GitHub Actions) including every secret it holds. It may also
hold one offline key (a lost or stolen security key with its PIN).

Goals:

- **U1 (authenticity):** a client installs only a binary that the owner approved: its hash is listed by the offline
  targets role and by `SHA256SUMS` signed with the offline release key. **A compromised CI alone cannot ship a
  version** (decision of 2026-11-22, `docs/entscheidungen.md` "Release-Vertrauen").
- **U2 (no rollback):** a client never installs a version older than or equal to the running one, and never accepts
  metadata older than metadata it has seen (also against a mirror that replays old, validly signed metadata).
- **U3 (no indefinite freeze):** a mirror that keeps serving old metadata is detected within the lifetime of the
  timestamp (1 day): the client reports expired metadata instead of "up to date". A mirror or network that serves
  nothing at all cannot be told from being offline: the client warns once no check has succeeded for 7 days (UP-16).
  Both need checks to run: a client that never checks learns nothing. An attacker who also holds the
  online key (CI compromise) keeps re-signing snapshot and timestamp over the targets a client has: that freeze
  lasts until those targets expire (at most 90 days); the client warns once they are older than the owner's
  renewal interval allows (UP-15), at the latest after 45 days.
- **U4 (no mix and match):** a client uses only metadata that the current snapshot and timestamp bind together.
- **U5 (key compromise is recoverable):** every key can be rotated by the root role; the root role needs 2 of 3
  offline keys, so one lost or stolen key neither stops updates nor lets anyone change the root.
- **U6 (consent):** nothing is installed without the user's explicit yes (CLI prompt, desktop dialog) or an explicit
  `--yes`; there are no silent updates.
- **U7 (post-quantum, from the switch of §10):** U1–U5 also hold against an attacker who can forge Ed25519 (W-Q) or
  Ed25519 and ML-DSA (W-S) and holds no SLH-DSA private key of the current epoch (§10.7 says how one may leak); U5
  additionally needs the root password (PQ-1c). Until the switch they fall with Ed25519 (28 W-Q).

Not goals: protection against the owner's decision (a malicious release signed by the owner is out of scope, as in
00 G-limits), and confidentiality of the fact that a client checks for updates (the mirror sees the request; the
check sends no identifier).

Accepted risk (owner decision 2026-12-09, OI-274): one YubiKey that holds both a targets and a release credential,
together with the online key, is enough to ship a client binary. A thief of such a key who also controls the CI
(environment `tuf-online`) signs `SHA256SUMS` and a targets entry for it, and snapshot and timestamp with the online
key; clients install it after the user's yes (U6). The PIN and the touch (`verify-required`) only slow the thief down.
U1 therefore holds only against a compromise of the CI or a mirror alone, not of the CI plus one owner key. Ways out:
targets and release credentials on separate YubiKeys kept apart, or a release threshold of 2 (OI-163). After W-Q
with hybrid signatures (§10.7) only the threshold of 2 helps.

## 2. Roles and keys

| Role | Keys | Threshold | Where | Signs | Lifetime (expires) |
|---|---|---|---|---|---|
| root | 3 FIDO2 credentials (`ssh:symbolon-tuf-root`), one per YubiKey | 2 | offline, owner | root metadata (all keys and thresholds) | 1 year |
| targets | FIDO2 credentials (`ssh:symbolon-tuf-targets`) on 2 YubiKeys | 1 | offline, owner | hashes and lengths of the release files | 90 days |
| snapshot | 1 Ed25519 file key (the online key) | 1 | CI secret, environment `tuf-online` | version and hash of targets | 7 days |
| timestamp | the same online key | 1 | CI secret, environment `tuf-online` | version and hash of snapshot | 1 day |
| release | the keys of `release/allowed_signers` (`ssh:symbolon-release`, primary and backup YubiKey) | 1 | offline, owner | `SHA256SUMS` of a release (the existing offline signature) | — |

- UP-0 (decision): **targets is offline.** The CI never holds a key of root, targets or release. With the online key
  alone an attacker can only re-sign snapshot and timestamp, i.e. re-publish targets the owner signed (replay of
  older targets: refused by UP-7, downgrade: refused by UP-10). With the online key and the mirror it can freeze a
  client: it withholds the owner's newer targets (a security release) and the root N+1 that rotates the online key
  (§8), and serves fresh snapshots and timestamps over the targets the client has. The client sees no error until
  those targets expire (90 days); it warns when they are older than 45 days (UP-15). A
  threshold "CI and offline" for targets was rejected: it would add a CI key without adding protection against the
  CI (the offline key is required either way) and would make a CI outage block releases.
- The release role is not a TUF role: it lists the keys that sign `SHA256SUMS` (namespace `symbolon-release`), so the
  keys in `release/allowed_signers` are also anchored in the root (rotation by the root ceremony, UP-6). Its threshold
  is 1 (one `SHA256SUMS.sig` per release); a threshold above 1 is refused (OI-163 to raise it). From the switch of
§10, `SHA256SUMS.sigs` (PQ-4) carries several signatures: under a hybrid root the release threshold may be any value
from 1 to the number of release keys, so raising it is a change of the root only. A classical root with a release
threshold above 1 is still refused.
- The root and targets credentials MAY be on the same YubiKeys as the release credentials but MUST be separate
  FIDO2 credentials (`-O application=ssh:symbolon-tuf-root`, `…-targets`); all are generated with
  `ssh-keygen -t ed25519-sk -O verify-required` so that every signature needs the PIN and a touch.
  On the same YubiKey, the targets and the release credential together suffice for a client update (accepted risk
  of §1, OI-274).

## 3. Metadata format

TUF 1.0.31 metadata without delegations, with these deviations (all fixed, no negotiation):

- UP-1 (mirrors): every byte from a mirror is untrusted. A client MUST NOT act on anything it fetched before the
  checks of §5 passed. Mirrors are configurable (`SYMBOLON_UPDATE_URL`, `SYMBOLON_UPDATE_TARGETS_URL`) and MUST be
  `https`; redirects only to `https`.
- UP-2 (limits): `N.root.json` ≤ 64 KiB, `timestamp.json` ≤ 16 KiB, a snapshot ≤ 64 KiB and targets ≤ 4 MiB (fetched
  with exactly the length their reference names), at most 256 root rotations per refresh, 32 keys per root, 16 per
  role, 32 signatures per file, 8192 targets, a target ≤ 1 GiB, `SHA256SUMS` ≤ 64 KiB, `SHA256SUMS.sig` ≤ 4 KiB. Clients
  that implement §10 use the larger limits of PQ-5 whatever the trusted root.
- UP-3 (encoding): a file is `{"signatures":[{"keyid","sig"}],"signed":{…}}`. `signed` is decoded strictly (unknown
  fields refused, trailing data refused, integers only, `expires` exactly `YYYY-MM-DDTHH:MM:SSZ`, `spec_version`
  `1.x`), and signatures are verified over the **canonical JSON of the decoded value** (OLPC canonical form as in TUF:
  sorted keys, no whitespace, only `"` and `\` escaped). What is verified is exactly what is used; duplicate keys
  or case variants in the received bytes cannot change the meaning. A new field therefore needs clients that know
  it before metadata uses it.
- UP-4 (keys and signatures): key types `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`, scheme `sshsig-sha512`,
  `keyval.public` = base64 of the SSH wire encoding, canonical (standard alphabet with padding, no line breaks: a key
  whose text does not re-encode to itself is refused, or one key could appear under two key ids and meet a threshold
  alone). Key id = hex SHA-256 of the canonical JSON of the key object; a root whose key ids do not match is
  refused. `sig` = hex of an SSHSIG blob (OpenSSH `PROTOCOL.sshsig`, what `ssh-keygen -Y sign` writes) over the
  canonical `signed` bytes, namespace **`symbolon-tuf`**, hash `sha512`, empty reserved field, naming the signing
  key. FIDO2 signatures MUST carry user presence **and** user verification (flags 0x01 and 0x04). Target paths:
  1–255 bytes, segments of `a-z A-Z 0-9 . _ -`, no empty, `.` or `..` segment; release files are
  `v<MAJOR>.<MINOR>.<PATCH>/<asset>` with the asset names of the release (`symbolon_linux_amd64`, `SHA256SUMS`, …).
  Hashes: at most 4 entries; `sha256` (hex) is required, because it ties a target to `SHA256SUMS`; `sha3-256`
  (hex) is checked whenever it is present, so a break of SHA-2 alone does not suffice against metadata that lists
  it; other names are ignored, so a later repository can add an algorithm without locking out this client.
  `symbolon-tuf` always writes both; targets listed earlier may name `sha256` only until their release is added again.
  From the switch of §10, the key type `symbolon-hybrid-v1` (PQ-2) with signature entries `{"keyid", "sig", "slh"}`
  (PQ-3) is added, and `sha3-256` is required (PQ-7).
- Roots set `consistent_snapshot: true` and define exactly the roles root, timestamp, snapshot, targets and release.
  Metadata files are fetched as `N.root.json`, `timestamp.json`, `N.snapshot.json`, `N.targets.json`; release files
  are fetched by their target path below the targets URL (GitHub release downloads, without a hash prefix: the paths
  contain the version and are immutable, and every file is checked against its target anyway).
- Versions of snapshot and timestamp are the Unix time of their signing (they only grow, the CI keeps no counter).

## 4. Repository and publication

- Offline files (`N.root.json`, `N.targets.json`) live in the repository under `release/tuf/`, added by pull requests
  that need a code owner's approval (`.github/CODEOWNERS` lists `release/`, `internal/update/`, `internal/tufrepo/`,
  `internal/releaseflow/`, `internal/version/`, `cmd/symbolon-tuf/`, `cmd/symbolon-release/`, `core/`, `.github/` and
  the scripts; enforced by the rulesets of
  `scripts/github-ruleset.sh`; while the owner is the only maintainer, `--solo` lets the owner merge without a second
  review, `docs/ci.md`; the offline signatures, not the review, are what protects these files). The workflow `tuf`
  (environment `tuf-online`) builds the site from them: every root, the newest targets, a new snapshot and timestamp
  signed with the online key, and checks the site with the client workflow of §5 (shipped root = `1.root.json`; from
  the switch of §10 the shipped root `internal/update/trust/root.json`) before it deploys it to GitHub Pages. From the
  switch the check also requires that the newest release of every asset passes UP-12 under the newest root. It runs on every change of `release/tuf/` on the default branch and every 6 hours.
  The timestamp lifetime (1 day) MUST be at least three schedule intervals, so that delayed or dropped scheduled runs
  do not expire the metadata of every client (`internal/tufrepo` `TestTimestampOutlivesCron` reads the schedule).
- The owner renews targets at least every 30 days (`symbolon-tuf renew`, or a release), always with a lifetime of
  90 days, so that the warning of UP-15 never fires for an honest repository.
- The site is served at `https://updates.symbolon.space/metadata/` (GitHub Pages with a custom domain, OI-164); the
  release files are the assets of the GitHub release.

## 5. Client workflow (`core/tuf`, `Client.Refresh`)

The clock is read once per refresh. Each newly trusted file is stored before the next step; any failure stops the
refresh and nothing derived from it is used.

1. UP-5 (trusted root): the trusted root is the newer (higher version) of the stored root and the root **shipped
   with the program** (`internal/update/trust/root.json`, set at the root ceremony); each counts only if it is valid
   and signed by the threshold of its own root role. Without either the client reports "not configured". If the
   shipped root is hybrid, a classical stored root is not trusted (PQ-6).
2. UP-6 (root rotation): fetch `N+1.root.json` until there is none (at most 256 times). Each new root MUST be signed
   by the threshold of the **trusted** root's root role **and** of its **own** root role, and MUST have exactly
   version N+1. After the loop the root MUST NOT be expired. Rotated timestamp or snapshot keys need no special
   step: stored timestamp and snapshot no longer verify under the new root and count as absent, which recovers from
   a fast-forward attack with a compromised online key. If the trusted root is hybrid, the new root MUST be hybrid
   (PQ-6).
3. Timestamp: fetch `timestamp.json`, verify with the timestamp role. UP-7 (rollback): against the stored timestamp
   (if it verifies), the version MUST NOT be lower and the referenced snapshot version MUST NOT be lower; an equal
   version keeps the stored file. UP-8 (freeze): the timestamp in use MUST NOT be expired.
4. Snapshot: the stored snapshot is used if it matches the timestamp's reference (its hashes), else
   `<version>.snapshot.json` is fetched with exactly the referenced length. UP-9 (mix and match): its hashes
   (SHA-256 and, if listed, SHA3-256) MUST match the reference and its own version MUST equal the referenced version. Threshold of the snapshot role; UP-7:
   version and referenced targets version not lower than the stored snapshot's; UP-8: not expired.
5. Targets: the same with the snapshot's reference, the targets role, and UP-7 against the stored targets.
6. A stored file that is missing or does not verify under the current root counts as absent (it never blocks an
   update and never weakens the checks of the files that do verify).

## 6. Release selection and installation (`internal/update`)

- UP-10 (selection): the newest release of an asset is the highest version `v` for which the targets list
  `v/<asset>`, `v/SHA256SUMS` and `v/SHA256SUMS.sig`. It is offered only if it is **newer than the running
  version**; a development build (version `dev`) is never updated. A fresh installation served old metadata
  therefore cannot be downgraded. Under a hybrid release role `v/SHA256SUMS.sigs` replaces `v/SHA256SUMS.sig`
  (§10.4).
- UP-11 (targets): every downloaded file MUST have exactly its target's length (the download stops at length + 1)
  and SHA-256, and its SHA3-256 if the target lists one.
- UP-12 (release signature): `SHA256SUMS.sig` MUST verify as SSHSIG in namespace `symbolon-release` over
  `SHA256SUMS` with a key of the root's release role (FIDO2 flags as UP-4), and `SHA256SUMS` (strict `sha256sum`
  format, every name one segment by the rule for target paths of UP-4, so at most 255 bytes, no name twice) MUST list
  the asset with the target's SHA-256. This is the signature an operator checks with
  `ssh-keygen -Y verify -f release/allowed_signers …`; reproducibility is what the owner checked before signing it
  (`scripts/release-verify.sh`) and what anyone can repeat for a published release (`scripts/rebuild.sh <tag>`:
  fresh containers pinned by the tag, every rebuilt asset against the signed `SHA256SUMS`, docs/release.md
  "Selbst nachbauen"). cosign and the SLSA provenance are not checked by the client (they would add the
  Sigstore stack); they stay for operators and auditors (OI-165).
- UP-13 (installation): the verified binary is written next to the running one (same directory, so the rename is
  atomic), gets the old mode, and MUST pass a self-test (`<binary> --version` prints `<program> <version>`) before it
  replaces anything. If the binary on disk already reports this release or a newer one (another update was faster), it
  stays. The old binary is kept as `<binary>.previous` (hard link), the new one is renamed over the old
  one, and the self-test runs again; if it fails, `<binary>.previous` is renamed back. Companion programs of the
  same release (the native-messaging host `symbolon-nm`, spec/14) that are installed next to the program, or for the
  desktop app in `~/.local/bin`, are replaced the same way right after it, after the same checks (their asset must be
  listed in the signed `SHA256SUMS` with its target's hash); a failure leaves the companion at its version and is
  reported. Like the program's path, a companion's path is resolved first (`EvalSymlinks`): the file a symlink
  points to is replaced and the link stays. A companion is left as it is, without an error, if the resolved file is a
  package manager's (under `/usr/` except `/usr/local/`, `/nix/`, `/gnu/`, `/snap/`, `/var/lib/flatpak/`, `/app/`),
  if the user cannot create files in its directory, or if its own `--version` does not report an older release than the
  one installed (newer or equal, a development build, no answer). The program itself is never replaced if its
  resolved path is a package manager's (the same directories), also when the user could write it
  (`sudo symbolon update apply` over the deb's `/usr/bin/symbolon`): apply fails before it downloads anything and
  tells the user to update through the package manager.
- UP-14 (consent): `symbolon update check` only reports. `symbolon update apply` asks `[y/N]` (anything but `y` is
  no; `--yes` for scripts). The desktop app checks once per start, 30 s after it, and at most once a day
  (`SYMBOLON_UPDATE_CHECK=off` disables it; a last check recorded in the future, from a wrong clock, counts as none),
  asks in a dialog and installs only after "Yes"; the new version runs after a restart. Failures that mean an attack
  or a broken or stale mirror (rollback, signature, mismatch, expired, metadata that does not parse or is larger than
  allowed) are shown at once; every other failure (network, HTTP status, file not found) is only logged until UP-16
  applies. An app that cannot record its checks says so. The core is never replaced silently.
- UP-15 (stale targets): a check reports the targets in use as stale when they expire in less than 45 days, i.e.
  (with the lifetime of 90 days and the monthly renewal of §4) when they are older than 45 days. The check still
  succeeds and selects from them; `symbolon update check` prints a warning on stderr and the desktop app shows one
  (at most once per check interval), naming a mirror that may be withholding newer releases. It is the only signal
  of a freeze by an attacker who holds the online key and the mirror (UP-0); without the online key the timestamp
  expires after 1 day (UP-8).
- UP-16 (checks that keep failing): every check, of the CLI and of the desktop app, records its outcome in the state
  directory: the time of the last success and, since then, the number of different days (UTC) with a failed check. A
  check counts as failed from its start until it succeeds, so one that a mirror keeps open until the program ends
  counts too. If a check fails, the last success is at least 7 days ago and checks have failed on at least 3 different
  days since, `symbolon update check` and `apply` print a warning on stderr and the desktop app shows one (at most once
  per check interval, and not in addition to a failure shown under UP-14). The warning names the date of the last
  success and that being offline or a blocking network is a harmless cause. The 3 days keep a device that was off, or
  a program not started, for weeks from warning because of its first failed checks. An installation without any success
  counts from its first check; a recorded time in the future counts as the time of the next failed check.
- UP-19 (checks at the same time): several processes may use one state directory (two commands, two instances of the
  app). A check works on the trusted files as it read them when it started. It replaces one only while all four (root,
  timestamp, snapshot, targets) are still the same on disk, and compares and writes under an exclusive lock on the
  directory (an empty file `.lock` that stays; as 07 CS-4a). So the version a check compared under UP-7 is the version
  it replaces, under the same root, and a file that verifies is never replaced by an older version. If another check
  has written meanwhile, this one starts again from the new files, at most 5 times, then it ends with "another update
  check is using the update state" and has replaced nothing newer. The lock is never held for a request to a mirror; the
  wait for it is at most 5 s. The record of UP-16 is read and written under the same lock; if the lock cannot be taken
  it is written without it, since a failure that is never counted would hide UP-16. A success also ends the count of
  checks that still run at that moment. The time of the last automatic check (UP-14) needs no lock: at worst two
  instances of the app both check.

- UP-17 (offline tool): `symbolon-tuf` builds new metadata only on verified metadata. It verifies every root in
  `release/tuf/` from the root built into the program on (UP-6) and the newest targets under the root that was current
  for them, before it derives a new version, signs or publishes; an unsigned or foreign version in between is an
  error, not a base. Before a signature it prints what the new version changes against the one before: keys,
  thresholds, releases and files added, changed or removed, and the expiry. Without a built-in root (before the first
  ceremony) it can only make and sign the first root.
- UP-18 (release tool): `symbolon-release` runs on the owner's machine with the owner's GitHub login and next to the
  signing keys. GitHub, including the content of `main`, is not trusted for what gets signed:
  - *Review.* Before it makes the tag, and for a tag that exists before the first signature, it shows every commit and
    the diffstat since the newest release in the signed targets (UP-17), marks commits by others and files that decide
    what is built, checked, signed or run on the owner's machine, and goes on only after the owner has typed the tag at a
    terminal. Without a terminal it stops. The approval holds for exactly these two commits. The tag of the last
    release must be the same here and on GitHub, and the release commit must descend from it and be on `main`. Text
    from commits and from GitHub is printed without control and format characters.
  - *Code.* The code that runs with the targets key comes from the approved release commit, never from a later `main`.
  - *Pull request.* The tool signs, commits and pushes the targets itself and never takes over content from a pull
    request. It merges only a pull request of this repository, by the owner's account, to `main`, whose head is the
    pushed commit and whose only change is the new `release/tuf/<n>.targets.json` as signed; it checks this again
    right before the merge, the merge names the commit, so that GitHub refuses any other head, and afterwards `main`
    must hold the signed bytes. Pull requests of forks with the same branch name are reported and ignored.
  - *Checks.* A required check counts only if the ruleset binds it to GitHub Actions and it comes from a run of this
    repository for the pushed commit; runs of forks and checks of other apps neither pass nor fail a release. The same
    holds for the runs of `ci`, `nightly`, `release` and `tuf` that the tool waits for. Two releases with the tag stop
    the tool.
  - *Interruption.* After a stop at any point the same command goes on. Signed targets of an interrupted run are used
    again only if they verify and say exactly what would be signed now; otherwise they are made and signed anew.

## 7. Update channels per platform

| Platform | Channel | Who verifies | Status |
|---|---|---|---|
| CLI, Linux amd64/arm64 | GitHub release asset `symbolon_linux_<arch>`, `symbolon update` | §5, §6 | implemented |
| Desktop, Linux (binary) | asset `symbolon-desktop_linux_amd64`, dialog | §5, §6 | implemented: `release.yml` builds it from `tools/desktop/Containerfile` with the tag's version and commit on two runners, compares both builds byte for byte and lists it in `SHA256SUMS` (OI-160) |
| deb and rpm packages (`symbolon`, `symbolon-server`, `symbolon-desktop`) | release assets, the system's package manager | the package manager (optional native OpenPGP signature); `SHA256SUMS` with its signatures | packages built reproducibly from the release binaries; no in-app update of binaries in `/usr/bin`; no signed apt/dnf repository yet (OI-161) |
| Native-messaging host `symbolon-nm`, Linux | asset `symbolon-nm_linux_<arch>`, replaced with the CLI or the desktop app (companion, UP-13) | §5, §6 | implemented; manifests stay as `scripts/install-native-host.sh` wrote them (the path does not change) |
| Desktop, Linux (Flatpak) | own Flatpak repository (`https://updates.symbolon.space/flatpak`), signed offline by the owner (`scripts/flatpak-repo.sh`) | Flatpak (OSTree GPG signature of the repository) | manifest `packaging/flatpak/`; the release carries the bundle `symbolon-desktop.flatpak` and the bundle of the FIDO device broker `symbolon-hid.flatpak` (27 HB-9; both built on two runners, compared byte for byte, in `SHA256SUMS`; the broker's permissions and exported D-Bus service are checked by `build.sh`; the app is tested in its sandbox by `make flatpak-smoke`: enrolment, Secret Service through the D-Bus filter, SSH agent from the host, OI-162, and the path to the broker: activation, the call without `--talk-name`, the idle exit and a descriptor through both D-Bus proxies, OI-280); no in-app update in the sandbox (`FLATPAK_ID` set: check and apply skipped); distribution OI-161 |
| FIDO device broker, Linux (Flatpak, 27 HB-9) | the same Flatpak repository or bundle as the desktop app | Flatpak (the same OSTree GPG signature) | manifest `packaging/flatpak/` (`space.symbolon.Desktop.Hid`); the release carries the bundle `symbolon-hid.flatpak` (built on two runners, compared byte for byte, in `SHA256SUMS`, and tested by `make flatpak-smoke` together with the app); no in-app update; distribution OI-161 |
| Desktop, macOS / Windows | notarised DMG / Authenticode-signed MSI with the same TUF client | §5, §6 + platform signature | OI-166, OI-167 (accounts and certificates) |
| Android | GitHub release and F-Droid (reproducible APK) with the owner's key; Google Play with Play App Signing. Two signers: changing the source means installing anew | the owner's APK signing key on a hardware token / Google's app signing key | OI-90 |
| Browser extensions | the stores (Chrome Web Store, AMO, Edge) install and update them; the release carries `symbolon-{chromium,firefox}.zip`, rebuilt and compared by the owner and covered by `SHA256SUMS`, so the uploaded package can be checked against the signed release | the stores (and anyone comparing the store package with the release asset) | packages in the release: implemented; store submission OI-131, OI-168 |
| Server | container image by digest, `docs/betrieb.md` "Upgrade" | operator (cosign, offline signature) | unchanged; no auto-update of servers |

## 8. Key rotation and compromise

- Root keys: a new root version with the new key set, signed by 2 old and 2 new root keys (UP-6). A lost YubiKey:
  rotate with the two remaining ones. Two lost: updates continue (targets and online keys still valid) until the
  root expires; then only a new program with a new shipped root helps (documented in `docs/release.md`).
- Targets or release key: new root version listing the new key (root ceremony); the next targets version is signed
  with it.
- Hybrid keys (§10): the yearly root renewal is also the epoch change of PQ-1b: every offline SLH half is derived
  anew (`e` + 1, a new nonce), the online SLH half is generated anew, and all are listed in the new root; the Ed25519
  halves may stay. Every key id changes, so an epoch change is a switch like §10.5 step 3: the new root, targets
  re-signed with the new keys and the new online SLH half go in one pull request, published together with a release
  whose `SHA256SUMS.sigs` is signed with the new release keys (the site check of §4 enforces it).
- A lost or wrongly copied root password (PQ-1c) loses **all** root keys of the epoch at once, not one of three
  (U5 does not cover it). While the root is valid, the only way out is a release (signed by targets and release)
  that ships a new root of a higher version (UP-5); after the root expired, only a reinstallation.
- Online key (CI compromised): new root version with a new online key. Clients that accepted fast-forwarded
  timestamps or snapshots recover automatically (§5 step 2), once they reach a mirror that serves the new root: an
  attacker who also controls the mirror withholds it (UP-0, UP-15), so the mirror is recovered first.
- Expiry as a dead man's switch: without a new timestamp a client stops after 1 day, without renewed targets it
  warns after 45 days (UP-15) and stops after 90 days, without a renewed root after a year ("metadata expired");
  the owner renews targets and root in time
  (`symbolon-tuf renew`, reminder in `docs/release.md`).

## 9. Tests

`core/crypto` (SSHSIG, strict): every field of a signature forged with a valid signature over it, FIDO2 flags
(presence, verification, missing counter), armor limits and line format, interop with `ssh-keygen -Y sign` and
`-Y verify` (also for emulated FIDO2 signatures), fuzzing. `core/tuf` (strict: 100 % statements and conditions,
mutonce ≥ 99 %, fuzzing of parse and `SHA256SUMS`):
rotation with both thresholds, wrong thresholds and duplicate signatures, version mismatch and replay of a root,
expired root/timestamp/snapshot/targets (inclusive), rollback of timestamp, snapshot, targets and of the references,
equal timestamp versions, mix and match in both directions, length and hash mismatch (also a SHA3-256 alone), malicious mirror replaying a
complete old state, fast-forward recovery after an online key rotation, stored files that no longer verify, key
types and ids. `internal/update`: check and apply
against a local TLS mirror built by `internal/tufrepo` (`internal/tuftest`), tampered and truncated downloads,
release signature, self-test and rollback, Flatpak, development build, consent flow of the desktop, companions
behind symlinks, of a package manager, not writable or newer (`TestCompanionTargets`), a program of a package
manager (`TestApplyRefuses`), stale targets under a freeze with the online key (`TestStaleTargets`, UP-15), checks that keep failing, seldom
starts and long times offline (`TestOverdue`, `TestHealth`, `TestCheckCutOff`, UP-16), checks at the same time (`TestConcurrentCheckKeepsNewer`, `TestBusyState`,
`TestHeldLock`, `TestHangingCheck`, `TestParallelChecks`, `TestRecordUnderLock`, UP-19), unreadable and oversized
metadata (`TestUnreadableMetadata`, UP-14). Harness (06, row "Update
mirrors"): `TestRule_UP_UpdateMirror` runs the mirror attacks (tampered metadata, swapped binary, rollback, freeze,
freeze with the online key, a mirror that serves nothing, mix and match, old metadata for a fresh installation) end to end through `internal/update`. `internal/tufrepo`:
the whole ceremony with the real `ssh-keygen` (root 2 of 3, release, air-gapped signature, publication, client
check, root rotation, renewal), the root chain, an unsigned or foreign previous version and the changes shown before a
signature (`TestRootChain`, `TestPreviousTargets`, `TestSignShowsChanges`, UP-17), and that the timestamp lifetime covers three intervals of the schedule in
`tuf.yml` (`TestTimestampOutlivesCron`). `internal/releaseflow` (UP-18; GitHub and git as fakes, the metadata real):
the review (`TestReview`, `TestReviewAgain`, `TestReviewBase`), pull requests of forks, of other accounts and changed
between check and merge (`TestForeignPullRequest`, `TestOtherPullRequests`, `TestPullRequestChanged`), runs and checks
of others (`TestForeignChecks`, `TestForeignRuns`), a stop at every step (`TestResume*`, `TestCommandErrors`); the scripts of the
release with real files and stand-ins for podman and GitHub: artifacts between the jobs (`TestArtifactScript`,
`TestReleaseWorkflowArtifacts`), the configuration of the server image (`TestImageVerify`), package signatures
(`TestPackageSignature`), the owner's rebuild (`TestReleaseVerify`, `TestRebuildParts`).

## 10. Hybrid signatures (post-quantum, OI-283 item 1)

**Client side implemented (`core/crypto` with circl's `sign/slhdsa`, `core/tuf`); `symbolon-tuf` (§10.6: `core/tufpq`,
`internal/tufrepo`), `verify-release`, `symbolon-release` and the workflows (switched by the newest root having hybrid
keys) implemented and tested with emulated keys, the tools also with a real YubiKey; the ceremony not yet.** Owner decisions of 2026-12-20 (`docs/entwurf-hybride-signaturen.md`, E1–E4). Until
the switch (§10.5), §2–§9 describe the channel as it is. From the switch, every signature of the channel is
Ed25519 **and** SLH-DSA, and a signature counts only if both halves verify. Rules are `PQ-`.

- **U7 (post-quantum):** an attacker who can forge Ed25519 (W-Q, 28) or Ed25519 and ML-DSA (W-S) cannot ship a
  version, swap the root or forge metadata, unless they also hold an SLH-DSA private key of the current epoch.
  So the normal channel can also carry the advisory and the emergency release of W-S.
- Not covered, and listed as "does not hold" in 28 W-Q: the platform channels and stores of §7 (Flatpak OSTree GPG,
  deb/rpm, Authenticode, notarisation, APK, the browser-extension stores) and the server image (cosign). Their check
  against the release is `SHA256SUMS` with the signatures of PQ-4.

### 10.1 Scheme

- PQ-0 (algorithm): SLH-DSA-SHAKE-128s (FIPS 205, category 1: public key 32 bytes, private key 64 bytes, signature
  7856 bytes), **pure** signing (no prehash) over the same bytes the SSHSIG half signs (the canonical `signed` bytes,
  or `SHA256SUMS`), with the FIPS 205 context `symbolon-tuf` or `symbolon-release`, **deterministic**
  (`opt_rand = PK.seed`). Hash-based only, so it holds under W-Q and W-S; SHAKE, not the SHA2 variant, so it does not
  share SHA-2 with the other half. Rejected: ML-DSA (falls with W-S), LMS/XMSS (a state counter across three
  YubiKeys and machines; one reuse loses the key).
- Implementation (decision E3, revised 2026-12-21): `github.com/cloudflare/circl/sign/slhdsa` itself (pinned in
  `go.mod`, imported only by `core/crypto`, depguard), instead of the adapted copy of 2026-12-20; upstream fixes come
  with a version bump (W-I) instead of being carried over by hand. `core/crypto/slh.go` fixes the parameter set, the
  pure deterministic variant with the namespace as context and the key encodings: circl has no key generation from
  the three given seeds (its `DeriveKey` hashes a seed first, which would give other keys), so `SLHKeyFromSeed`
  hands its `GenerateKey` a reader of exactly `SK.seed ‖ SK.prf ‖ PK.seed`, which
  circl reads in that order with full reads (`slh_keygen_internal`, FIPS 205 Algorithm 21; full reads since v1.6.5,
  so that version is the minimum); a test breaks if an update changes the order (`TestSLHSeedOrder`). Tests: the NIST ACVP vectors of FIPS 205 for this parameter set through these
  functions (keyGen, deterministic external sigGen, external sigVer), forgeries, lengths ±1, the context limit, the
  check after signing (PQ-8), fuzzing of `VerifySLH` (`FuzzVerifySLH`), and in `core/tuf` the wrong context, the
  wrong key and halves taken from two entries. The memory hygiene of 01 §14 is unchanged: signing and key
  generation run inside `crypto.Erase`; circl clears its hashing state and the stack of tree nodes itself and writes
  the signature at its final size; only the encoding of M' (public) grows inside.

### 10.2 Keys (PQ-1)

No YubiKey can sign with SLH-DSA. The private keys are derived in software from the YubiKey that holds the Ed25519
half of the same role, are never stored and exist only in memory during one signature (zeroed afterwards; the
process sets `PR_SET_DUMPABLE = 0`).

- PQ-1 (derivation): each YubiKey gets one FIDO2 credential for the RP ID `tuf-pq.symbolon.space` (not
  discoverable, `hmac-secret`, credProtect 3). For role `r` (`root`, `targets` or `release`) and epoch `e` the tool
  evaluates `hmac-secret` with user verification and
  `salt_r = H(LABEL("tuf-pq-salt") ‖ len16(r) ‖ r ‖ u32be(e) ‖ N_e)` for `targets` and `release`,
  `salt_root = H(LABEL("tuf-pq-salt") ‖ len16("root") ‖ "root" ‖ u32be(e) ‖ N_e ‖ len16(P) ‖ P)` with the epoch
  nonce `N_e` (PQ-1b) and the root password `P` (PQ-1c), and derives
  `SK.seed ‖ SK.prf ‖ PK.seed = HKDF(prf_out, "", LABEL("tuf-pq-key") ‖ len16(r) ‖ r ‖ u32be(e), 48)`,
  then the key pair with `slh_keygen_internal`. Test vector (`core/tufpq`, `TestVector`; checked against an
  independent HMAC-based computation): `prf_out` = bytes `01`…`20`, `N_1` = bytes `00`…`1f`, `e` = 1,
  `P` = `abcdefghijklmnopqrstuvwxyz234567`:

  | `r` | `salt_r` | `PK.seed ‖ PK.root` (SLH-DSA-SHAKE-128s public key) |
  |---|---|---|
  | `root` | `888f901ef65292e5d3dab0a63267918b4a049063c0a27deb81095519505d6613` | `88b8dd73e2a5ffa8ba548c379848fded3d72c1b19d2ee0d0691ae1676668f763` |
  | `targets` | `a0f5973a0ad9b26bac3db17ca5d78937da89441c5df1c02fc8232e324d025781` | `a4a3e1ffb62f96fcc9a199f93f49484dec7ad40eb4b1acc099939bb10b1abace` |
  | `release` | `65d4cfbb9def16d38faa00f6cd353862ea82f055c4b1a21d4b95dd4dfd58a761` | `6e135ed3a467c623313da61d3f2c0d8acb31e472478804c25a05f9ce59f5bed7` |
- PQ-1a (credential protection): `pq-enroll` refuses a key that does not support credProtect, does not confirm level
  3 (userVerificationRequired), or fails the measurement of 07 KS-14c 2 (an evaluation without user verification
  must give no output or a different one). Every later evaluation MUST carry the UV flag. Otherwise a touch without
  the PIN would yield the SLH half while the Ed25519 half needs the PIN (`verify-required`).
- PQ-1b (epochs): the SLH halves change at every yearly root renewal (`e` + 1, new public keys in the root); the
  Ed25519 halves stay. Each epoch has a nonce `N_e` (32 bytes from the CSPRNG of the offline system), generated at the
  ceremony that starts the epoch and published only with that root: malware that sees the PIN and asks the YubiKey
  for extra salts during a signature cannot evaluate the salts of a later epoch in advance. A `prf_out` that leaked
  earlier is useless after the change, **if the signing machine is clean from the ceremony on**; malware that stays
  across the change harvests the new epoch as well. `release/tuf/pq-credentials.json` names the current epoch (the
  first hybrid root starts with `e` = 1) and its nonce.
- PQ-1c (root password, decision E1): the root salt includes a password `P` that is entered **only on the offline
  system** that signs the root (a live system without network, the YubiKey attached directly). Malware on the release
  machine, where the same YubiKeys sign targets and release, therefore cannot form the root salt.
  - Format: `pq-enroll` generates 160 bits from the CSPRNG and shows them as 32 characters of the RFC 4648 base32
    alphabet in lower case (`a`–`z`, `2`–`7`), in groups of 4. Input: ASCII space and `-` are removed and `A`–`Z`
    lowercased; any other character or a length other than 32 is refused with its own error before the YubiKey is
    touched. `P` in `salt_root` is these 32 ASCII bytes.
  - One `P` per epoch: the first root key of an epoch generates it (`pq-enroll -new-password`; a chosen `P` is not
    accepted), and `pq-enroll` finishes only after `P` has been typed back from each of the two paper copies and the
    root public keys derived with it match. The credentials file keeps the check value
    `H(LABEL("tuf-pq-password") ‖ u32be(e) ‖ N_e ‖ len16(P) ‖ P)` (160 random bits make it useless for guessing), so
    later root keys of the epoch and every root signature refuse a wrong `P` before the YubiKey evaluates a salt.
    The owner keeps the copies in two places, apart from the YubiKeys. A lost `P` loses the whole root role of the
    epoch (§8). Each epoch has a new `P`; the renewal root is signed with the root keys of both epochs and asks for
    the `P` of each.
  - Offline only: `pq-enroll` and every evaluation with `salt_root` run on the offline system. The `symbolon-tuf`
    binary used there MUST NOT come from the release machine: it is a release binary whose hash the owner checked
    against `SHA256SUMS` with `verify-release` and a root from an independent source, or a reproducible build on a
    second machine compared with it; its hash is noted in the ceremony record. Files carried back from the offline
    system are only signatures and metadata of the fixed formats (PQ-3, PQ-4).
- The credential ids are public (useless without the YubiKey and its PIN) and live in
  `release/tuf/pq-credentials.json`; a copy is kept offline with YubiKey C. The file is strict JSON (no repeated
  member names, also under case folding) `{"epoch", "nonce" (hex), "password" (hex check value of PQ-1c),
  "keys": [{"name", "credential" (hex id), "roles": {role: key id of the hybrid key}}]}`: one derivation credential
  per YubiKey serves all its roles, each role keeps its own SSH credential (`docs/release.md`), and the key id names
  the epoch as well, since the SSH halves stay across epochs. Names, credential ids and key ids are unique in the
  file; at most 16 entries, 64 KiB. When an epoch starts, the file of the previous one is kept as
  `pq-credentials-<e>.json`: the renewal root is signed by the old root keys too (UP-6). One SSHSIG of a YubiKey
  counts for every key of the signing roots with that SSH half (the classical and the hybrid key at the switch, the
  keys of two epochs at a renewal), each hybrid entry with its own SLH half. The archive can be deleted once the
  renewal root is published. Enrolment derives every public key
  twice and compares; every signature derives again and stops if the key is not the one the root lists.
- The online key (snapshot, timestamp) gets an SLH-DSA half as a second CI secret (the 64-byte private key,
  environment `tuf-online`), generated from the CSPRNG of the offline system at the switch and at every epoch change.
  Without it, an attacker with W-Q could run the freeze of UP-0 without access to the CI; a copy taken from the CI
  before W-Q allows it until the next epoch change.
- A lost YubiKey takes both halves with it; rotation stays as in §8. There is no secret file to back up apart from
  the root password and the online key.

### 10.3 Format

- PQ-2 (key type, all or nothing): key type `symbolon-hybrid-v1`, scheme `sshsig-sha512+slh-dsa-shake-128s`,
  `keyval = {"ssh": <as keyval.public of UP-4>, "slh-dsa-shake-128s": <lowercase hex, exactly 64 characters>}`. The
  `ssh` half is `sk-ssh-ed25519@openssh.com` (offline roles) or `ssh-ed25519` (online). The key id is as in UP-4,
  over the whole key object. A root that names any hybrid key MUST NOT name a key of another type in any role. No two
  keys of a root may share their `ssh` half or their SLH half (otherwise one SLH key would count twice after W-Q). A
  *hybrid root* is a root whose keys all have a post-quantum key type the client knows (today only
  `symbolon-hybrid-v1`).
- PQ-3 (signature): a `signatures` entry is `{"keyid", "sig", "slh"}`; `sig` as in UP-4, `slh` = lowercase hex of the
  SLH-DSA signature (exactly 15 712 characters, must re-encode to itself) over the same canonical bytes with
  context `symbolon-tuf`. Whether an entry counts depends on the type of its key in the role being checked: for a
  `symbolon-hybrid-v1` key only if **both** halves verify (an entry without `slh` or with an invalid one does not
  count; both halves come from the **same** entry); for a classical key `sig` alone, and `slh` must be absent (an
  entry of a classical key with `slh` does not count). `slh` is optional in the parser, because the root of the switch
  is checked under the classical trusted root as well (UP-6).
- PQ-4 (release signatures, threshold-capable, decision E2): `SHA256SUMS.sigs` =
  `{"signatures": [{"keyid", "sig", "slh"}]}` over the `SHA256SUMS` bytes (namespace and context
  `symbolon-release`), checked against the release role of the root with its threshold. It is decoded strictly as in
  UP-3 (unknown fields and trailing data refused, at most 16 entries, `sig` hex as in UP-4), and each key counts once.
  Raising the release
  threshold to 2 (a second, independent machine that rebuilds with `scripts/release-verify.sh` and signs, OI-163) is
  then a change of the root only. `SHA256SUMS.sig` (Ed25519 only) is still published for operators who check with
  `ssh-keygen -Y verify`; clients do not count it.
- PQ-5 (limits): clients that implement §10 fetch every `N.root.json` (also the shipped and the stored one) with at
  most 256 KiB and `timestamp.json` with at most 32 KiB, and accept `SHA256SUMS.sigs` up to 128 KiB, whatever the
  trusted root; all other limits of UP-2 stay.
- PQ-7 (hashes): in targets signed under a hybrid root, `sha3-256` is required for every target, so the binary is
  bound by a hash outside SHA-2 as well.
- PQ-8 (signing): the tools verify every SLH signature they make before they write it and stop on an invalid one (a
  fault during deterministic signing can leak key material).

### 10.4 Client rules

- PQ-6 (no way back, stateless): in UP-6, if the trusted root is hybrid, `N+1.root.json` MUST be hybrid. In UP-5, if
  the shipped root is hybrid, a stored classical root is not trusted. The protection does not depend on stored files
  (§5 step 6).
- UP-10 and UP-12 under a hybrid release role: a release is selectable only if the targets list
  `v/SHA256SUMS.sigs`, and UP-12 checks `SHA256SUMS.sigs` (PQ-4) instead of `SHA256SUMS.sig`. Under a classical
  release role the rules of §6 stay, so a fix can ship before the ceremony.

### 10.5 Switch (decision E4: before 1.0, with the next root renewal)

1. A release (still signed classically) ships the clients with §10.1–§10.4.
2. Ceremony with all three YubiKeys (C from the safe deposit box): `pq-enroll` per key, then root N+1 with hybrid
   keys for **every** role, signed on the offline system by 2 of 3 old (classical) and 2 of 3 new (hybrid) root keys
   (UP-6); epoch 1 and its nonce; the online SLH half generated on the offline system.
3. **One pull request** with everything that must hold under root N+1, because every key id changes and the old
   targets, snapshots and timestamps stop verifying: root N+1, hybrid targets with `sha3-256`, the SLH secret in
   `tuf-online`, `tuf.yml`, `release.yml` (`publish` checks `SHA256SUMS.sigs`), the check of `allowed_signers`
   against the root, the site check with the shipped root, and `SHA256SUMS.sigs` for the newest release (a new asset;
   no existing file changes), so that every release since step 1 stays selectable.
4. Every release from the switch on ships root N+1 or newer; a CI check verifies that
   `internal/update/trust/root.json` is the newest root under `release/tuf/` and is hybrid. A later release accepts no
   classical root at all.
5. Clients from before step 1 fail on root N+1 (unknown key type) and are reinstalled by hand.

Limit: a binary that ships a classical root and does not know root N+1 (an old copy installed later) can be led,
after W-Q, to a forged hybrid root with the attacker's keys, and PQ-6 then keeps it there. `docs/release.md` and the
release page name the first hybrid release, and older releases are marked as superseded.

### 10.6 Tools and ceremony

- `symbolon-tuf pq-enroll -name A [-root R.pub] [-targets T.pub] [-release L.pub]` (credential with credProtect 3,
  the measurement of PQ-1a, the root password generated with `-new-password` and typed back from both copies, public
  keys derived twice; writes `A-<role>.json` and `pq-credentials.json`; `-new-epoch` starts an epoch);
  `online-keygen` (the SLH half of the online key, a 0600 file that never overwrites); `root -release KEY…
  -release-threshold N` (hybrid keys); `sign -pq` (the SLH half from the YubiKey, exactly one connected) or
  `sign -slh-key FILE`, so `sign`, `release` and `renew` sign both halves; `publish -slh-key`; `add-signature -slh`
  carries the SLH half, so that the root is signed on the offline system; `sign-release` writes and checks
  `SHA256SUMS.sigs` (one entry per release key, entries of other keys or that do not verify dropped; at most 16
  release keys); `slh-sign` makes the SLH half over a `payload` for `add-signature -slh`. Each signature is checked
  against the root before it is written (PQ-8); files are written through a temporary file and a rename. Under a
  hybrid root `release` lists `SHA256SUMS.sig` only if the SSH half of a release key made it, and
  `SHA256SUMS.sigs` of a release may be replaced (its keys change with the epoch; `SHA256SUMS` does not). `hmac-secret` goes
  through `internal/ctap` (user verification, PIN protocol 2, `AssertTwo` for two salts).
- `symbolon-release`: under a hybrid root four touches and PIN entries per release: SSHSIG of `SHA256SUMS`, then
  `sign-release -sig SHA256SUMS.sig -pq` (one assertion for the release SLH half; the SSHSIG is taken from
  `SHA256SUMS.sig`), and after publishing SSHSIG and assertion for the targets. Not one assertion for both roles:
  targets are signed hours later in another process, which would hold a derived private key in memory meanwhile, and
  with the release and targets credentials on different YubiKeys (OI-163) one assertion cannot serve both. The
  switch is the newest root of the tag (and of `main` for the targets) having hybrid keys; `release` then also
  writes SHA3-256.
- `symbolon-tuf verify-release -root <file> -assets <dir>` for operators: checks `SHA256SUMS` against
  `SHA256SUMS.sigs` (`SHA256SUMS.sig` under a classical root) and the downloaded files against `SHA256SUMS`, and
  shows the release keys with the fingerprints of their SSH halves; no network. The root must come from an independent source; the fingerprints of the hybrid keys are
  published outside the channel (`docs/betrieb.md`, on paper).
- Signing only with the YubiKey attached directly, without a hub, dock or VM passthrough (the CTAP PIN protocol
  carries `prf_out` encrypted with P-256, so a recording of the USB traffic yields the key after W-Q).

### 10.7 Residual risk: the signing machine

The Ed25519 half never leaves the YubiKey. The SLH half is `prf_out`: whoever sees it once holds that key until the
next epoch. Before W-Q this gives nothing (the Ed25519 half is missing); after W-Q it is the whole key.

- Malware on the release machine harvests the SLH keys of targets and release today and forges after W-Q. Separate
  YubiKeys for targets and release (OI-274) do not help against this, because both `prf_out` reach the same machine.
  The protection is the release threshold of 2 on a second, independent machine (PQ-4, OI-163), switched on when
  such a machine exists (decision E2); until then the risk is accepted and limited by the epochs.
- The root is out of its reach: it is signed only on the offline system, and its salt needs the root password
  (PQ-1c), as long as the program on the offline system is trustworthy. A malicious signing program could leak
  `prf_out` through valid signatures: R is not checked by a verifier, so every SLH-DSA signature carries 16 freely
  chosen bytes. Hence the rule on the provenance of the offline binary in PQ-1c.

### 10.8 Tests

`core/crypto`: as in §10.1. `core/tuf`: a stripped `slh`, a mixed root (hybrid and classical keys), a classical root
after a hybrid one (by rotation and as the shipped root), duplicate halves in a root, halves from two entries, a
foreign context, `SHA256SUMS.sigs` missing, invalid or below the threshold, the limits of PQ-5, `sha3-256` missing.
`cmd/symbolon-tuf` and `internal/tufrepo`: the whole ceremony with an emulated `hmac-secret` (`internal/ctap/ctaptest`),
the derivation test vector, the root password (wrong, missing, spaces and case, a foreign character, a wrong length,
the read-back at enrolment), `salt_root` with an empty `P` differs from `salt_r` with `r` = `root`, credProtect below
3 and a missing UV flag refused, PQ-8 with an injected fault. Further: an epoch change end to end (new key ids,
re-signed targets, the newest release passes UP-12, an old `prf_out` and a salt of a later epoch evaluated in advance
are useless); the rotation classical → hybrid by a client of §10.5 step 1, with mixed entries and at the size limit;
UP-5 with a stored classical root of a higher version than the shipped hybrid one; `slh` on a classical key; release
threshold 2 met by two keys, not by one, not by one key signing twice; strict parsing of `SHA256SUMS.sigs`; the site
check of `tuf.yml` under a hybrid root; the CI check of §10.5 step 4; a client from before step 1 fails cleanly with a
format error.
