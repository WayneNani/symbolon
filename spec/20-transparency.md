# 20 Transparency log of account logs (phase 4, AP 4.2)

Draft 1. The server keeps an append-only Merkle tree with one leaf per account-log entry. Clients download the tree
incrementally, check that it grows append-only, and compare it with every account log they validate: their own and
those of the accounts they share with. Optional **witnesses** (a small separate program, `symbolon-witness`, that an
operator, a friend or a second Symbolon instance runs) co-sign tree heads they saw grow append-only. A client that
requires `k` witnesses uses another account's identity only once that account's log is covered by a tree head `k`
witnesses co-signed. Own devices compare tree heads through their existing gossip (07 §7).

Rules are numbered TL-1… (server and clients) and WI-1… (witnesses). Model: M14 (`spec/formal/m14-transparency.pv`).

## 1. Goals, parties and non-goals

The adversary is the server of 00 (it controls the tree, every response and the relay of co-signatures and gossip),
possibly colluding with a removed authority (a stolen device or code, F1) and with some witnesses.

| Party | Is | Learns |
|---|---|---|
| Server | the adversary of 00 | everything it has today; the tree adds nothing it does not know |
| Client (device, CLI, app) | honest | the leaves of the instance (§2: per pseudonymous account tag, how many account-log entries exist and when they were appended) |
| Witness | honest, or colluding with the server; up to `k − 1` of the witnesses a client requires may collude | tree sizes, roots, the internal node hashes of consistency proofs, the time of its polls |

Goals:

- **TP1 (split view).** The server cannot make two honest clients use two different entries at the same position of
  one account log (in particular two different identity keys) without detection: by one of the clients, by the
  account's owner, or because no `k` honest-and-colluding witnesses co-sign both views.
- **TP2 (withheld suffix).** A client learns from the tree how many entries an account log it monitors has; a server
  that serves fewer (a withheld rotation, AN-3, G7) is a rollback (`sync.ErrRollback`).
- **TP3 (recovery after total loss).** A device that joins without a handover (recovery code, passkey, security key:
  the residual case of F1 and CF-5) compares the presented own log with the logged one; with witnesses the comparison
  is against a history the server could not rewrite after the witnesses saw it (TL-10).
- **TP4 (witness privacy).** A witness learns no account id, no account tag, no entry and no entry hash: the witness
  API serves only tree heads and consistency proofs (WI-4).

Non-goals: the binding of handles to accounts (a handle lookup stays trust on first use with safety numbers, PN-1);
org and vault logs (they reference account logs; their forks are OI-16); availability (a server that withholds the
tree, co-signatures or gossip is detected only as staleness, TL-9); cross-user gossip of tree heads between contacts
(OI-201); proofs of misbehaviour for third parties (the server signs nothing, §2.3).

## 2. The tree

### 2.1 Hashing

The tree is the Merkle tree of RFC 9162 §2.1 with SHA-256: `MTH({}) = SHA-256("")`, a leaf hash is
`SHA-256(0x00 ‖ leaf_input)`, an inner node `SHA-256(0x01 ‖ left ‖ right)`, the split point is the largest power of two
smaller than the number of leaves. Inclusion and consistency proofs are those of RFC 9162 §2.1.3 and §2.1.4 and are
verified with the algorithms of §2.1.3.2 and §2.1.4.2 (paths of at most 64 hashes). The prefix bytes 0x00 and 0x01
are RFC 9162's domain separation; `leaf_input` itself starts with a label (01 §13):

```
Leaf       = { v: 1, account: hash, seq: uint, entry: hash }    # account = tag of the account, entry = entry_hash
leaf_input = LABEL("tlog-leaf") ‖ CBOR(Leaf)
tag(a)     = H(LABEL("tlog-account") ‖ a)                       # a = the 16-byte account id
```

- TL-1 (what is logged): the server appends exactly one leaf per account-log entry, `{account: tag(log.id), seq,
  entry: entry_hash}`, in the database transaction that stores the entry, in commit order. Org and vault logs are not
  logged. Leaves are never removed; an account deletion (05 §15.1) leaves its leaves in place (they contain no
  personal data: a hash of a random id, a position and a hash).
- TL-1a (tag): the account id is random (128 bits), so a tag is a commitment to it for anyone who does not know the
  id. Co-members and authors know the ids of the accounts they share with and can recognise their tags; the server
  knows every tag.

### 2.2 Tree heads and co-signatures

```
TreeHead = { v: 1, origin: text, size: uint, root: hash }       # origin = the server origin (07 §2 "server")
Cosig    = { v: 1, witness: bytes, time: uint, sig: bytes }      # witness = the witness's Bundle (01 §7)
sig      = Sign(witness, "tlog-cosign", CBOR({ head: TreeHead, time: uint }))
```

- TL-2: a co-signature states that the witness verified, at `time` by its own clock, that `head` extends every head it
  co-signed before (WI-2). It is identified by `kid(witness)`. Clients configure witnesses by kid (out of band: from
  the operator, `docs/betrieb.md`); a co-signature by any other key is ignored.
- TL-15 (time bound): a co-signature whose `time` lies more than 600 seconds (`MaxAhead`) after the clock of the
  party that verifies it is refused: the server does not store it (TL-14, `INVALID_ARGUMENT`; this also keeps every
  stored time below 2^63), a client neither keeps nor counts it (TL-5, TL-10). A client still compares its head with
  the view (TL-5a): a signed head that does not fit the view is a split whatever its time. Without the bound an
  honest witness whose clock runs ahead (the signature is its own, so no forgery is needed) would make one
  co-signature pass as fresh on a new device for as long as its clock is ahead (TL-10), and would keep its later,
  honest co-signatures of the same size out at the server (TL-14) and at clients (TL-5: "newest"). 600 seconds
  absorb ordinary clock drift between witness, server and devices. A co-signature kept before this rule (a client's
  state, the server's table) whose time lies more than 600 seconds after its verification counts as **stale**: it is
  not fresh for TL-10, TL-9 reports the witness, and the witness's next valid co-signature of the same or a larger
  size replaces it, whatever its time. Its size still counts for the witnessed size (TL-5) like that of any older
  co-signature: the size the witness signed does not depend on its clock. The server deletes such rows once
  (migration 00031: witness time more than 600 seconds after the row was stored).

### 2.3 No server signature (decision)

The server does not sign tree heads. A server signature would make a split view provable to third parties, but it
would not detect anything the co-signatures and the clients' own checks do not detect, and it would give the server a
long-lived signing key to manage, store and rotate. Detection rests on witnesses (TL-5), on the clients' monitoring
(TL-3, TL-4) and on the own devices' gossip (TL-6).

## 3. Server (TL-1, TL-11…TL-14)

- TL-11 (append): the leaf is built and hashed in the database (a trigger on the account-log insert, under one lock
  for the whole tree), together with the compact range of the tree (`frontier`, at most 64 subtree roots, RFC 9162
  §2.1.2). The tree head is computed from the frontier. A failure of the leaf append fails the entry append.
- TL-12 (public API, no session): `GetTreeHead` (the caller names the origin it expects; another one is refused)
  returns `size`, `root` and the stored co-signatures, each with the size and root it signs;
  `GetConsistencyProof(from, to)` with `0 < from ≤ to ≤ size` returns the proof (anything else is
  `INVALID_ARGUMENT`: the empty tree needs no proof); `AddCosignature` stores a co-signature. These three serve
  witnesses; they never return leaves, tags or entry hashes (TP4). Rate limited like every public call. The work of a
  call does not grow with the tree: each API process keeps the root of every perfect subtree (`tlog.Tree`, about
  64 bytes per leaf), extends it from the database only by the leaves appended since its last call, checks it
  against the head's root (and rebuilds it once if a restored database does not match), and computes a proof or a
  root at an older size from O(log² n) of those nodes.
- TL-13 (leaves, session): `GetTreeLeaves(start, end)` returns the encoded `Leaf` values with `start ≤ index < end`, at
  most 1024 per call, to a signed-in session of an account's own authority with the `account.read` privilege (row
  level security: `app.current_account_id()` set and `app.may('account.read')`). A machine session has no account in
  the database context and is served no leaves (an empty page, which a client treats as `ErrMalformed`): machines do
  not scan the tree today; how they verify their owner's log against it is OI-200. Every account of the instance
  therefore learns, per tag, the number of account-log entries and when they were appended (TL-1a); this is the
  price of monitoring without an index the server could lie about.
- TL-14 (co-signatures): the server keeps the newest co-signature per witness kid that the operator allows
  (`SYMBOLON_WITNESSES`, at most 8 kids). It stores one only if the signature verifies, `head.origin` is its own
  origin, `time` is at most 600 seconds after the server's clock (TL-15; otherwise `INVALID_ARGUMENT`, like a
  signature that does not verify), `1 ≤ head.size ≤ size`, `head.root` is its tree's root at `head.size`, and it is
  newer than the stored one (a larger size, or the same size and a later time). The checks protect the server's storage, not the clients: a
  client re-verifies everything (TL-5).

## 4. Witnesses (WI-1…WI-6)

`symbolon-witness` is a separate binary (`cmd/symbolon-witness`, Apache-2.0) without database, accounts or listening
socket. It polls one Symbolon server.

- WI-1 (state): its key is an authority key bundle (01 §7) built from a random 160-byte seed (02 §3, A9) kept in a
  0600 file; its state
  is one file `{v: 1, origin, size, root}`, written atomically. Nothing else is stored, and it never stores a leaf.
- WI-2 (poll): every interval (default 5 minutes) it fetches the tree head. A head with `size < state.size` is a
  rollback and a head with `size = state.size` and another root an equivocation (also for the empty state: a head
  of size 0 must carry the empty root, else the state written would not load again): it refuses, logs the conflicting
  head and keeps its state. For `size > state.size` it fetches the consistency proof from `state.size` (none for an
  empty state) and verifies it (RFC 9162 §2.1.4.2). It then **writes the new state first** and only then signs `{head,
  time: now}` and uploads the co-signature (`AddCosignature`). A head equal to the state is co-signed again with the
  new time, so that a recent co-signature exists while the tree does not change (TL-10).
- WI-3 (append-only): a witness never co-signs a head that its state does not extend and never lowers its state; a
  crash between the state write and the upload loses one co-signature, never consistency.
- WI-4 (privacy): the witness reads only `GetTreeHead` and `GetConsistencyProof`. It learns the size of the tree over
  time (the number of account-log appends on the instance) and nothing else.
- WI-5 (first head): a witness with an empty state accepts the first head it sees (trust on first use of the tree).
  An operator who sets up a witness for an existing instance compares the first co-signed head with a device's
  `symbolon transparency status` (`docs/betrieb.md`).
- WI-6 (keys): the witness prints its kid at setup (`symbolon-witness init`); the operator publishes it out of band.
  Losing the seed means a new kid; clients that require the old one keep their last co-signature until the user
  replaces the kid (TL-9 warns).

## 5. Clients (TL-3…TL-10)

### 5.1 View and scan

Each holder keeps a **view** in its client state (07 §2 `tlog`): the newest verified tree head (size and root), the
frontier of that tree, and per tag the logged entry hashes in order and the index of the tag's last leaf.

- TL-3 (scan): a sync of the tree fetches the head and its co-signatures, then the leaves from the view's size to the
  head's size. Each leaf decodes strictly (≤ 128 bytes, `v = 1`) and extends the frontier; the root over the extended
  frontier must equal the head's root. A head smaller than the view is a **rollback**, the same size with another root
  or leaves that do not produce the root are a **split**: both are alarms (TL-7). A view is bounded to 131 072 leaves
  (`ErrTooLarge` beyond: an instance of that size needs an index, OI-202).
- TL-3a (sequence per account): a leaf whose `seq` is the next position of its tag extends the tag's entries. Any
  other `seq` (a position the tag holds already, or a gap) is a **conflict**: the leaf index, tag and seq are kept as
  evidence (at most 64). A conflict at a position the tag holds replaces the hash of that position and keeps the
  later positions (the view follows, position by position, the branch logged last, whatever the order in which the
  server logged two branches); a gap is not filled. An honest server never produces a conflict: it holds one entry
  per position (03 §1) and logs each entry once.
- TL-3b (when): a client scans before key material leaves the account (TL-8), when the user asks for the status or
  a verification (TL-10), and otherwise at least once per `ScanInterval` (1 hour) of use; while an alarm stands it
  reports it on every use. The view keeps the time of the last scan that was due (`scanned`); a scan in between
  that finds no new leaves leaves the state unwritten (CS-4). A split or forged entry the server shows a client is
  thus detected at its next use after the interval at the latest, and before any key material reaches the forged
  key.

### 5.2 Monitoring

After the scan the client compares the view with the account logs it validated:

- TL-4 (own log and pinned peers): for its own account and every pinned account (PN-1, any state) whose log it holds,
  - TL-4a: every position it had validated **before** it fetched the head (the own log's acknowledged entries,
    validated when the device was restored or synced, or `pin.seen`) is logged: the tag holds at least that many
    entries;
  - TL-4b: the logged entries and the validated copy agree position by position, as far as both reach;
  - TL-4c: for the own account, if the tag holds more entries than the copy, the client fetches the log and
    validates up to the logged length; a server that serves less is a rollback (TP2). For a pinned account a shorter
    copy is not an alarm (a former co-member is served a prefix only, 05 SH-2a); the key gate requires the full
    logged length before key material goes to it (TL-8b);
  - TL-4d: a conflict of the tag (TL-3a) at a leaf index at or above the acknowledged baseline (TL-7) is an alarm.

  A pinned account's log is fetched only when its logged sequence grew since the last comparison (the view keeps per
  tag how many entries were compared).

  A disagreement under TL-4a or TL-4b is an alarm (`unlogged`, `mismatch`). For the own account TL-4b compares the
  acknowledged entries (05 §18: pending entries are not on the server yet). The comparison of the own log is how the
  owner detects that the server logged (and so showed someone) another entry for one of its positions; the
  comparison of a peer's log is how a client detects that the server shows it another log than it logged.

### 5.3 Witnesses

- TL-5 (co-signatures): a holder may configure up to 8 witness kids and a threshold `k` (1 ≤ k ≤ number of kids;
  none configured: `k = 0`). For each co-signature whose kid is configured, it verifies the signature and
  `head.origin`, and compares the co-signed head with its view (TL-5a); one more than 600 seconds ahead of the
  client's clock is not kept (TL-15). The **witnessed size** is the `k`-th largest
  co-signed size among valid co-signatures, after each witness's newest valid one (0 with fewer than `k`).
- TL-5a (comparing a head with the view): a head larger than the view is a rollback towards this client (the server
  showed a larger tree to someone else); the same size must have the same root; a smaller head must be proved a
  prefix of the view by a consistency proof the client fetches (`GetConsistencyProof`). A failure is a **split**
  alarm. TL-5a applies to co-signed heads, to heads of own devices' gossip (TL-6) and to the floor of a handover
  (TL-6a).

### 5.4 Gossip between own devices

- TL-6: the gossip payload of 07 §7 carries the device's view as `tlog: {size, root}` (optional key). A device that
  reads a record of another own device compares that head with its view (TL-5a) after its own scan. This extends
  XC-2 to the tree: a server that keeps two trees for two own devices is detected when either reads the other's
  record. XC-3 holds: a record the server withholds only delays detection (XC-4 warns after 7 days).
- TL-6a (handover): the handover of 07 §5 carries `tlog: {head: {size, root}, witnesses: [kid], threshold}` (optional
  key). The receiver takes the witness kids and the threshold if it has none configured, and keeps the head as a
  **floor**: its next scan must reach at least that size and the floor must be a prefix of its view (TL-5a).

### 5.5 Alarms and the key gate

- TL-7 (alarm): an alarm (`rollback`, `split`, `conflict`, `unlogged`, `mismatch`) is written to the client state
  with its kind, the client's time, the sizes involved and, for an alarm about one monitored account (`conflict`,
  `unlogged`, `mismatch`, and the rollback of TL-4c), that account's tag, **even though the operation that found it
  fails** (an exception to CS-10, like follow-ups). It stays until the user acknowledges it (`symbolon transparency
  accept`), which drops the view, sets the acknowledged baseline to the server's current size and scans again from
  the first leaf: conflicts below the baseline are evidence the user has seen and are no longer alarms. The waivers
  of TL-7a (the own account's and those of moved pins) are carried over to the new view (the user acknowledged them
  before). Acknowledging is a user decision like a
  fork resolution; the CLI and the apps show the evidence first. In the desktop and Android apps (`internal/vaultapp`)
  the alarm and unacknowledged conflicts are entries of the notification area that no other action hides: only the
  user's acceptance after the evidence was shown resolves them, and an alarm the new scan finds again stays. The apps
  scan on a sync when the scan is due (TL-3b) and whenever the user opens the status; a local session (07 CS-19)
  shows the persisted view and scans nothing.
- TL-7a (after an accepted fork resolution, 03 FR-5): a forked account log leaves both branches in the tree from
  the fork point on, so the device that switched (and the owner's other devices) would see conflicts and
  mismatches forever. When the user accepts a resolution of the own account log, the client acknowledges them in the
  same step (`Engine.AcknowledgeSwitch`, the CLI's `fork accept`), for the own account only: unless an alarm is set
  that the fork does not explain (another kind than conflict or mismatch, or one that does not name the own
  account's tag: another account's, the tree's, or none in a state written before alarms named the account), it
  clears the own account's alarm, keeps the view and brings it up to the server's tree (a smaller or diverging tree
  is an alarm as in TL-3), sets the **own tag's** baseline to the view's size and stops comparing the own account's
  positions from the abandoned seq up to the number of positions the tree holds now (the waiver of the view). This
  step is stored as the user's decision; then the view is checked as by a sync (TL-4…TL-6a): every other tag's
  conflicts above the global baseline, the handed-over floor and the witnesses' co-signatures are compared as
  before, so a server that equivocated on a peer's log is not acquitted by the owner's genuine fork. Positions of the
  own account logged afterwards are compared again, and a conflict logged afterwards is an alarm. An alarm the fork
  does not explain is left as it is: the user checks it with `symbolon transparency accept`. When the user moves the
  pin of another account to a resolved branch (03 FR-12), the client does the same for that account in the same
  step (`Engine.AcknowledgePeerSwitch`, the CLI's `contact fork accept`, the desktop's contacts view): the alarm it
  may clear is a conflict or mismatch of that account's tag, the acknowledged conflicts and the waived positions
  (from the newest switch of that pin's abandoned seq on) are that tag's. The waivers of every tag are carried over
  when the user acknowledges the tree (TL-7). Vault and org logs (FR-6…FR-10) are not logged.
- TL-8 (key gate): before a client seals key material to another account's identity (a grant, the envelopes of a
  vault rotation, emergency shares and releases: 05 §8, §9, 12), it brings its view up to date in the same operation
  (once per operation) and requires
  - TL-8a: no alarm;
  - TL-8b: the recipient's validated log is exactly the logged sequence of its tag (same length and hashes):
    entries the server serves but has not logged are `sync.ErrUnlogged`;
  - TL-8c: with `k ≥ 1`, the index of the tag's last leaf is below the witnessed size: otherwise
    `sync.ErrUnwitnessed` ("waiting for witnesses"; a later run succeeds once the witnesses polled).

  Without a configured witness TL-8c is skipped: the client then relies on TL-3a, TL-4 and TL-6 alone, which detect a
  fork the server logs in one tree but not a server that keeps a separate tree per client and never shows one
  client's tree to the owner (model M14 S1; the limit of TP1 without witnesses).
- TL-9 (staleness, warnings only): the status reports a configured witness whose newest valid co-signature is older
  than 24 hours by the client's clock, and the own account's newest leaf when it stays above the witnessed size for
  more than 24 hours. Both mean the witness is down or the server withholds its co-signatures; neither can be told
  apart from the other, so they are warnings, not alarms.

### 5.6 Recovery after total loss

- TL-10 (fresh view): a holder without a view (a new device; one that joined by recovery code, passkey or security key
  without a handover) scans from the first leaf. Before the user confirms a device by its history (CF-5), the client
  shows the transparency verdict of the presented own log: whether TL-4 holds for it against the whole tree, and,
  when witnesses are configured (the user types their kids on the fresh device, `docs/betrieb.md`), whether the
  presented head is covered by `k` co-signatures that are **fresh** (time within 24 hours of the device's clock and
  not more than 600 seconds ahead of it, TL-15: nothing else bounds a co-signature this device verified just now). An
  alarm blocks the confirmation. Because an honest witness co-signs only extensions of its state (WI-3) and co-signs
  its current state on every poll (WI-2), a fresh co-signature covers every entry the witness saw more than a poll
  interval ago: a fork or a rollback of the own log behind it shows up as a conflict, a mismatch or a longer tag
  (TP3). Without witnesses the comparison is against the server's own tree only, which a server that forks the
  recovering device can fork as well (the residual limit of 00 and CF-5 stays).

## 6. What each party can do

| Party | Can | Cannot |
|---|---|---|
| Server | withhold the tree, co-signatures and gossip (detected only as staleness, TL-9); keep a separate tree for a client and its owner when no witness is required (TL-8 limit) | show two clients different entries at one position of a log both monitor in one tree (TL-3a), log an entry other than the one it serves to a monitoring client (TL-4b), roll the tree back (TL-3), make a client use a key that `k` witnesses have not seen (TL-8c), get co-signatures from an honest witness for two diverging trees (WI-3) |
| Removed authority with the server | present a fork to a fresh device | make a recovering device with fresh witness co-signatures accept it (TL-10) |
| Up to `k − 1` colluding witnesses | co-sign anything | make a client that requires `k` accept a split view: the `k`-th co-signature comes from an honest witness |
| `k` colluding witnesses (or `k = 1` and one colluding witness) | let the server split the view (model M14 L1, stated limit) | – |
| Witness (honest or curious) | learn the tree size over time | learn account ids, tags, entries or which account changed (TP4) |

## 7. Formats and limits

| Object | Limit |
|---|---|
| `Leaf` (CBOR) | ≤ 128 bytes, canonical, `v = 1` |
| `Cosig` (CBOR) | ≤ 16 KiB |
| leaves per `GetTreeLeaves` | ≤ 1024 |
| consistency and inclusion proofs | ≤ 64 hashes |
| witnesses per client or server | ≤ 8 |
| co-signature time after the verifier's clock (TL-15) | ≤ 600 s |
| conflicts kept as evidence | 64 |
| leaves in a client view | 131 072 |

Labels (01 §13): `tlog-leaf` (prefix of `leaf_input`), `tlog-account` (tag), `tlog-cosign` (Sign).

## 8. Tests

- `core/tlog` (strict): RFC 9162 hashing against fixed vectors and against a naive recursive implementation for every
  tree size up to 70, inclusion and consistency proofs for every pair of sizes up to 70 (generated, verified, and
  every single-bit and length mutation rejected), the frontier, strict decoding of leaves, heads and co-signatures,
  the witness's decision (WI-2, WI-3); fuzz targets for the decoders and the proof verifiers.
- `core/sync`: scans across restarts, conflicts, monitoring of own and peer logs, co-signatures with thresholds,
  gossip heads, handover floors, alarms that persist, the key gate.
- Implementation: `core/tlog`, `core/sync/transparency.go`, `core/client/transparency.go`,
  `server/internal/api/transparency.go`, `server/internal/store/tlog.go`, migration 00022, `internal/witness`,
  `cmd/symbolon-witness`, `cmd/symbolon/transparency_cmds.go` (the desktop and mobile apps: OI-203).
- Harness (06): `TestRule_TL_SplitView`, `TestRule_TL_TreeRollback`, `TestRule_TL_ForgedHead`,
  `TestRule_TL_WitnessCollusion`, `TestRule_TL_UnloggedEntry`, `TestRule_TL_RecoveryFork`.
- `server/`: the leaf of the database trigger equals `core/tlog`'s, proofs against `core/tlog`, co-signature
  acceptance, the public API serves no leaves; an end-to-end run with a witness (`server/internal/e2e`).
