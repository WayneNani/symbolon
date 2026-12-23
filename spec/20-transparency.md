# 20 Transparency log of account logs (phase 4, AP 4.2)

Draft 1. The server keeps an append-only Merkle tree with one leaf per account-log entry. Clients download the tree
incrementally, check that it grows append-only, and compare it with every account log they validate: their own and
those of the accounts they share with. Optional **witnesses** (a small separate program, `symbolon-witness`, that an
operator, a friend or a second Symbolon instance runs) co-sign tree heads they saw grow append-only. A client that
requires `k` witnesses uses another account's identity only once that account's log is covered by a tree head `k`
witnesses co-signed. Own devices compare tree heads through their existing gossip (07 §7).

Rules are numbered TL-1… (server and clients) and WI-1… (witnesses). Model: M14 (`spec/formal/m14-transparency.pv`).

§9 specifies the switch of tree heads, co-signatures and the way to the witnesses to the C2SP formats (checkpoints,
a log signing key, push to witnesses others run; OI-303, owner decisions of 2026-12-21). It is **specified, and only
its core is implemented** (P1 and P6; nothing uses it yet): until the switch, §1–§8 describe the log as it is, and a
rule that §9 changes says so.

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
(OI-201); proofs of misbehaviour for third parties (the server signs nothing, §2.3; from the switch of §9 the log key
makes them possible, CL-5).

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

From the switch of §9 these formats are replaced by C2SP checkpoints and co-signatures (CP-1…CP-3, CO-1…CO-6).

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

### 2.3 No server signature (decision of draft 1, reversed by §9.3)

The owner's decision E2 of 2026-12-21 reverses this section: from the switch of §9 the server signs checkpoints with
a log key (LK-1…LK-5), which C2SP witnesses require. The key serves access to those witnesses and evidence for third
parties, not the clients' trust (LK-4). Until the switch the server does not sign, as follows.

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
  §9.5 restates TL-12 for the switch.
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
  §9.5 restates TL-14 for the switch (one record per co-signer).

## 4. Witnesses (WI-1…WI-6)

`symbolon-witness` is a separate binary (`cmd/symbolon-witness`, Apache-2.0) without database, accounts or listening
socket. It polls one Symbolon server. §9.6 changes WI-1, WI-2 and WI-6 at the switch (C2SP output, a second key);
WI-3…WI-5 stay.

- WI-1 (state): its key is an authority key bundle (01 §7) built from a random 160-byte seed (02 §3, A9) kept in a
  0600 file; its state
  is one file `{v: 1, origin, size, root}`, written atomically. Nothing else is stored, and it never stores a leaf.
- WI-2 (poll): every interval (default 5 minutes) it fetches the tree head. A head with `size < state.size` is a
  rollback and a head with `size = state.size` and another root an equivocation (also for the empty state: a head
  of size 0 must carry the empty root, else the state written would not load again): it refuses, logs the conflicting
  head and keeps its state. For `size > state.size` it fetches the consistency proof from `state.size` (none for an
  empty state) and verifies it (RFC 9162 §2.1.4.2). It then **writes the new state first**, so that it survives a
  power failure (the file synced, renamed over the old one, the directory synced; an error of any step ends the
  round), and only then signs `{head, time: now}` and uploads the co-signature (`AddCosignature`). A head equal to the
  state is co-signed again with the new time, so that a recent co-signature exists while the tree does not change
  (TL-10).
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
  and 65 536 accounts (`ErrTooLarge` beyond: an instance of that size needs an index, OI-202), and to the room the
  client state has (07 CS-22). A tree beyond a bound stops only the scan: the view stays as it was, the client reports
  it, and vaults, gossip and everything else go on; the key gate (TL-8) stays closed for logs it cannot check. Leaves
  that do not produce the root are a split also then.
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
  From the switch of §9 a co-signer counts by CO-1 and `pq_min` (CO-6, CL-2).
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
  From the switch of §9 the handover also carries the generation and the co-signers (CL-4).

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
| account tags in a client view | 65 536 |

Labels (01 §13): `tlog-leaf` (prefix of `leaf_input`), `tlog-account` (tag), `tlog-cosign` (Sign; retired at the switch
of §9). The formats and limits after the switch are in §9.9.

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
- The tests of the switch (§9) are planned with its implementation (§9.11).

## 9. C2SP checkpoints, log key and push witnesses (OI-303)

**Specified 2026-12-22** (OI-303; work packages P1–P6 of `docs/entwurf-c2sp-checkpoint.md`, owner decisions E1–E11 of
2026-12-21 in its §12). **P1 and P6 are implemented** (2026-12-22): the formats, signatures and decisions of §9.2 and
§9.4 in `core/crypto` and `core/tlog`, and the differential test `tools/notediff`. **P2–P4 are open**: server, witness
and clients do not use them yet. Until the switch (§9.10), §1–§8 describe the log as it is: tree heads are CBOR
`TreeHead`, co-signatures are hybrid `Cosig` under `tlog-cosign` identified by kid, the server signs nothing (§2.3) and
witnesses only poll. From the switch, a tree head is a C2SP checkpoint (tlog-checkpoint over signed-note), the server
signs it with a log key, witnesses co-sign it in the C2SP cosignature formats, and the server also pushes checkpoints to
witnesses that speak tlog-witness, so that witnesses others run (public ones of the witness network included) can
co-sign. The tree, its leaves, the hashing and the proofs (§2.1: RFC 9162 §2.1 is bit for bit RFC 6962, which C2SP
requires), the client's view, monitoring, alarms, the key gate and gossip stay as they are.

The C2SP specifications referred to are signed-note, tlog-checkpoint, tlog-cosignature and tlog-witness, each v1.1.0
(c2sp.org, read 2026-12-21). Rules are `CP-` (checkpoints), `CO-` (co-signatures), `LK-` (log key), `WP-` (witness
protocol) and `CL-` (clients). A TL- or WI- rule that changes is either restated with "(from §9)" (TL-12, TL-14,
WI-1, WI-2, WI-6) or changed by a rule here that names it (TL-5, TL-6, TL-6a by CL-2 and CL-4); the others stay. The
draft's `CS-` rules are `CO-` here (`CS-` is the client state of 07).

### 9.1 What changes and why

- C2SP witnesses co-sign only checkpoints signed by the log's key (tlog-witness answers 403 without a valid one), so
  the server needs a key (§9.3). It gives the clients no security, since the server is the adversary of 00 and
  clients keep checking everything themselves; it gives access to such witnesses and makes a split view provable to
  third parties (CL-5).
- **Witnesses secure consistency only within one origin** (tlog-cosignature: per co-signer and log). A server that
  chose the origin per client could show each client a tree of its own, each witnessed under its own origin (M14 S1
  again). The client therefore computes the origin from its own server URL (CP-1) and never takes it from the server,
  and a new tree generation needs the user's confirmation and a continuity check (CL-1).
- Gain, stated honestly: with no more witnesses than today, split-view detection does not change. The gain is
  interoperability (foreign witness software such as litewitness or transparency-dev/witness), access to public
  witnesses (`k ≥ 1` without a friend who runs `symbolon-witness`), smaller `GetTreeHead` answers and provable
  misbehaviour. The costs: a long-lived server key with its lock (LK-3), outbound HTTP from the server, a
  post-quantum step back for witnesses with Ed25519 only (CO-6, §9.8), the tree size recorded by third parties, and a
  restore from an older backup costs the origin (§9.8).

### 9.2 Checkpoints (CP)

```
<origin>                                                   # CP-1: <host>/symbolon-tlog/<n>
<size>                                                     # ASCII decimal, no leading zeros
<root>                                                     # base64 of the 32-byte RFC 9162 root

— <origin> base64(keyID ‖ signature)                       # log key, signed-note type 0x01 (LK-1)
— <name> base64(keyID ‖ u64be(time) ‖ signature)           # co-signer, Ed25519 cosignature, type 0x04
— <name> base64(keyID ‖ u64be(time) ‖ signature)           # the same co-signer, ML-DSA-44 cosignature, type 0x06
```

`keyID = SHA-256(name ‖ 0x0A ‖ type ‖ public key)[:4]` (signed-note); a line starts with U+2014 and a space.

- CP-1 (origin): the origin is `<host>/symbolon-tlog/<n>`. `host` is the host of the server origin the holder is
  configured with (07 §2 `server`), lowercase, an internationalised name in its ASCII form, an IPv6 literal in brackets
  and in its canonical form (RFC 5952), followed by `:<port>` only when the origin names a port other than its scheme's
  default, so that every client of one server computes the same origin. The host is a DNS name of letters, digits and
  inner hyphens or an IP address; a trailing dot, a zone, an empty port and port 0 are refused, and so is an
  internationalised name that is not yet in its ASCII form (the conversion belongs where the server URL is entered). `n
  ≥ 1` is the generation of the tree (CL-1; the server's from its configuration, LK-1). A client computes the origin and
  never takes it from the server; a witness takes it once at its setup (WI-1 from §9). The version of the old `TreeHead`
  goes away: it is in the format and in `n`. A new tree (28 W-H), a restore from an older backup and the loss of the log
  key start a new generation (§9.8).
- CP-2 (no extension lines): a checkpoint with extension lines (lines between the root and the blank line) is
  malformed for Symbolon: ML-DSA-44 co-signatures do not cover them (tlog-checkpoint: NOT RECOMMENDED), and Symbolon
  has nothing to put there.
- CP-3 (strict, decision E7): a note is at most 64 KiB with at most 24 signature lines, valid UTF-8 without control
  characters (below U+0020) other than `\n`, base64 only in its canonical form (standard alphabet with padding; decoded
  and encoded again it is the same); the origin line equals the expected origin byte for byte (CP-1); the size is
  decimal without leading zeros and below 2^63 and the root exactly 32 bytes, and both encode again to themselves; size
  0 has the empty root (§2.1); a line's name is a key name of tlog-cosignature (1 to 255 bytes, no Unicode space, no
  `+`; an origin, as the name of its log key, too), and its key ID is followed by at least one byte; two signature lines
  with the same name **and** the same key ID are malformed (tlog-checkpoint: MUST NOT). Any violation is `ErrMalformed`
  for the whole note. A co-signature time of 2^63 or more makes only its line invalid (CO-4): the parser does not know
  the type of an unknown key's line, and one such line must not void the others. 24 lines hold one or two log lines and
  8 co-signers with two keys each (18); signed-note requires verifiers to accept at least 16. Parser and verifiers are
  Symbolon's own in `core/tlog` over `core/crypto` (CM-4), compared in an own module `tools/notediff` with
  `golang.org/x/mod/sumdb/note` and `github.com/transparency-dev/formats`, whose expected differences are the stricter
  rules of CP-3 and those named in its tests (docs/entscheidungen.md 2026-12-22).

### 9.3 Log key (LK)

- LK-1 (key): the server holds one Ed25519 log key (signed-note type 0x01) per generation. Its name is the origin
  (CP-1), its key ID as in signed-note. The secret is a 32-byte seed from the CSPRNG, a Podman secret or a file of
  mode 0600; it is backed up, but never restored together with the lock of LK-3a. A new generation gets a new seed,
  and a lost seed needs a new generation (§9.8). The generation `n` is operator configuration, not database content,
  so that a restored database cannot set it back.
- LK-2 (use): the log key signs checkpoint texts only (CP-1…CP-3), without a prefix of its own (C2SP defines none),
  and nothing else. A collision with Symbolon's other signatures is excluded: `Sign` messages begin with
  `LABEL("sig")` (01 §6), session signatures with `LABEL("session-sig")` (01 §6.1), and the keys are separate.
- LK-3 (one signer): only the push worker (WP-1) signs, and an instance runs exactly one (an advisory lock in the
  database), also when no push witness is configured. It signs a checkpoint of the current tree when the tree grew
  since its last signature, at most once per signing interval (5 minutes, the poll interval of WI-2; an operator
  setting), and only behind the lock of LK-3a. `GetTreeHead` signs nothing (TL-12 from §9). A checkpoint thus becomes
  public only after it passed the lock; a server that signed on every public request would sign inconsistently after a
  restore and incriminate itself before the witnesses.
- LK-3a (consistency lock): per origin one file `{origin, size, root}` of the newest checkpoint signed, on a volume
  of its own that holds neither a backup of the database nor one of the seed, used under a file lock and written with
  fsync before the first signature of a new size. The signer signs a checkpoint of size `s` only if `lock.size ≤ s`
  and the database tree's root at `lock.size` equals `lock.root`; otherwise it refuses and raises an alarm in the
  server log. A new generation starts without a lock (LK-3b).
- LK-3b (external anchor): while the lock of the current origin is missing (first start, new generation, lost
  volume), the signer first fetches the newest co-signed checkpoint of the origin from every configured witness that
  offers the monitoring endpoint of tlog-witness (`GET <prefix>/<hex(SHA-256(origin))>/checkpoint`). If one is
  larger than the database tree or not a prefix of it (consistency proof from the database), it does not sign. It
  never sends a signed checkpoint to try. When no witness offers the endpoint, it signs without a lock only after the
  operator confirmed (`symbolon-admin tlog resume`, after comparing the tree with a device's `symbolon transparency
  status`): trust on first use, as WI-5.
- LK-3c (limit): a restore at host, VM or volume level that also sets the lock back is detected only through the
  anchor of LK-3b, and without a witness that offers the monitoring endpoint by nobody. After every such restore the
  operator starts a new generation (`docs/betrieb.md`).
- LK-4 (what the key gives): nothing for the clients' security: clients keep checking everything themselves
  (TL-3…TL-10) and do **not** pin the log key (it is tied to origin and generation, which they pin, CL-1). It gives
  access to C2SP witnesses and evidence for third parties (CL-5). `GetTreeHead` reports the log's verifier key for
  information; a client checks the log line of a note against it (CO-4) and keeps notes with a valid log line as
  evidence.
- LK-5 (post-quantum): an ML-DSA-44 log line (type 0x06, name = origin) is allowed and may be added later as a second
  log line; the witness network expects 0x01 today. Without it the evidence of CL-5 loses its value at W-Q (28).

### 9.4 Co-signatures (CO)

- CO-1 (co-signer): clients and the server know a witness as a **co-signer** `{name, keys}`: a name and a set of
  verifier keys in signed-note's form (`name+hex(keyID)+base64(type ‖ public key)`) of type 0x04 (Ed25519, 32 bytes)
  or 0x06 (ML-DSA-44, 1312 bytes), at most one of each type. It replaces the kid. A co-signer counts for a checkpoint
  only if **every** configured key gave a valid line over exactly this checkpoint (AND, as 01 SG-4): with a line
  missing or invalid it does not count, so a server that drops the ML-DSA line gains nothing. Two co-signers of one
  configuration differ in name and in every key (the Ed25519 cosignature does not sign the name). A co-signer with a
  0x06 key is **post-quantum capable**. A verifier key is read as strictly as a note (CP-3): lowercase hex, canonical
  base64, the key ID of this key; type 0x01 is never a co-signer's.
- CO-2 (time): a line's time is the timestamp of tlog-cosignature. A co-signer's time for a checkpoint is the minimum
  over its lines; lines of one co-signer more than 300 seconds apart make it not count. TL-15 applies to every line:
  a line more than 600 seconds after the verifier's clock makes the co-signer not count (the server does not store
  the record, a client does not keep it), and the checkpoint is still compared with the view (TL-5a). Time 0 is never
  fresh (TL-10): an ML-DSA-44 subtree co-signature over `[0, size)` has time 0 and is byte for byte one of the
  checkpoint with time 0.
- CO-3 (verification): Ed25519 as RFC 8032 with the checks of 01 SG-2 (canonical S and R) and the key check of BV-2,
  over `"cosignature/v1\ntime <t>\n"` followed by the checkpoint body; ML-DSA-44 as FIPS 204 with the **empty context**
  over tlog-cosignature's `CosignedSubtree` (label `subtree/v1\n\0`, name, time, origin, start 0, end = size, root).
  tlog-cosignature does not state the empty context in words; its reference (`transparency-dev/formats`) and
  `golang.org/x/mod/sumdb/note` sign and verify with it, and `tools/notediff` and vectors from both and from torchwood
  fix it (P6). A time is below 2^63. Both live in `core/crypto` (CM-4) over `crypto/ed25519` and `crypto/mldsa` of the
  standard library.
- CO-4 (invalid lines): an invalid line of the log key (the origin's name with the key ID of the verifier key
  `GetTreeHead` reports) makes the whole note `ErrMalformed`, as signed-note asks. An invalid line of a co-signer
  makes that co-signer not count and is reported as a warning: deliberately not signed-note's "SHOULD reject" for the
  whole note, because the server relays the lines and could otherwise void every co-signature of a checkpoint with
  one broken line (it can withhold them anyway, TL-9). An invalid line is reported as such also when another line of the
  co-signer is missing. Lines of unknown keys are ignored.
- CO-5 (meaning): a co-signature states what tlog-cosignature says: the checkpoint is consistent with every
  checkpoint of the origin the co-signer co-signed before, and at its time it was the largest it had seen. That
  covers WI-2 and WI-3; Symbolon's own witness states nothing more.
- CO-6 (post-quantum minimum, decision E5): a holder keeps `pq_min`, the number of post-quantum capable co-signers
  among the `k` it requires (CL-2). Default: 1 once at least one post-quantum capable co-signer is configured
  (Symbolon's own witness is one), else 0. The user may set another value in `0…min(k, number of post-quantum capable
  co-signers)`; a value below the default is shown with a warning. The status names each co-signer "post-quantum" or
  "classical only". From W-Q (28) only post-quantum capable co-signers count (`pq_min = k`).

### 9.5 Server (TL-12, TL-14 from §9; WP)

- TL-12 (from §9): `GetTreeHead` (the caller names the origin it computed, another one is refused) returns the
  current size and root **unsigned** as today (clients need no log signature, LK-4, and learn their own new leaf at
  once, TL-4a); per co-signer its newest stored record (TL-14); the newest log-signed checkpoint (for pull witnesses,
  WI-2 from §9); and the log's verifier key for information. `GetConsistencyProof` is unchanged. `AddCosignature`
  takes one co-signer's `{size, root, lines}`. TL-5a stays: co-signed checkpoints may be smaller than the current
  size and are joined to the view by a consistency proof.
- TL-14 (from §9): the server keeps, per co-signer the operator allows (at most 8), one **record** `(name, size,
  root, time, log-signed checkpoint, every line of the co-signer)`, replaced only as a whole: lines kept per key could
  leave an Ed25519 line of one size next to an ML-DSA line of another, which never satisfies CO-1. It stores a record
  only if the checkpoint of that size was signed by its log key (LK-3), every configured key of the co-signer gave a
  valid line over it (CO-1, CO-3), CO-2 and TL-15 hold, `1 ≤ size ≤` its tree size, the root is its tree's root at
  that size, and the record is newer than the stored one (a larger size, or the same size and a later time). As
  today, these checks protect the server's storage; a client verifies everything again.
- WP-1 (push): the single push worker (LK-3) sends the newest signed checkpoint with `add-checkpoint` (tlog-witness)
  to every co-signer for which the operator configured a URL: at most once per 15 minutes per witness plus a random
  delay of up to 2 minutes, and without growth every 4 hours (`old` = the witness's size, the same checkpoint) to
  refresh the co-signature, so at most 96 calls per witness and day (the `qpd` of the witness network). The interval
  is an operator setting (decision E11). Consequence for the key gate: a client that requires push witnesses only
  waits up to about 17 minutes instead of about 5 (TL-8c); the own pull witness keeps its 5 minutes (WI-2). The
  worker never sends in a request path, uses timeouts, a neutral User-Agent and no header that identifies the
  instance, reads answers strictly (at most 16 KiB) and stores co-signatures only through the checks of TL-14.
- WP-2 (`old`): the server keeps per witness the size it last co-signed. On 409 it takes the witness's size from the
  answer (a size, no root) if it is at most its own tree size and sends the proof from there; a witness that has
  another root at that size answers 422. A 409 with the server's current size is no alarm (anyone may submit a public
  checkpoint). A witness size larger than the tree, or a 422, means the witness saw another tree: an **alarm** in the
  server log (a restore or a stolen log key, §9.8).
- WP-4 (proofs): the consistency proofs of `add-checkpoint` are those of §2.1; tlog-witness allows 63 lines, far
  above the about log2(size) needed.

### 9.6 Symbolon's own witness (WI-1, WI-2, WI-6 from §9; WP-3)

- WI-1 (from §9): the witness's secret is a 32-byte seed from the CSPRNG in a 0600 file;
  `HKDF(seed, "", LABEL("tlog-witness-ed25519"), 32)` is its Ed25519 seed and
  `HKDF(seed, "", LABEL("tlog-witness-ml-dsa-44"), 32)` its ML-DSA-44 key-generation seed ξ (FIPS 204). Its name is
  chosen at `init` (a signed-note key name: not empty, no space, no `+`). `init` also takes the origin (CP-1) and the
  log's verifier key (`--log-vkey`). Its state is one file `{v, origin, size, root, keys: [key ID], counter}`, written
  atomically; the key IDs bind the state to the seed, and the counter grows with every write. A state that is missing
  while the seed exists, or whose key IDs do not match the seed, makes the witness refuse; it continues only after
  `init` with a **new** seed. A witness whose state came back from a backup would otherwise co-sign continuations of
  an old state.
- WI-2 (from §9): every interval (default 5 minutes) the witness fetches the newest log-signed checkpoint
  (`GetTreeHead`), checks it by CP-3 against its origin and the log line against the log's verifier key, then decides
  as in §4 (rollback, equivocation, consistency proof, the new state written first) and uploads one line per key
  (types 0x04 and 0x06, CO-3) with `AddCosignature`.
- WI-6 (from §9): `init` prints the witness's verifier keys (with its name); the operator and the users get them out
  of band. Losing the seed means a new co-signer; clients that require the old one keep its last co-signature until
  the user replaces it (TL-9 warns).
- WP-3 (pull, decision E6): `symbolon-witness` keeps polling, without a listening socket (it runs behind NAT at a
  friend's). Foreign witness software is reached by push (WP-1). WI-3, WI-4 and WI-5 stay.

### 9.7 Clients (CL)

- CL-1 (origin and generation): the client computes the origin from its server URL and the generation `n` in its
  state (07 §2 `tlog`); a checkpoint of another origin counts for nothing (CP-3). There is no trust on first use of an
  origin.
  - `n` never decreases. A client takes a higher `n` only on the user's confirmation, which does not come from the
    server (`symbolon transparency generation <n>`, after the operator's announcement on a second channel), or from
    the handover of an own device that has it (CL-4). A server that refuses the client's origin is reported as
    running another generation; the scan fails until the user confirms or the server serves the origin again.
  - A holder without a view and without a handover (a new device, TL-10) starts with the generation the user enters
    together with the witnesses (default 1).
  - Continuity: at a change of generation the client keeps per tag the logged entry hashes of its old view. Every
    position the new tree holds for a monitored tag must carry the same entry hash as in the old view; otherwise it
    is a **split** alarm (TL-7). Positions the new tree does not hold yet are compared once it reaches them. After an
    honest restore that lost entries, a difference is a genuine fork, resolved as in 03 FR-5 and TL-7a. Everything
    else of the view (size, frontier, conflicts, baselines) starts anew with the first scan of the new tree.
  - A server thus cannot give some users a new generation and leave the others on the old one without the
    differing positions or the missing confirmation showing; what remains is a stated limit (§9.8).
- CL-2 (witnesses): the configured witnesses are co-signers `[{name, keys: [vkey]}]` (CO-1) instead of kids, at most
  8; per co-signer the client keeps its newest valid co-signature's size, root, time (CO-2) and when it saw it. The
  threshold `k`, TL-5a, TL-8c, TL-9 and TL-10 stay, except that a co-signer counts by CO-1 and `pq_min` (CO-6) is
  also required: the witnessed size is the smaller of the `k`-th largest co-signed size over all configured
  co-signers and the `pq_min`-th largest over the post-quantum capable ones; TL-10 needs `k` fresh co-signers of
  which at least `pq_min` are post-quantum capable.
- CL-3 (suggestions): the server may **suggest** co-signers (from the operator's configuration); a client takes one
  only on the user's confirmation. The server never lowers `k` or `pq_min`; a handover sets them only as TL-6a does,
  from the sending device.
- CL-4 (gossip and handover): the gossip head of TL-6 (07 XC-5) carries the generation (`{n, size, root}`); a head of
  another generation is not compared with the view. The handover of TL-6a carries the generation, the head, the
  co-signers, `k` and `pq_min`; the receiver takes a higher generation (the sender's user confirmed it), the rest as
  TL-6a.
- CL-5 (evidence): `symbolon transparency evidence` exports two log-signed checkpoints of the origin **and** the
  consistency proof from the client's view that shows they do not fit together (two checkpoints of different sizes
  are not inconsistent by themselves). The export reveals no leaf.

### 9.8 Limits and worst cases

- **Confirmed forged generation** (stated limit, 00): a user who confirms a forged announcement of a new generation
  can be kept on a tree of their own under the new origin, witnessed there, while the other users stay on the old
  one; positions the user monitored before are checked (CL-1), entries logged afterwards are not compared across the
  origins, because witnesses never compare origins. The defence is that the confirmation comes from the operator on
  a second channel and that a new generation is rare.
- **Classical-only co-signers at W-Q:** a quantum attacker who works with the server can forge `k` Ed25519
  co-signatures at the time of an attack and so hide a split; it also needs validly signed fork entries, which are
  hybrid, so a removed authority (F1, 06 `TestRule_TL_SplitView`). It is not "harvest now, forge later":
  co-signatures count only when they are checked (TL-8c, TL-10). `pq_min ≥ 1` (CO-6) closes it whenever a post-quantum
  capable co-signer is configured; after W-Q only those count.
- **Log key stolen:** the thief can push an invented continuation of the tree with valid proofs to C2SP witnesses
  (frontier and proofs follow from `GetConsistencyProof`); they move their state to it, and the real server gets 409
  or 422 (WP-2, an alarm) and no co-signatures any more. Clients see staleness (TL-9) and "waiting for witnesses"
  (TL-8c), a split alarm only once they are shown the forged co-signatures. No undetected split arises, since clients
  check the leaves themselves; the damage is availability and the loss of the witnesses. Recovery: a new key and a
  new generation (witnesses never change a configured log), a new onboarding at public witnesses, the users confirm
  `n + 1` (CL-1); the two checkpoints with the consistency proof are the evidence (CL-5).
- **Log key lost:** a new generation as well; the seed is therefore backed up (LK-1).
- **A witness lies, colludes or was reset:** up to `k − 1` colluding witnesses do no harm, `k` are the stated limit
  (M14 L1). A witness that co-signs two inconsistent checkpoints is provable with both notes. A witness whose state
  came back from a backup acts like a colluding one until it reaches its old size again; `symbolon-witness` prevents
  this by binding state and seed (WI-1 from §9), for foreign witnesses `k ≥ 2` covers it. Public witnesses run on few
  implementations; for `k ≥ 2` operators choose different operators **and** different implementations
  (`docs/betrieb.md`).
- **A witness or the witness network is gone:** TL-9 warns, TL-8c blocks and TL-10 refuses (fail closed).
  Configure more witnesses than required (for example 2 of 3, the own witness among them); the user may lower `k`
  (a decision with a warning, kept in the client state), the server cannot (CL-3). Public lists are staging only, with
  no promise of availability, so the own witness stays among the configured ones.
- **Restore from an older backup (28 W-B):** public witnesses never set an origin back; the lock and the anchor
  (LK-3a, LK-3b) stop the signer, and a new generation follows, with a new onboarding at public witnesses and the
  users' confirmation of `n + 1` with the continuity check (CL-1). With public witnesses, point-in-time recovery of
  the database is the recommended remedy (OI-300). A restore of host, VM or volume: LK-3c.
- **Squatting:** someone registers the origin with a key of their own at the witness network first; witnesses never
  change an entry, so the instance would be locked out there. Defence: the host-based origin (decision E3), which the
  maintainers can check by domain control (a file under `/.well-known/` with the verifier key), applied for before
  the origin is used with public witnesses; on a collision `n + 1`.
- **Others use up the instance's `qpd`:** signed checkpoints are public, and anyone may submit them with proofs from
  `GetConsistencyProof`. Witnesses may throttle or block a log on abuse; a block shows in the server log (WP-2).
- **Withheld co-signatures:** staleness only (TL-9). Fetching the witnesses' monitoring endpoint from the clients
  would detect it apart from the server (with up to one hour of delay) and covers part of OI-201; it is a later
  option, off by default, since the witness would see the client's address (decision E9).
- **4-byte key IDs:** clients know the full keys; a collision makes a line not count at most (CO-4).
- **Privacy with public witnesses:** the origin (the host name, saying that a password manager runs there), the log's
  verifier key and the contact are in a public list, the onboarding mail in a public archive; third parties record
  the tree size over time (it is public today to anyone who knows the host, TL-12); witness operators see the time of
  the pushes (coarsened by WP-1), the server's address and its resolver's queries. Witnesses see no account id, tag
  or entry (TP4, WI-4). Deployments choose: no witnesses (the default; the log key exists anyway), private witnesses
  (pull or push, nothing more becomes public), public witnesses (opt-in, decision E8), or a mix; the threshold counts
  over all.
- **tlog-tiles:** not served. Data tiles would publish the leaves, which only accounts of the instance see (TL-13,
  TP4), and witnesses and clients get their proofs from `GetConsistencyProof`.

### 9.9 Formats, limits and labels

| Object | Limit |
|---|---|
| note (checkpoint with its signature lines) | ≤ 64 KiB, ≤ 24 signature lines, no extension lines |
| answer of a witness to `add-checkpoint` | ≤ 16 KiB |
| key name, origin | 1–255 bytes |
| tree size, co-signature time | < 2^63 |
| co-signers per client or server | ≤ 8, each with at most one 0x04 and one 0x06 key |
| lines of one co-signer apart (CO-2) | ≤ 300 s |
| co-signature time after the verifier's clock (TL-15) | ≤ 600 s |
| signing interval of the log key (LK-3) | ≥ 5 min |
| push to one witness (WP-1) | ≥ 15 min apart plus up to 2 min, a refresh every 4 h, ≤ 96 per day |
| proof lines of `add-checkpoint` | ≤ 63 (tlog-witness) |

Labels (01 §13): `tlog-witness-ed25519` and `tlog-witness-ml-dsa-44` (HKDF info, WI-1 from §9); `tlog-cosign` is
retired at the switch and never reused. The C2SP signatures are separated by their own prefixes (`cosignature/v1`,
`subtree/v1\n\0`) and by separate keys.

### 9.10 Switch (before 1.0, decision E1)

- Before 1.0 formats change in place (28 CM-5). There is no transition: server, witness and clients move together,
  and nothing of the old head, co-signature, witness-state or handover format is read.
- Server: tree and leaves stay (migration 00022); new are the log seed, the lock (LK-3a), the generation (1) and the
  origin. The co-signature table is created anew, so the old co-signatures are dropped. `SYMBOLON_WITNESSES` names
  co-signers with their verifier keys and an optional push URL instead of kids.
- Witness: a new seed and state (WI-1 from §9), `init` with origin and log verifier key; the old kid lapses.
- Clients: the origin changes (from the server origin with its scheme, `https://vault.example.org`, to
  `vault.example.org/symbolon-tlog/1`). A client therefore drops its old `tlog` value the first time it reads it after
  the update and scans from the first leaf; an alarm in the old value is carried over and stays until the user
  acknowledges it (TL-7). The witnesses are configured anew (CL-2). CLI, desktop app and Android app move together
  (OI-203).
- After 1.0 such a switch would need a transition with both head formats for older clients and witnesses, but no
  account generation, since no account data contains the head format.
- Order (decision E8): P1 core, P2 server, P3 witness, P4 clients, P6 differential test; the owner's onboarding at
  the witness network (P7) only after P1–P4 including CP-1, CL-1 and LK-3; client-side monitoring (P8, E9) later.

### 9.11 Tests

The first two are implemented (P1, P6), the others planned with P2–P4.

- `core/tlog` and `core/crypto` (strict): the note and checkpoint parser with every rule of CP-3 positive and negative,
  key IDs, the verifiers for 0x01, 0x04 and 0x06 against the vectors of the C2SP specifications,
  `transparency-dev/formats` and torchwood (the empty ML-DSA context; `spec/test-vectors/external/c2sp/`), counting by
  CO-1, CO-2 and CO-6, the witness's decision on checkpoints; fuzz targets for the parser and the verifiers.
- `tools/notediff` (own module): differential test against `x/mod/sumdb/note` and `transparency-dev/formats` with the
  expected differences of CP-3 (among them non-canonical base64 and repeated lines), CO-3 and CO-4, in both directions
  for every key type.
- `server/`: one signer, lock and anchor (LK-3…LK-3c) with a refusal after a simulated restore, push answers 200,
  400, 403, 404, 409 and 422 with their alarms (WP-1, WP-2), records stored as a whole (TL-14 from §9), an end-to-end
  run with a pull witness and a push witness.
- `core/sync` and the clients: the computed origin, confirmation and continuity of a generation (CL-1), handover and
  gossip with the generation (CL-4), `pq_min`, evidence (CL-5).
- Harness (06): the planned rows of "Planned rows: C2SP checkpoints (OI-303)", written as tests with P2–P4.
