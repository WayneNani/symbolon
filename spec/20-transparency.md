# 20 Transparency log of account logs (phase 4, AP 4.2)

Draft 2. The server keeps an append-only Merkle tree with one leaf per account-log entry. Clients download the tree
incrementally, check that it grows append-only, and compare it with every account log they validate: their own and
those of the accounts they share with. The server signs the tree head as a C2SP **checkpoint**. Optional **witnesses**
(`symbolon-witness`, run by an operator, a friend or a second Symbolon instance, or any witness that speaks C2SP
tlog-witness) co-sign checkpoints they saw grow append-only. A client that requires `k` witnesses uses another account's
identity only once that account's log is covered by a checkpoint `k` witnesses co-signed. Own devices compare tree heads
through their existing gossip (07 §7).

Rules: `TL-` (tree, server and clients), `CP-` (checkpoints), `LK-` (log key), `CO-` (co-signatures), `WP-` (witness
protocol), `WI-` (Symbolon's witness), `CL-` (configuration and generations of clients). Model: M14
(`spec/formal/m14-transparency.pv`). The C2SP specifications referred to are signed-note, tlog-checkpoint,
tlog-cosignature and tlog-witness, each v1.1.0 (c2sp.org, read 2026-12-21).

## 1. Goals, parties and non-goals

The adversary is the server of 00 (it controls the tree, the log key, every response and the relay of co-signatures and
gossip), possibly colluding with a removed authority (a stolen device or code, F1) and with some witnesses.

| Party | Is | Learns |
|---|---|---|
| Server | the adversary of 00 | everything it has without the tree; the tree adds nothing it does not know |
| Client (device, CLI, app) | honest | the leaves of the instance (§2: per pseudonymous account tag, how many account-log entries exist and when they were appended) |
| Witness | honest, or colluding with the server; up to `k − 1` of the witnesses a client requires may collude | tree sizes, roots, the internal node hashes of consistency proofs, the time of its polls or of the pushes |

Goals:

- **TP1 (split view).** The server cannot make two honest clients use two different entries at the same position of
  one account log (in particular two different identity keys) without detection: by one of the clients, by the
  account's owner, or because no `k` honest-and-colluding witnesses co-sign both views.
- **TP2 (withheld suffix).** A client learns from the tree how many entries an account log it monitors has; a server
  that serves fewer (a withheld rotation, AN-3, G7) is a rollback (`sync.ErrRollback`).
- **TP3 (recovery after total loss).** A device that joins without a handover (recovery code, passkey, security key:
  the residual case of F1 and CF-5) compares the presented own log with the logged one; with witnesses the comparison
  is against a history the server could not rewrite after the witnesses saw it (TL-10).
- **TP4 (witness privacy).** A witness learns no account id, no account tag, no entry and no entry hash: it gets only
  tree heads and consistency proofs (WI-4, WP-1).

Non-goals: the binding of handles to accounts (a handle lookup stays trust on first use with safety numbers, PN-1);
org and vault logs (they reference account logs; their forks are OI-16); availability (a server that withholds the
tree, co-signatures or gossip is detected only as staleness, TL-9); cross-user gossip of tree heads between contacts
(OI-201).

## 2. Tree, checkpoints and signatures

### 2.1 Hashing

The tree is the Merkle tree of RFC 9162 §2.1 with SHA-256 (bit for bit that of RFC 6962, which C2SP requires):
`MTH({}) = SHA-256("")`, a leaf hash is `SHA-256(0x00 ‖ leaf_input)`, an inner node `SHA-256(0x01 ‖ left ‖ right)`, the
split point is the largest power of two smaller than the number of leaves. Inclusion and consistency proofs are those of
RFC 9162 §2.1.3 and §2.1.4 and are verified with the algorithms of §2.1.3.2 and §2.1.4.2 there (paths of at most 64
hashes). The prefix bytes 0x00 and 0x01 are RFC 9162's domain separation; `leaf_input` itself starts with a label
(01 §13):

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

### 2.2 Checkpoints

A signed tree head is a C2SP checkpoint, a signed note:

```
<origin>                                                   # CP-1: <host>/symbolon-tlog/<n>
<size>                                                     # ASCII decimal, no leading zeros
<root>                                                     # base64 of the 32-byte root

— <origin> base64(keyID ‖ signature)                       # log key, signed-note type 0x01 (LK-1)
— <name> base64(keyID ‖ u64be(time) ‖ signature)           # co-signer, Ed25519 cosignature, type 0x04
— <name> base64(keyID ‖ u64be(time) ‖ signature)           # the same co-signer, ML-DSA-44 cosignature, type 0x06
```

`keyID = SHA-256(name ‖ 0x0A ‖ type ‖ public key)[:4]` (signed-note); a line starts with U+2014 and a space. A public
key is written as a **verifier key** `name+hex(keyID)+base64(type ‖ public key)`.

- CP-1 (origin): the origin is `<host>/symbolon-tlog/<n>`. `host` is the host of the server origin the holder is
  configured with (07 §2 `server`), lowercase, an IPv6 literal in brackets and in its canonical form (RFC 5952),
  followed by `:<port>` only when the origin names a port other than its scheme's default, so that every client of one
  server computes the same origin. The host is a DNS name of letters, digits and inner hyphens or an IP address; a
  trailing dot, a zone, an empty port and port 0 are refused, and so is an internationalised name that is not in its
  ASCII form (`xn--…`). `n ≥ 1` is the generation of the tree (CL-1; the server's from its configuration, LK-1). A new
  tree (28 W-H), a restore from an older backup and the loss of the log key start a new generation (§6.2). Witnesses
  secure consistency only within one origin; a client therefore computes the origin and never takes it from the server,
  which could otherwise give each client a tree of its own, witnessed under its own origin (M14 S1). A witness takes the
  origin once, at its setup (WI-1).
- CP-2 (no extension lines): a checkpoint with extension lines (lines between the root and the blank line) is
  malformed: ML-DSA-44 co-signatures do not cover them (tlog-checkpoint: NOT RECOMMENDED), and Symbolon has nothing to
  put there.
- CP-3 (strict): a note is at most 64 KiB with 1 to 24 signature lines, valid UTF-8 without control characters (below
  U+0020) other than `\n`, base64 only in its canonical form (standard alphabet with padding; decoded and encoded again
  it is the same); the origin line equals the expected origin byte for byte; the size is decimal without leading zeros
  and below 2^63 and the root exactly 32 bytes; size 0 has the empty root (§2.1); a line's name is a key name of
  tlog-cosignature (1 to 255 bytes, no Unicode space, no `+`; an origin, as the name of its log key, too), and its key ID
  is followed by at least one byte; two signature lines with the same name **and** the same key ID are malformed
  (tlog-checkpoint: MUST NOT). Any violation is `ErrMalformed` for the whole note. A verifier key is read as strictly:
  lowercase hex, canonical base64, the key ID of this key. Parser and verifiers are Symbolon's own in `core/tlog` over
  `core/crypto` (CM-4), compared in an own module (`tools/notediff`) with `golang.org/x/mod/sumdb/note` and
  `github.com/transparency-dev/formats`, whose expected differences are the stricter rules here and those named in its
  tests (docs/entscheidungen.md 2026-12-22).

### 2.3 Log key

- LK-1 (key): the server holds one Ed25519 log key (signed-note type 0x01) per generation. Its name is the origin. The
  secret is a 32-byte seed from the CSPRNG, a Podman secret or a file of mode 0600; it is backed up, but never restored
  together with the lock of LK-3a. A new generation gets a new seed, and a lost seed needs a new generation (§6.2). The
  generation `n` is operator configuration, not database content, so that a restored database cannot set it back. The key
  is optional: without a seed the server signs nothing, keeps no co-signatures and needs no lock.
- LK-2 (use): the log key signs checkpoint texts only (CP-1…CP-3), without a prefix of its own (C2SP defines none). A
  collision with Symbolon's other signatures is excluded: `Sign` messages begin with `LABEL("sig")` (01 §6), session
  signatures with `LABEL("session-sig")` (01 §6.1), and the keys are separate.
- LK-4 (what the key gives): access to C2SP witnesses, which co-sign only checkpoints signed by the log's key, and
  evidence for third parties (CL-5). It gives nothing for the clients' security: the server is the adversary, and
  clients check everything themselves (TL-3…TL-10). They do **not** pin the log key, need no log line to count a
  co-signature, and learn the verifier key from `GetTreeHead` for information only (CO-4, CL-5).
- LK-5 (post-quantum): the log has no ML-DSA-44 line today; one (type 0x06, name = origin) may be added later as a second
  log line. Without it the evidence of CL-5 loses its value at W-Q (28).

### 2.4 Co-signatures

- CO-1 (co-signer): clients and the server know a witness as a **co-signer** `{name, keys}`: a name and a set of
  verifier keys of that name of type 0x04 (Ed25519, 32 bytes) or 0x06 (ML-DSA-44, 1312 bytes), at most one of each type.
  They get them out of band (WI-6). A co-signer counts for a checkpoint only if **every** configured key gave a valid
  line over exactly this checkpoint (AND, as 01 SG-4), so a server that drops the ML-DSA line gains nothing. Two
  co-signers of one configuration differ in name and in every key (the Ed25519 cosignature does not sign the name). A
  co-signer with a 0x06 key is **post-quantum capable**.
- CO-2 (time): a line's time is the timestamp of tlog-cosignature. A co-signer's time for a checkpoint is the minimum
  over its lines; lines of one co-signer more than 300 seconds apart make it not count. Time 0 is never fresh (TL-10): an
  ML-DSA-44 subtree co-signature over `[0, size)` has time 0 and is byte for byte one of the checkpoint with time 0.
- TL-15 (time bound): a co-signer with a line more than 600 seconds after the clock of the party that verifies it does
  not count: the server does not store the record (TL-14), a client does not keep it. A client still compares the
  checkpoint with its view (TL-5a): a co-signed head that does not fit is a split whatever its time. Without the bound
  an honest witness whose clock runs ahead would make one co-signature pass as fresh on a new device for as long as its
  clock is ahead (TL-10), and would keep its later co-signatures of the same size out at the server and at clients. 600
  seconds absorb ordinary clock drift between witness, server and devices.
- CO-3 (verification): Ed25519 as RFC 8032 with the checks of 01 SG-2 (canonical S and R) and the key check of BV-2,
  over `"cosignature/v1\ntime <t>\n"` followed by the checkpoint body; ML-DSA-44 as FIPS 204 with the **empty context**
  over tlog-cosignature's `CosignedSubtree` (label `subtree/v1\n\0`, name, time, origin, start 0, end = size, root).
  tlog-cosignature does not state the empty context in words; its reference (`transparency-dev/formats`) and
  `golang.org/x/mod/sumdb/note` sign and verify with it, and `tools/notediff` and external vectors fix it. A time is
  below 2^63. Both live in `core/crypto` (CM-4) over `crypto/ed25519` and `crypto/mldsa` of the standard library.
- CO-4 (invalid lines): an invalid line of the log key (the origin's name with the key ID of the verifier key
  `GetTreeHead` reports) makes the whole note `ErrMalformed`, as signed-note asks. An invalid line of a co-signer (also
  one with a time of 2^63 or more) makes that co-signer not count and is reported as a warning, also when another of its
  lines is missing: deliberately not signed-note's "SHOULD reject" for the whole note, because the server relays the
  lines and could otherwise void every co-signature of a checkpoint with one broken line (it can withhold them anyway,
  TL-9). Lines of unknown keys are ignored.
- CO-5 (meaning): a co-signature states what tlog-cosignature says: the checkpoint is consistent with every
  checkpoint of the origin the co-signer co-signed before, and at its time it was the largest it had seen.
- TL-2 is retired: CO-1 and CO-5 say who co-signs and what it means.

## 3. Server

### 3.1 Tree and API

- TL-11 (append): the leaf is built and hashed in the database (a trigger on the account-log insert, under one lock
  for the whole tree), together with the compact range of the tree (`frontier`, at most 64 subtree roots, RFC 9162
  §2.1.2). The tree head is computed from the frontier. A failure of the leaf append fails the entry append.
- TL-12 (public API, no session): `GetTreeHead` (the caller names the origin it computed; another one is refused)
  returns the current `size` and `root` **unsigned**, so that clients learn their own new leaf at once (TL-4a); per
  co-signer its newest record (TL-14), whose checkpoint may be smaller; the newest log-signed checkpoint, for witnesses
  that poll (WI-2); and the log's verifier key. `GetConsistencyProof(from, to)` with `0 < from ≤ to ≤ size` returns the
  proof (anything else is `INVALID_ARGUMENT`: the empty tree needs no proof). `AddCosignature` takes one co-signer's name
  and record. These three never return leaves, tags or entry hashes (TP4) and are rate limited like every public call.
  The work of a call does not grow with the tree: each API process keeps the root of every perfect subtree (`tlog.Tree`,
  about 64 bytes per leaf), extends it from the database only by the leaves appended since its last call, checks it
  against the head's root (and rebuilds it once if a restored database does not match), and computes a proof or a
  root at an older size from O(log² n) of those nodes.
- TL-13 (leaves, session): `GetTreeLeaves(start, end)` returns the encoded `Leaf` values with `start ≤ index < end`, at
  most 1024 per call, to a signed-in session of an account's own authority with the `account.read` privilege (row
  level security: `app.current_account_id()` set and `app.may('account.read')`). A machine session has no account in
  the database context and is served no leaves (an empty page, which a client treats as `ErrMalformed`): machines do
  not scan the tree today; how they verify their owner's log against it is OI-200. Every account of the instance
  therefore learns, per tag, the number of account-log entries and when they were appended (TL-1a); this is the
  price of monitoring without an index the server could lie about. For the same reason the server offers no C2SP
  tlog-tiles, whose data tiles would publish the leaves.
- TL-14 (records): the server keeps, per co-signer the operator allows (`SYMBOLON_WITNESSES`, at most 8), one **record**:
  a single note with the checkpoint, the line of the log key and every line of the co-signer, replaced only as a whole:
  lines kept per key could leave an Ed25519 line of one size next to an ML-DSA line of another, which never satisfies
  CO-1. It stores a record only if its own log line in the note verifies, the co-signer counts (CO-1, CO-2, TL-15),
  `1 ≤ size ≤` its tree size, the root is its tree's root at that size, and the record is newer than the stored one (a
  larger size, or the same size and a later time, or another origin). Other lines are dropped. A record that fails a
  check is `INVALID_ARGUMENT`, an older one is ignored. The checks protect the server's storage, not the clients: a
  client verifies everything again (TL-5).

### 3.2 Signer

- LK-3 (one signer): an instance runs exactly one signer (an advisory lock in the database), which also pushes (WP-1);
  without a log seed it runs none and offers no checkpoint. It signs a checkpoint of the current tree when the tree grew
  since its last signature, at most once per 5 minutes (the poll interval of WI-2), never one of the empty tree, and only
  behind the lock of LK-3a. The checkpoint it offers is kept in its memory: after a restart it signs the one of the lock
  again (Ed25519 is deterministic), and while the lock refuses it offers none. No request makes the server sign: a server
  that signed on every public request would sign inconsistently after a restore and incriminate itself before the
  witnesses.
- LK-3a (consistency lock): per origin one file `{v, origin, size, root}` of the newest checkpoint signed, on a volume
  of its own that holds neither a backup of the database nor one of the seed, used under a file lock and written with
  fsync before the first signature of a new size. The signer signs a checkpoint of size `s` only if `lock.size ≤ s`
  and the database tree's root at `lock.size` equals `lock.root`; otherwise it refuses and raises an alarm in the
  server log; a damaged lock is refused as well. A new generation starts without a lock (LK-3b).
- LK-3b (external anchor): before its first signature after a start, the signer fetches the newest co-signed checkpoint
  of the origin from the monitoring endpoint of every witness with a push URL (tlog-witness: `GET
  <prefix>/<hex(SHA-256(origin))>/checkpoint`). It counts with a valid line of the log key and the witness's
  co-signature (CO-1). If one is larger than the database tree or not a prefix of it, the signer does not sign, whatever
  the lock says or the operator confirmed, and raises an alarm. It asks again, at most once per push interval, while a
  witness answers with neither a 404 nor a checkpoint that counts, or not at all, and while the lock is missing. It never
  sends a signed checkpoint to try.
  While the lock of the current origin is missing (first start, new generation, lost volume), the signer signs only if
  a checkpoint of a tree that is not empty counts and every witness answered, or after the operator confirmed
  (`symbolon-admin tlog resume`): trust on first use, as WI-5. The operator confirms once a device that knew the tree
  shows the same size and root without an alarm (`symbolon transparency status`, which scans the tree). The confirmation
  holds the size and root of the tree at that time, which must be a prefix of the tree; the database keeps it for one use
  within an hour.
- LK-3c (limit): a restore at host, VM or volume level also sets the lock back. The signer notices it only through a
  witness that serves the monitoring endpoint (LK-3b). Without one it signs the restored tree; then the witnesses refuse
  it (alarms of WI-2 and WP-2) and clients that saw more raise one (TL-3). After every such restore the operator starts
  a new generation (`docs/betrieb.md`).

### 3.3 Push to witnesses

- WP-1 (push): the signer sends its newest checkpoint with `add-checkpoint` (tlog-witness) to every co-signer for which
  the operator configured a URL: at most once per 15 minutes per witness (the operator may set a longer interval) plus a
  random delay of up to 2 minutes, and without growth every 4 hours (`old` = the witness's size, the same checkpoint) to
  refresh the co-signature, so at most 96 calls per witness and day (the `qpd` of the witness network). The second call
  after a 409 (WP-2) counts: the next one waits twice as long. A client that requires push witnesses only thus waits up
  to about 17 minutes for the key gate (TL-8c), with a pull witness about 5 (WI-2). The signer never sends in a request
  path, uses timeouts, a neutral User-Agent and no header that identifies the instance, reads answers strictly (at most
  16 KiB) and stores co-signatures only through the checks of TL-14.
- WP-2 (`old`): the server knows per witness the size it last co-signed (from its record). On 409 it takes the witness's
  size from the answer (a size, no root) if it is at most the size of the checkpoint it sends, and sends the proof from
  there, once. Such a 409 is no alarm (anyone may submit a public checkpoint). A size larger than the newest checkpoint
  the log key signed, a 409 with the very size the request named as `old` (another root at an equal size), or a 422
  means the witness saw another tree: an **alarm** in the server log (a restore or a stolen log key, §6.2).
- WP-4 (proofs): the consistency proofs of `add-checkpoint` are those of §2.1; tlog-witness allows 63 lines, far
  above the about log2(size) needed.

## 4. Symbolon's witness

`symbolon-witness` is a separate binary (`cmd/symbolon-witness`, Apache-2.0) without database or accounts. It watches
one Symbolon server.

- WP-3 (pull): it polls, without a listening socket (it runs behind NAT at a friend's). Foreign witness software is
  reached by push (WP-1).
- WI-1 (secret and state): its secret is a 32-byte seed from the CSPRNG in a 0600 file;
  `HKDF(seed, "", LABEL("tlog-witness-ed25519"), 32)` is its Ed25519 seed and
  `HKDF(seed, "", LABEL("tlog-witness-ml-dsa-44"), 32)` its ML-DSA-44 key-generation seed ξ (FIPS 204). `init` takes its
  name (a key name of CP-3), the server's URL and the log's verifier key (`--log-vkey`), whose name is the origin. Its
  state is one file `{v, server, log: verifier key, keys: [verifier key], size, root}`, written atomically; the witness's
  own verifier keys bind the state to the seed. A state that is missing while the seed exists, or whose keys do not match
  the seed, makes the witness refuse; it continues only after `init` with a **new** seed, since with an older state it
  would co-sign trees that contradict its last co-signature. Nothing else is stored.
- WI-2 (poll): every interval (default 5 minutes) it fetches the newest log-signed checkpoint (`GetTreeHead`) and checks
  it by CP-3 against its origin and the log line against the log's verifier key. A checkpoint with `size < state.size` is
  a rollback and one with `size = state.size` and another root an equivocation: it refuses, logs an alarm and keeps its
  state. For `size > state.size` it fetches the consistency proof from `state.size` (none for an empty state) and
  verifies it. It then **writes the new state first**, so that it survives a power failure (the file synced, renamed over
  the old one, the directory synced; an error of any step ends the round), and only then co-signs with both keys (types
  0x04 and 0x06, CO-3) and uploads the record (`AddCosignature`, TL-14). A checkpoint equal to the state is co-signed
  again with the new time, so that a recent co-signature exists while the tree does not change (TL-10).
- WI-3 (append-only): it never co-signs a checkpoint that its state does not extend and never lowers its state; a
  crash between the state write and the upload loses one co-signature, never consistency.
- WI-4 (privacy): it reads only `GetTreeHead` and `GetConsistencyProof`. It learns the size of the tree over
  time (the number of account-log appends on the instance) and nothing else.
- WI-5 (first checkpoint): with an empty state it accepts the first checkpoint it sees (trust on first use of the tree).
- WI-6 (keys): `init` prints its verifier keys; the operator and the users get them out of band. Losing the seed means a
  new co-signer; clients that require the old one keep its last co-signature until the user replaces it (TL-9 warns).

## 5. Clients

### 5.1 View and scan

Each holder keeps a **view** in its client state (07 §2 `tlog`): the generation of the tree (CL-1), the newest verified
tree head (size and root), the frontier of that tree, and per tag the logged entry hashes in order and the index of the
tag's last leaf. A `tlog` without a generation has the format from before the checkpoints: it is dropped when it is
first read, and only its alarm stays, until the user acknowledges it (TL-7); the witnesses are configured anew.

- TL-3 (scan): a sync of the tree fetches the head and the records, then the leaves from the view's size to the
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

- CL-2 (configuration): the user configures up to 8 co-signers (CO-1), a threshold `k` (1 ≤ k ≤ their number; none
  configured: `k = 0`) and optionally `pq_min` (CO-6). Per co-signer the client keeps the size, root and time (CO-2) of
  the newest checkpoint that counted, and when it verified it. The **witnessed size** is the smaller of the `k`-th largest
  of these sizes over all configured co-signers and the `pq_min`-th largest over the post-quantum capable ones (0 with
  fewer).
- CO-6 (post-quantum minimum): `pq_min` is the number of post-quantum capable co-signers among the `k`. Default: 1 once
  at least one post-quantum capable co-signer is configured (Symbolon's own witness is one), else 0. The user may set
  another value in `0…min(k, number of post-quantum capable co-signers)`; a value below the default is shown with a
  warning. The status names each co-signer "post-quantum" or "classical only". From W-Q (28) users have to set
  `pq_min = k`; no client does it for them.
- CL-3 (who decides): co-signers, `k` and `pq_min` come only from the user, or from an own device's handover to a holder
  that has none (TL-6a). The server cannot change them and suggests none.
- TL-5 (records): of the records the server relays, a client takes those of its configured co-signers. A note of its
  origin that every key of the co-signer signed is compared with the view (TL-5a) and, if the co-signer counts for it
  (CO-1, CO-2, TL-15), kept if it is newer than the co-signer's last (a larger size, or the same size and a later time).
  Any other note is left out, and the status says why.
- TL-5a (comparing a head with the view): a head larger than the view is a rollback towards this client (the server
  showed a larger tree to someone else); the same size must have the same root; a smaller head must be proved a
  prefix of the view by a consistency proof the client fetches (`GetConsistencyProof`). A failure is a **split**
  alarm. TL-5a applies to co-signed checkpoints, to heads of own devices' gossip (TL-6) and to the floor of a handover
  (TL-6a).

### 5.4 Gossip between own devices

- TL-6: the gossip payload of 07 §7 carries the device's view as `tlog: {n, size, root}` (optional key; `n` is the
  generation). A device that reads a record of another own device compares that head with its view (TL-5a) after its own
  scan. This extends XC-2 to the tree: a server that keeps two trees for two own devices is detected when either reads
  the other's record. XC-3 holds: a record the server withholds only delays detection (XC-4 warns after 7 days).
- TL-6a (handover): the handover of 07 §5 carries `tlog: {generation, head: {size, root}, witnesses: [{name, keys}],
  threshold, pq_min}` (optional key; `pq_min` only if the user set it). The receiver takes the witnesses with `k` and
  `pq_min` if it has none configured, and keeps the head as a **floor**: its next scan must reach at least that size and
  the floor must be a prefix of its view (TL-5a).
- CL-4 (generations in both): a gossip head of another generation is not compared with the view. A receiver takes a
  higher generation from a handover (the sender's user confirmed it, CL-1); the head of an older one is no floor.

### 5.5 Alarms and the key gate

- TL-7 (alarm): an alarm (`rollback`, `split`, `conflict`, `unlogged`, `mismatch`) is written to the client state
  with its kind, the client's time, the sizes involved, its evidence (CL-5) and, for an alarm about one monitored account
  (`conflict`, `unlogged`, `mismatch`, the rollback of TL-4c and the split of CL-1), that account's tag, **even though the
  operation that found it fails** (an exception to CS-10, like follow-ups). It stays until the user acknowledges it
  (`symbolon transparency accept`), which drops the view, sets the acknowledged baseline to the server's current size and
  scans again from the first leaf: conflicts below the baseline are evidence the user has seen and are no longer alarms.
  The waivers of TL-7a are carried over to the new view (the user acknowledged them before). Acknowledging is a user
  decision like a fork resolution; the CLI and the apps show the evidence first. In the desktop and Android apps
  (`internal/vaultapp`) the alarm and unacknowledged conflicts are entries of the notification area that no other action
  hides: only the user's acceptance after the evidence was shown resolves them, and an alarm the new scan finds again
  stays. The apps scan on a sync when the scan is due (TL-3b) and whenever the user opens the status; a local session (07
  CS-19) shows the persisted view and scans nothing.
- TL-7a (after an accepted fork resolution, 03 FR-5): a forked account log leaves both branches in the tree from
  the fork point on, so the device that switched (and the owner's other devices) would see conflicts and
  mismatches forever. When the user accepts a resolution of the own account log, the client acknowledges them in the
  same step (`Engine.AcknowledgeSwitch`, the CLI's `fork accept`), for the own account only: unless an alarm is set
  that the fork does not explain (another kind than conflict, mismatch or split, or one that does not name the own
  account's tag), it clears the own account's alarm, keeps the view and brings it up to the server's tree (a smaller or
  diverging tree is an alarm as in TL-3), sets the **own tag's** baseline to the view's size and stops comparing the own
  account's positions from the abandoned seq up to the number of positions the tree holds now (the waiver of the view).
  This step is stored as the user's decision; then the view is checked as by a sync (TL-4…TL-6a): every other tag's
  conflicts above the global baseline, the handed-over floor and the witnesses' co-signatures are compared as
  before, so a server that equivocated on a peer's log is not acquitted by the owner's genuine fork. Positions of the
  own account logged afterwards are compared again, and a conflict logged afterwards is an alarm. An alarm the fork
  does not explain is left as it is: the user checks it with `symbolon transparency accept`. When the user moves the
  pin of another account to a resolved branch (03 FR-12), the client does the same for that account in the same
  step (`Engine.AcknowledgePeerSwitch`, the CLI's `contact fork accept`, the desktop's contacts view), with that
  account's tag and the abandoned seq of the newest switch of its pin. Vault and org logs (FR-6…FR-10) are not logged.
- CL-5 (evidence): an alarm about a head that does not fit the view can carry evidence for third parties: two checkpoints
  signed by the log key, the root that the leaves of the smaller size give in the larger tree, which is not the root of
  the smaller checkpoint, and the consistency proof from that root to the larger checkpoint (two checkpoints of different
  sizes are not inconsistent by themselves). It contains no leaf. The client collects it when it raises the alarm: it needs a
  log-signed checkpoint that fits its view (it keeps the newest one), a log-signed one that does not, and a server that
  still serves the leaves and the proof between them; otherwise the alarm stands without evidence. `symbolon transparency
  evidence` prints it as JSON; the apps have no export.
- TL-8 (key gate): before a client seals key material to another account's identity (a grant, the envelopes of a
  vault rotation, emergency shares and releases: 05 §8, §9, 12), it brings its view up to date in the same operation
  (once per operation) and requires
  - TL-8a: no alarm;
  - TL-8b: the recipient's validated log is exactly the logged sequence of its tag (same length and hashes):
    entries the server serves but has not logged are `sync.ErrUnlogged`;
  - TL-8c: with `k ≥ 1`, the index of the tag's last leaf is below the witnessed size (CL-2): otherwise
    `sync.ErrUnwitnessed` ("waiting for witnesses"; a later run succeeds once the witnesses co-signed).

  Without a configured witness TL-8c is skipped: the client then relies on TL-3a, TL-4 and TL-6 alone, which detect a
  fork the server logs in one tree but not a server that keeps a separate tree per client and never shows one
  client's tree to the owner (model M14 S1; the limit of TP1 without witnesses).
- TL-9 (staleness, warnings only): the status reports a configured witness from which the client verified no newer
  co-signature for 24 hours by its own clock, and the own account's newest leaf when it stays above the witnessed size
  for more than 24 hours. Both mean the witness is down or the server withholds its co-signatures; neither can be told
  apart from the other, so they are warnings, not alarms.

### 5.6 Recovery after total loss

- TL-10 (fresh view): a holder without a view (a new device; one that joined by recovery code, passkey or security key
  without a handover) scans from the first leaf. Before the user confirms a device by its history (CF-5), the client
  shows the transparency verdict of the presented own log: whether TL-4 holds for it against the whole tree, and,
  when witnesses are configured (the user enters their verifier keys on the fresh device, `docs/betrieb.md`), whether the
  presented head is below the witnessed size (CL-2) that **fresh** co-signatures alone give: verified by this device
  within the last 24 hours and with a time within 24 hours of its clock (and not beyond TL-15). An alarm blocks the
  confirmation; a log without fresh co-signatures is shown as such, and the user decides. Because an honest witness
  co-signs only extensions of its state (WI-3) and co-signs its current state again (WI-2, WP-1), a fresh co-signature
  covers every entry the witness saw before its time: a fork or a rollback of the own log behind it shows up as a
  conflict, a mismatch or a longer tag (TP3). Without witnesses the comparison is against the server's own tree only,
  which a server that forks the recovering device can fork as well (the residual limit of 00 and CF-5 stays).

### 5.7 Generations of the tree

- CL-1 (generation): the client computes the origin (CP-1) from its server URL and the generation `n` in its state; a
  checkpoint of another origin counts for nothing.
  - `n` starts at 1 and never decreases. A client takes a higher `n` only on the user's confirmation, which does not come
    from the server (`symbolon transparency generation <n>`, after the operator's announcement on a second channel; also
    on a new device without a handover), or from a handover (CL-4). The server must serve the confirmed generation. A
    server that refuses the client's origin is reported as running another generation (`sync.ErrGeneration`), and the
    scan fails, so the key gate stays closed.
  - Continuity: at a change of generation the client keeps the logged entry hashes that its old view holds of the
    monitored accounts (TL-4). Every position the new tree holds for them must carry the same entry hash, except waived
    ones (TL-7a); otherwise it is a **split** alarm that names the account. Positions the new tree does not hold yet are
    compared once it reaches them. After an honest restore that lost entries, a difference is a genuine fork, resolved as
    in 03 FR-5 and TL-7a. The configured co-signers and an alarm stay; everything else of the view starts anew with the
    first scan of the new tree.
  - A server thus cannot give some users a new generation and leave the others on the old one without the
    differing positions or the missing confirmation showing; what remains is a stated limit (§6.2).

## 6. What each party can do

### 6.1 Parties

| Party | Can | Cannot |
|---|---|---|
| Server | withhold the tree, co-signatures and gossip (detected only as staleness, TL-9); keep a separate tree for a client and its owner when no witness is required (TL-8 limit) | show two clients different entries at one position of a log both monitor in one tree (TL-3a), log an entry other than the one it serves to a monitoring client (TL-4b), roll the tree back (TL-3), make a client use a key that `k` witnesses have not seen (TL-8c), get co-signatures from an honest witness for two diverging trees of one origin (WI-3) |
| Removed authority with the server | present a fork to a fresh device | pass it off as covered by fresh witness co-signatures (TL-10) |
| Up to `k − 1` colluding witnesses | co-sign anything | make a client that requires `k` accept a split view: the `k`-th co-signature comes from an honest witness |
| `k` colluding witnesses (or `k = 1` and one colluding witness) | let the server split the view (model M14 L1, stated limit) | – |
| Witness (honest or curious) | learn the tree size over time | learn account ids, tags, entries or which account changed (TP4) |

### 6.2 Limits and worst cases

- **Confirmed forged generation** (stated limit, 00): a user who confirms a forged announcement of a new generation
  can be kept on a tree of their own under the new origin, witnessed there, while the other users stay on the old
  one; positions the user monitored before are checked (CL-1), entries logged afterwards are not compared across the
  origins. The defence is that the confirmation comes from the operator on a second channel and that a new generation is
  rare.
- **Classical-only co-signers at W-Q:** a quantum attacker who works with the server can forge `k` Ed25519
  co-signatures at the time of an attack and so hide a split; it also needs validly signed fork entries, which are
  hybrid, so a removed authority (F1, 06 `TestRule_TL_SplitView`). It is not "harvest now, forge later":
  co-signatures count only when they are checked (TL-8c, TL-10). `pq_min ≥ 1` (CO-6) requires one co-signature it
  cannot forge.
- **Log key stolen:** the thief can push an invented continuation of the tree with valid proofs to C2SP witnesses
  (frontier and proofs follow from `GetConsistencyProof`); they move their state to it, and the real server gets 409
  or 422 (WP-2, an alarm) and no co-signatures any more. Clients see staleness (TL-9) and "waiting for witnesses"
  (TL-8c), a split alarm only once they are shown the forged co-signatures. No undetected split arises, since clients
  check the leaves themselves; the damage is availability and the loss of the witnesses. Recovery is a new key and a new
  generation (witnesses never change a configured log).
- **Log key lost:** a new generation as well; the seed is therefore backed up (LK-1).
- **Restore from an older backup (28 W-B):** witnesses never set an origin back; the lock and the anchor (LK-3a, LK-3b)
  stop the signer, and a new generation follows, with a new onboarding at public witnesses. With public witnesses,
  point-in-time recovery of the database is the recommended remedy (OI-300). A restore of host, VM or volume: LK-3c.
- **A witness lies, colludes or was reset:** up to `k − 1` colluding witnesses do no harm, `k` are the stated limit
  (M14 L1). A witness that co-signs two inconsistent checkpoints is provable with both notes. A witness whose state
  came back from a backup acts like a colluding one until it reaches its old size again; `symbolon-witness` notices a
  state that does not belong to its seed (WI-1), but not an older one of the same seed: do not restore one. `k ≥ 2`
  covers it; for that, operators choose different operators **and** different implementations (`docs/betrieb.md`).
- **A witness or the witness network is gone:** TL-9 warns and TL-8c blocks. Configure more witnesses than required (for
  example 2 of 3, the own witness among them, since public lists promise no availability); the user may lower `k`.
- **Squatting:** someone registers the origin with a key of their own at the witness network first; witnesses never
  change an entry, so the instance would be locked out there. Defence: the host-based origin, which the maintainers can
  check by domain control (a file under `/.well-known/` with the verifier key), applied for before the origin is used
  with public witnesses; on a collision `n + 1`.
- **Others use up the instance's `qpd`:** signed checkpoints are public, and anyone may submit them with proofs from
  `GetConsistencyProof`. Witnesses may throttle or block a log on abuse; a block shows in the server log.
- **Withheld co-signatures:** staleness only (TL-9). Clients do not ask the witnesses themselves, which would see their
  addresses (OI-201).
- **4-byte key IDs:** clients know the full keys; a collision makes a line not count at most (CO-4).
- **Privacy with public witnesses:** the origin (the host name, saying that a password manager runs there), the log's
  verifier key and the contact are in a public list, the onboarding mail in a public archive, for good; third parties
  record the tree size over time (it is public anyway to anyone who knows the host, TL-12); witness operators see the
  time of the pushes (coarsened by WP-1), the server's address and its resolver's queries. Deployments choose: no
  witnesses (the default), private witnesses (pull or push, nothing more becomes public), public witnesses (opt-in), or a
  mix; the threshold counts over all.

## 7. Formats, limits and labels

| Object | Limit |
|---|---|
| `Leaf` (CBOR) | ≤ 128 bytes, canonical, `v = 1` |
| leaves per `GetTreeLeaves` | ≤ 1024 |
| consistency and inclusion proofs | ≤ 64 hashes; in `add-checkpoint` ≤ 63 (tlog-witness) |
| note (checkpoint with its signature lines) | ≤ 64 KiB, 1–24 signature lines, no extension lines |
| key name, origin | 1–255 bytes |
| tree size, co-signature time | < 2^63 |
| co-signers per client or server | ≤ 8, each with at most one 0x04 and one 0x06 key |
| lines of one co-signer apart (CO-2) | ≤ 300 s |
| co-signature time after the verifier's clock (TL-15) | ≤ 600 s |
| signing interval of the log key (LK-3) | ≥ 5 min |
| push to one witness (WP-1) | ≥ 15 min apart plus up to 2 min, a refresh every 4 h, ≤ 96 per day |
| answer of a witness to `add-checkpoint` | ≤ 16 KiB |
| conflicts kept as evidence | 64 |
| leaves in a client view | 131 072 |
| account tags in a client view | 65 536 |

Labels (01 §13): `tlog-leaf` (prefix of `leaf_input`), `tlog-account` (tag), `tlog-witness-ed25519` and
`tlog-witness-ml-dsa-44` (HKDF info, WI-1). The C2SP signatures are separated by their own prefixes (`cosignature/v1`,
`subtree/v1\n\0`) and by separate keys.

## 8. Implementation and tests

- Implementation: `core/tlog`, `core/crypto/note.go`, `core/sync/transparency.go`, `core/client/transparency.go`,
  `server/internal/translog`, `server/internal/api/transparency.go`, `server/internal/store/tlog.go`, migrations 00022
  and 00042, `internal/witness`, `cmd/symbolon-witness`, `cmd/symbolon/transparency_cmds.go`, `internal/vaultapp` (the
  desktop and Android apps).
- `core/tlog` and `core/crypto` (strict): RFC 9162 hashing against fixed vectors and against a naive recursive
  implementation for every tree size up to 70, inclusion and consistency proofs for every pair of sizes up to 70
  (generated, verified, and every single-bit and length mutation rejected), the frontier, strict decoding of leaves; the
  note parser with every rule of CP-3 positive and negative, key IDs, the verifiers for 0x01, 0x04 and 0x06 against
  vectors of the C2SP specifications, `transparency-dev/formats` and torchwood (`spec/test-vectors/external/c2sp/`),
  counting by CO-1, CO-2 and CO-6, the witness's decision (WI-2, WI-3); fuzz targets for the decoders and verifiers.
- `tools/notediff` (own module): differential test against `x/mod/sumdb/note` and `transparency-dev/formats` (CP-3,
  CO-3, CO-4), in both directions for every key type.
- `core/sync`: scans across restarts, conflicts, monitoring of own and peer logs, co-signers with thresholds and
  `pq_min`, gossip heads, handover floors, generations with their continuity, alarms that persist, evidence, the key
  gate.
- `server/`: the leaf of the database trigger equals `core/tlog`'s, proofs against `core/tlog`, records stored as a
  whole, the public API serves no leaves; one signer, lock and anchor with a refusal after a simulated restore, push
  answers 200, 400, 403, 404, 409 and 422 with their alarms; an end-to-end run with the pull witness
  (`server/internal/e2e`).
- Harness (06): the rows `TestRule_TL_…`.
