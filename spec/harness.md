# Malicious-server harness (design, AP 0.8)

Draft 1. The harness proves goals G1–G10 operationally: an honest client talks to a server that lies in controlled
ways, and every lie must end in a specific, typed client error (never in silently accepted state).

## Architecture

```
client code (core/account, core/sync, core/logs, core/items)
        │  Transport interface (the only way clients reach a server)
        ▼
harness.Server  ──wraps──►  honest in-memory server (memserver)
        │
        └── Mutations applied to responses (and optionally to stored state)
```

- `core/sync.Transport` is a small Go interface (fetch log entries since seq, fetch heads and blobs, put entries, put
  blobs, fetch and put envelopes, wraps, pairing and confirmation sessions, gossip). The real Connect client and the
  harness both implement it.
- `memserver` stores everything in memory and behaves like an honest server: it enforces the same server-side rules as
  `server/` (one write per head position, one upload per pairing id, rate limits as counters), so honest flows succeed.
- `harness.Server` forwards to `memserver` and applies a list of **mutations** to selected responses. Several simulated
  clients (devices of one user, different users, machines) can share one harness server; each keeps its own client
  state (07).
- The adversary can hold keys: a scenario can hand the harness the seeds of removed authorities, malicious members or
  its own principals, so that injected objects carry valid signatures (C1, F1, BW02).

Implementation: `core/sync/transport.go` (Transport, one session of one account; list results are complete),
`testing/harness/memserver` (honest store with the sharing rules of `server/`: account logs only for co-members and
authors, org logs for members, membership mirror and TK envelopes; deviations are listed in its package
documentation: recovery returns the newest envelope per 32-byte recipient tag, machine envelopes need only a role,
access records carry no authority and are never purged; account deletion follows 05 §15.1 with the membership
history), `testing/harness/harness.go` (Server, Sel, Mutation and the constructors below). A mutation
has an `Edit` that rewrites the payload of selected calls (responses, or write requests before they are forwarded;
an emptied write is dropped) or a `Route` that sends selected calls to another store view (`Rollback` reads the
store as of an earlier write, `Fork` routes clients to a branch, for example `memserver.Server.Clone`).

## Mutations

| Mutation | Effect | Primarily tests |
|---|---|---|
| `Flip(path, bit)` | flips a bit in a returned blob, entry, head, envelope or wrap | CAEAD and signature integrity (LP05) |
| `Swap(a, b)` | swaps two ciphertexts, items, envelopes or wraps | key separation, AD binding (BW05, LP02, DL01, BW02) |
| `Move(item, vault)` | serves a revision under another vault, item, revision or epoch | header as AD (BW04, IT-1) |
| `Drop(selector)` | omits an entry, item, blob, envelope or gossip upload | flat hash, log chain (R14, XC-4) |
| `Rollback(n)` | serves the state from `n` writes ago, consistently | high-water marks, head chain (R9, HD-2) |
| `Fork(clients, branch)` | serves diverging, individually valid histories to different clients; with adversary keys it can build a branch signed by a removed authority | FR-2, FR-4, F1, XC-2 |
| `Inject(object)` | adds an entry, envelope, head, item or org with server-known or adversary keys | authorisation, signcryption (G3, R11, BW02, BW08, C1) |
| `SubstituteKey(principal)` | replaces a bundle, genesis kid or `AccountRef` in responses | pinning, safety numbers (G4, LP07, DL02, BW09) |
| `CopyAuthority(from, to)` | builds a fake account that reuses a genuine authority bundle | authority binding (AB-2) |
| `ReSign(entry, sigs)` | adds, removes, duplicates or reorders signatures of an entry | H2 |
| `Downgrade(version)` | rewrites format versions, removes item keys, hides `set-min-version` | allow-list, min version (G5, BW10–BW12) |
| `Replay(old)` | re-serves an older revision, envelope or pairing response as current | DL01, C2 |
| `ChangeParam(field)` | changes salts, epochs, sizes, KDF parameters, TTLs | AD binding, no server-supplied parameters (BW07, SL-2) |
| `StaleIdentity(account)` | withholds a peer's `rotate` or injects objects signed by its old identity | AN-1, AN-2 |
| `Pairing(mitm)` | replaces U, the envelope, the head or the account id in a pairing or confirmation session | C2, F1 (PR-1, PR-2, CF-1…CF-3) |

Share links (08) are not part of `sync.Transport`: `harness.Server.ShareLinks(client, account)` gives a client the
create, revoke and open calls (`OpCreateShareLink`, `OpRevokeShareLink`, `OpOpenShareLink`); the open response is
`Payload.Bytes = [meta, blob]`, so every mutation above applies to it (`TestRule_A13_ShareLink`).
Request links (18) likewise: `harness.Server.RequestLinks(client, account)` gives create, revoke, open, submit,
inbox and delete (`OpCreateRequestLink` … `OpDeleteRequestSubmission`); open returns `[terms, blob]`, submit sends
`[enc, ct]`, the inbox returns `[state, enc₁, ct₁, …]` (`TestRule_M3_RequestLink`).
Email confirmation (18 §10): `CreateWithMail` adds the sealed address to the create payload, `SendCode`
(`OpSendShareLinkCode`, `OpSendRequestLinkCode`) carries `[mail_key]`, `OpenWithCode`/`SubmitWithCode` pass the code;
memserver plays the honest server and mailer and keeps the sent mails (`Server.Mails`) for the tests
(`TestRule_MC_ReleaseWithoutCode`, `TestAttack_MC_CodeBruteForce`, `TestAttack_MC_MailBombing`).

## Assertions

Every scenario states the expected typed error from the client API, for example `logs.ErrUnauthorised`,
`logs.ErrFork`, `logs.ErrEnvelope`, `logs.ErrTKCommit`, `logs.ErrBinding`, `logs.ErrUnconfirmed`,
`logs.ErrAnchorPending`, `items.ErrIntegrity`, `items.ErrEpoch`, `sync.ErrRollback`, `sync.ErrMissing`, `sync.ErrNotStored`,
`crypto.ErrAuth`, `crypto.ErrKeyChanged`, `account.ErrPairing`, `items.ErrUnknownFormat`. A scenario that ends in success
or in a different error fails the test. Error types are part of the public API of each package and are listed in the
package documentation.

## Naming, coverage and phases

- One Go test per row of `spec/06-attack-matrix.md`, named exactly as in its **Test** column
  (`TestAttack_BW05_FieldSwap`, `TestRule_C1_RemovedAuthority`, …).
- From phase 0 every row exists as a test (review C8). Rows whose phase has not started call `t.Skip("phase N")`; the
  meta-test reads the matrix and fails if a row has no test, if a test name is not in the matrix, or if a test of a
  completed phase is still skipped.
- Model-based tests (`pgregory.net/rapid`, test-only) generate random sequences of honest operations and mutations and
  compare the client's view with a small reference state machine of the logs (03) and heads (04): accepted state must
  equal the reference, rejected state must leave the client's HWMs unchanged. Because a consistent rollback can
  legitimately show a reader an older (but genuine) state, "equal to the reference" means: every accepted position
  is a position of the honest history and no mark goes backwards; after a final honest sync the reader equals the
  writer exactly (`testing/harness/model_test.go`).
- Combinations (`testing/harness/combinations_test.go`): a table of factors (role, vault, device, connection, owner
  accepted, open rotation, operation) with the expected answer of each combination. The expectation is a list of
  refusal rules with their rule ids and errors, written from the spec, not from the code: an operation is allowed if no
  rule applies, else it fails with an error of a rule that applies. States that nobody can bring about are excluded
  with the rule that says so. A run covers every pair of values, role × device × operation and role × vault × operation
  completely, the pairs of allowed operations and each rule as the only reason of a refusal; the nightly run covers
  every combination. After a refusal the stored client state and the server are unchanged; after an interruption the
  next run ends as an uninterrupted one. A new rule that refuses an operation needs a line there.
- Simulation (`testing/harness/simulation*_test.go`, `rapid`): two to four accounts with up to three devices each work
  on personal and shared vaults (two admins, a writer, a reader, one vault whose owner must be accepted first, 05
  SH-11). Each device is a client process over its files, with the maintenance of the real clients
  (`internal/devicelayer`). Random operations (write, change, delete, sync, grant, remove, change a role, rotate a
  vault or an account, create a vault, accept an owner, add and remove a device) run with and without a sync before
  them. At any call of an operation the connection can fail before or after the server acted, the device can go
  offline, the process can end (the next start works from the files), or another device can run a whole operation in
  between (a lost race). Four groups: `vaults` and `devices` with an honest server, `lies` with a server that shows
  single devices old states, old logs or heads, another branch or edited answers, or acknowledges their writes and drops
  them, also several of these at once, and is honest again at the end; a device on another branch sees only that branch.
  The fourth group, `barriers`, is about entries that name a head (03 §5.1): the server of the world is honest, admins also
  give up their own rights and release what waits (03 AN-4), and copies of single devices are shown made-up chains: a prefix
  of the honest one and then heads that a current or replaced identity of another account signed for positions at which that
  account could write, first with a prefix of the vault log, then with all of it, then after a restart, also to a device
  without a history of the vault.
  The reference is the honest server's content, decoded without `core/sync`. Properties:
  - P1 (no silent loss): a write reported as done is named by a head of the server that has its content, and a removal
    reported as done stands in the vault log with its rotation, also while the server lies (SY-9); at the end every item
    opens with the content last written, or the writing device reports an error.
  - P2 (convergence): after the disturbances the devices sync until nobody writes any more; then every device with
    access holds the server's logs, heads and items.
  - P3 (removal): no head by an account without `write` at its position, no revision under another epoch than its
    position's; a removed account holds no key of a later epoch and gets no envelope; a head that it signs afterwards,
    served by a colluding server, is refused by a device that knows of the removal, also for an older position and with
    later heads withheld (HD-11); every entry of 03 VL-11 names the head that was the last one when it was stored.
  - P4 (never back): stored marks do not decrease, a rejected sync leaves the stored state as it was, a successful one
    stores what the server held.
  - P5 (no false alarm): with an honest server no operation reports a rollback, a fork, a missing or a malformed
    object, and every other error is one that the state of the server explains.
  - P6 (genuine): every accepted position belongs to a history that honest clients wrote, also while the server lies.
  - Z1 to Z4 (04 HD-11; `barriers`): a made-up chain is accepted only if it is lawful in the wording of HD-3, HD-4 and HD-11
    a, b and c for the entries the device knows, checked without `core/items`; a refused one leaves the head as it was; a
    device that stopped at an entry keeps the log's mark up to there and never goes on with that chain; a release is
    refused if a head was added after the admin's look. That honest devices never split (Z5) is P2 and P5 in every
    group with an honest server.

  Exempt with a reason in the test: a shared vault in which a write crossed a rotation of the same account waits for a
  decision, and so does a personal vault if the device that signed the crossing head was removed (03 AN-2); a member
  whose envelope was still to be sent by a device that was removed or whose account is no admin any more needs a new
  grant (05 SH-9), and until then the devices that wait for an anchor of that member wait too. So is the server role of
  an account that no entry names, after a grant that broke off (OI-342), and one that a device set by an older log which
  the server showed it (05 RV-9); an account that has no role at the server for that reason does not get the vault. At
  the end of a run an admin releases what waits, or, where it has nothing to release (OI-340), admits the author again
  and removes it. The run in `go test` has a fixed seed and is short, with `-race` one run per group;
  `scripts/simulation.sh` and the nightly job run it long with a random seed (docs/ci.md).
- The harness runs in `go test -race` with no network and no sleeps; time is injected.
