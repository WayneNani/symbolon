# 07 Client state

Draft 1 (new, review M9). Freshness (G6), key authenticity (G4) and downgrade protection (G5) depend on state the
client keeps between runs. This file fixes what that state is, how it is protected, how it is handed over, and what a
client without it can and cannot detect.

## 1. Scope

Persistent state exists per **holder**: a device authority (apps, desktop, CLI) or a machine. It contains no secret that
the server holds a copy of, and the server never receives it in clear. Everything in it can be rebuilt from the server
except the freshness information (high-water marks, heads, pins); losing it weakens detection (§8), never
confidentiality of existing data.

## 2. Content

```
ClientState = {
  v:           1,
  holder:      id,                                     # device authority id
  account:     AccountRef,                             # own account (genesis kid pinned at creation or pairing)
  server:      text,                                   # server origin
  ?rp_id:      text,                                   # the account's pinned RP ID (02 RI-2); absent: the default
  joined:      "genesis" | "pairing" | "passkey" | "security-key" | "recovery" | "machine",
  status:      "confirmed" | "unconfirmed",            # §4
  min_version: uint,                                   # §2.1
  ak_epoch:    uint,                                   # newest AK epoch held in the local cache
  logs:        { account: LogRef, orgs: [ { id, hwm: LogRef } ], vaults: [ { id, hwm: LogRef } ] },
  heads:       [ HeadState ],                                     # last accepted head per vault (HD-2), §2.3
  peers:       [ Pin ],
  orgs:        [ { org: OrgRef, state: "tofu" | "verified", since: uint } ],
  machines:    [ { machine: id, kid: kid, verified: uint } ],      # fingerprints this user compared (MK-2)
  gossip:      [ { authority: id, counter: uint, seen: uint } ],   # §7
  ?tlog:       Tlog,                                               # transparency view (20 §5), phase 4
  ?switches:   [ { abandoned: LogRef, resolve: LogRef, at: uint, ?log: { kind: "account" | "org" | "vault", id },
                   ?heads: [ { vault: id, seq: uint, hash: hash } ] } ],
                                                                    # fork resolutions the user accepted (03 FR-5;
                                                                    #   with an org or vault log: FR-8; with
                                                                    #   another account's log: a moved pin, FR-12),
                                                                    #   in the order accepted;
                                                                    #   heads: CS-13a
  ?kept:       { abandoned: LogRef, orgs: [ { id, hwm: LogRef } ], vaults: [ { id, hwm: LogRef } ],
                 heads: [ { vault: id, seq: uint, hash: hash } ] },  # positions of a kept branch (CS-13a)
  ?outbox:     [ Followup ],                                        # pending follow-ups (05 SH-9), in order
  ?written:    [ { vault: id, seq: uint, hash: hash } ],            # own heads not accepted yet (CS-13b)
  ?revocations: [ id ],                                             # removed authorities still to revoke at the
                                                                    #   server (05 RV-5), sorted
  ?account_log: [ bytes ],                                          # the own account log's acknowledged entries
                                                                    #   from genesis, encoded (CS-13)
  ?copies:     [ { log: { kind: "account" | "org" | "vault", id }, entries: [ bytes ] } ],
                                                                    # the last entries of each org and vault log up
                                                                    #   to its mark and of each pinned account's log
                                                                    #   up to the pin's seen, encoded (CS-16)
  ?emergency:  [ { request: hash, owner: id, authority: id, seen: uint, released: bool } ],
                                                                    # emergency requests this holder validated as
                                                                    #   trustee: first sight on its own clock (12 EA-14)
  ?breakglass: [ { request: hash, vault: id, responder: id, setup: uint, seen: uint, expiry: uint } ],
                                                                    # break-glass requests this holder validated as a
                                                                    #   vault admin: first sight on its own clock and
                                                                    #   the seq of the setup in force (15 BG-4)
  ?idp:        [ { org: id, issuer: text, client_id: text, at: uint, subject: hash } ],
                                                                    # IdP logins the server accepted (24 IP-17):
                                                                    #   own clock at acceptance, IP-12 subject hash
  ?agents:    [ { request: id, until: uint } ],                     # agent requests this holder decided (23 AG-11,
                                                                    #   CS-20): until = created + 600 s, ≤ 256
  counter:     uint                                                 # write counter of this state file
}
Followup = { log: { kind: "org" | "vault", id }, entry: LogRef, kind: "envelope" | "machine-envelope" |
             "vault-mirror" | "org-member", target: id, role: text, ?payload: bytes }
      # envelope kinds: payload = the SC envelope the entry references by hash, role = ""; mirror kinds: no payload,
      # role = the server-side role ("" removes). "vault-mirror" (05 RV-9): entry = the log's last position when
      # it was added, role = "", target = 0 for the whole mirror; the role comes from the log
Pin = { account: AccountRef, state: "seen" | "tofu" | "verified", since: uint, ?verified: uint, seen: LogRef }
      # seen = highest validated position of that account's log
Tlog = { generation: uint,                              # of the tree, >= 1, never decreasing (20 CL-1)
         view: View,                                   # 20 §5.1: size, root, frontier, per tag the logged entries,
                                                       #   the compared count, the waiver and the tag's own baseline
                                                       #   of TL-7a, conflicts (core/tlog View, checked on decode)
         witnesses: [ { name: text, keys: [ vkey ], size: uint, root: hash, time: uint, seen: uint } ],
                                                       # co-signers (20 CL-2), sorted by name; time: 20 CO-2
         threshold: uint, ?pq_min: uint,               # pq_min only if the user set it, else its default (20 CO-6)
         witnessed: uint, baseline: uint,
         ?floor: { size: uint, root: hash },           # handed over (TL-6a), until the next scan reached it
         ?alarm: { kind: text, at: uint, size: uint, other: uint, ?tag: hash,     # TL-7 (tag: the account)
                   ?evidence: { log_key: vkey, small: note, large: note, root: hash, proof: [ hash ] } },   # 20 CL-5
         ?pending: uint,                               # since when the own newest leaf is unwitnessed (TL-9)
         ?scanned: uint,                               # the time of the last due scan (TL-3b)
         ?former: [ TagLog ],                          # the logged entries of the generation before, per tag, until
                                                       #   the new tree reached them (20 CL-1)
         ?signed: note }                               # newest log-signed checkpoint that fits the view (20 CL-5)
```

Org pins (PN-4) are `verified` for orgs the holder created and `tofu` for orgs joined with an invitation (the
`OrgRef` came out of band, 05 §8 SH-3). For durability the account records every org it creates or joins with its
`OrgRef` in the personal vault (CLI: a directory record with the org id and the genesis hash); a holder without a
pin for a recorded org (one that joined without a handover: recovery with CF-5, the emergency secret) pins it from
that record as `tofu` (`Engine.PinOrg`, OI-83), and a pin it holds already wins over the record. Org logs are used
only when pinned, and their high-water marks (`logs.orgs`) follow FR-1 like vault logs. A served org genesis other
than the pinned one is a key change (`crypto.ErrKeyChanged`), checked before the log is compared with the copy
(likewise a served genesis kid of a pinned account, PN-3).

The pinned RP ID (02 §13): `rp_id` holds the account's RP ID in its stored form, absent for the default
`symbolon.space` and otherwise an RP ID of 02 RI-1 other than the default, so that each RP ID has one encoding
(`DecodeState` refuses anything else, `ErrState`).

- RI-7 (where it comes from): a new state takes the RP ID its holder was started with (`sync.Config.RPID`): the
  user's `--rp-id` at account creation, at a security-key unlock, a recovery or an emergency join (02 RI-2, RI-3); a
  paired device starts with the default and takes the account's from the handover (HO-5). A stored state keeps its
  value; the server never sets it. Every ceremony of the holder (05 SK-1…SK-7, KS-9) uses it, and the client
  compares the server's WebAuthn options with it. Machines (05 §10) hold no passkeys and never set it.

Arrays are sorted by their first field and contain each id once (except `switches` and `outbox`, which keep their
order; `emergency` and `breakglass` are sorted by `request`; `idp` by `org`; `agents` by `request`; `copies` by kind, then id). A follow-up's kind fixes its log kind (`org-member` follows org-log entries, the others vault-log entries). A zero `LogRef` (all-zero hash) means "nothing
validated yet". `verified` is absent when the pin was never verified. The gossip entry whose `authority` is the
holder itself records its own last upload (§7). Implemented in `core/sync` (`ClientState`, `DecodeState`).

### 2.1 Minimum format version

- CS-1: `min_version` = max(the client's built-in minimum, `min_version` of the own account log). It never decreases.
  Objects with a lower `v` are rejected (`ErrUnsupportedVersion`, G5, BW10–BW12). A forced migration (R6) raises the
  built-in minimum in a client release and then `set-min-version` in the account log. Log entries are the exception
  (03 EV-4): their `v` names the lowest version that defines the entry, so they are checked against the built-in
  minimum only; a `min_version` above the versions a client implements stops that client (AL-7).

### 2.2 Key material next to the state

Stored by the platform module beside the state file, never in it:

| Object | Protection | Rule |
|---|---|---|
| device authority seed | `Wrap(KEK_dev, "authority", {authority}, seed)` | DV-1 |
| AK cache | `Wrap(KEK_dev, "ak", {account, authority, epoch}, AK_e)`, newest epoch only; older epochs via `ak-prev` | AK-5 |
| state key | `Wrap(KEK_dev, "state-key", {holder}, K_state)`, `K_state = random(32)` | §3 |

`KEK_dev` requires user presence (DV-3). Passkey and recovery authorities have no stored key material (02 §3.1).

- CS-11 (saved device): the device-local account state next to the client state is
  `Saved = {v: 1, authority: id, status, joined, ?recovery: id, history: bool, used: [id], authority_wrap: bytes,
  ak_wrap: bytes, ak_epoch: uint, ?distrust: [kid]}`, strict canonical CBOR of at most 96 KiB, where
  - `used` are the pairing ids already typed on this device (PR-5), sorted, at most 4096;
  - `recovery` is the recovery authority used to join, until UC-4 completes;
  - `history` records a confirmation by CF-5;
  - `distrust` are the kids of authorities removed on a branch this device abandoned (FR-5), sorted, at most 1024;
    the device never seals an AK to them, refuses served entries they sign and adopts no AK they deliver (formal
    finding F3).

  A process rebuilds the device from it and the validated account log (`account.Restore`): the seed must yield an
  active device authority of that log with the saved id, and the AK must match `ak_commit` of `ak_epoch` (else
  `account.ErrSaved`). An AK older than the log's epoch is allowed; the device then adopts the rotation before it
  writes (05 §6 step 7). Older AKs (AK-4) and pending entries (05 §18) are not saved: the account log is persisted
  with acknowledged entries only, and older AKs are re-derived through `ak-prev`. Implemented in `core/account`
  (`Saved`, `DecodeSaved`, `Restore`).
- CS-13 (copy of the own branch, OI-40): the state carries the acknowledged entries of the own account log from
  genesis (`account_log`, encoded entries), written together with `logs.account` in the same state write, so that
  copy and mark never disagree (a crash cannot leave one without the other, also across a branch switch). The copy
  ends exactly at `logs.account`; it is set wherever the mark is (`core/sync` `accountCopy`). It is bounded by
  `MaxAccountCopy` (8 MiB of encoded entries, checked on decode); an acknowledged log beyond the bound is not copied
  (the field is absent, the state stays below its 16 MiB bound), and a fork then is a hard stop without the
  comparison below. A client restores the copy only through `ClientState.AccountCopy`: the entries decode, replay
  from genesis for the state's account (LV, AL) and end at the mark, else `ErrState`. After a restart the copy is the
  client's own branch A of 03 FR-5: the CLI's `symbolon fork` restores the device from it (not from the served
  log), compares the served branch with it and accepts a resolution only through `Engine.AcceptResolution`. Other
  commands keep restoring from the served log after checking the mark (FR-2) and stop on a fork (FR-4). The
  desktop and Android apps restore from the copy, read-only, when the served log forks or the server is
  unreachable (CS-19); both choose the log with `devicelayer.AccountLog`. The copy is not part of the
  handover (§5): a paired device starts its own copy with its first sync. 03 FR-1 asks for "the entries themselves": for
  the own account log this is the copy; org and vault logs keep the bounded copies of CS-16.
- CS-13a (positions of a kept branch, OI-271): `kept` holds what `PrepareResolution` validated on the kept branch
  before this device writes a resolution of a fork whose abandoned branch it stands on (05 §5): the device's entry
  at the fork point (`abandoned`), the position of every org and vault log that validated, and the last head of
  each such vault. A prepare on the served branch clears it. The state write that records the switch of exactly
  that abandoned entry (`PublishResolution`, `RecoverResolution`) consumes it: the head marks go into the switch
  record (`heads`), the log positions become marks as 05 §5 says, and `kept` is removed; the switch of an own
  resolution of another abandoned entry removes it unused, and only those switches use it. On load the lists are sorted by id (heads by vault) without duplicates, the
  `heads` of a switch as well, else `ErrState`.
- CS-13b (own heads, 03 AN-2): before a device uploads a head it records it in `written` in a state write
  of its own. A device that writes again without a sync that came through signs another head for the same position and
  records it as well: it cannot know which of them the server has. The records of a vault go when the accepted chain
  reaches their position. If another own device rotated the
  account meanwhile and such a head waits for an anchor (03 AN-1), the device accepts the chain up to exactly that head
  against the account log up to the author position the head names, and the check of 03 AN-2 does not count it, nor what
  precedes it, as a possible forgery. A head by the superseded identity after it, or one that is not recorded, waits and
  is shown as before. The list is sorted by vault and hash without duplicates, else `ErrState`; the switch of an account log
  clears it, the reset of a vault (03 FR-10) removes that vault's. A head whose upload was cut
  off is not always written again: its record then stays, without further effect, until the next write to the vault.
- CS-16 (copies of org, vault and pinned account logs, OI-16, OI-189): the state carries, per org and vault log with
  a mark and per pinned account (02 PN-1; its mark is the pin's `seen`), the last validated entries up to the mark
  (`copies`), at most `CopyTail` = 64 entries per log and `MaxLogCopies` = 4 MiB of
  encoded entries together (when the total would exceed it, the largest copy loses its oldest entry until the rest
  fits, so that a log with large entries shortens its own copy and not those of the other logs). A copy is written in
  the same state write as its mark, wherever a sync sets the mark (for a
  pinned account: wherever its log is validated and `seen` moves, `fetchPeer`, AcceptKeyChange, a moved pin); a mark
  raised without entries (handover HO-1 and HO-2, gossip XC-2) removes the copy of that log until the next sync. On
  load every copy decodes, belongs to a log with a mark (an account's: a pin), has consecutive seqs whose entries chain (`prev` = hash of the
  entry before) and ends exactly at the mark, else `ErrState`; copies are sorted by kind and id, each log once. The
  copy is the client's branch A of 03 FR-6 and FR-12: it is compared with a served log that does not hold the mark
  (FR-8, FR-9, FR-12), and a fork before its first entry stays a hard stop. It is not part of the handover (§5).
- CS-12 (sealed saved device): `Saved` is stored only as `CAEAD(KEK_dev, "client-state", {holder: authority, file:
  "device", counter: 0}, Saved)`, so that status, joining method, recovery marker, history flag and the distrusted
  kids cannot be changed locally without `KEK_dev` (the wraps inside are under `KEK_dev` already). The authority id
  travels in clear next to it, because `KEK_dev` is derived from it (02 §7). The CLI implements this in its device
  record (`cmd/symbolon`).

### 2.3 Head state (OI-24)

```
HeadState = { vault: id, seq: uint, hash: hash,                   # the 07 head reference (handover, gossip)
              head: Head,                                         # the accepted head itself (04 §2)
              items: [ [item, rev, blob_hash], … ],               # its triples, sorted by item (HD-7)
              ik_kids: bytes,                                     # every ik_kid seen in the vault (IT-5): sorted
                                                                  #   16-byte ids, concatenated
              authors: [ { account: id, seq: uint } ] }           # highest author.ref.seq per account (HD-6)
```

- CS-9: a client persists, per vault, everything it needs to continue the head chain after a restart without
  re-validating its history: the head (for HD-2, HD-4), the triples (HD-5, HD-7), the ik_kids (IT-5) and the author
  positions (HD-6). On load it checks that `vault`, `seq` and `hash` match `head`, that `ik_kids` is a strictly
  ascending list of ids, that the triples are unique and hash to `head.items`, and that the head author's position
  is recorded (`items.RestoreVaultState`); a mismatch is a corrupt state (`sync.ErrState`). Blobs are not part of the
  state; the client fetches the blobs of the restored triples again and checks them (HD-7, `sync.ErrMissing`).
- `ik_kids` is a byte string rather than an array so that vaults with more than 65 536 revisions in their history
  stay within the CBOR element limit (EN-6); the state document itself is bounded by 16 MiB.

### 2.4 Platform secret of the desktop app (OI-38, Linux)

The desktop app is a device authority of its own with its own data directory; it never shares a data directory with
the CLI. Its `platform_secret` (02 §7) is 32 random bytes held by a key store (`internal/keystore`, interface
`Store`): the `security-key` store (KS-14, preselected when a security key is available) or the way the user picks
at setup (KS-14g); the app never picks a weaker store on its own;
`KEK_dev`, the wraps of §2.2 and the sealed saved device (CS-12) are derived and stored as in the CLI.

- KS-1 (Secret Service): on Linux the key store of a device set up without a security key (KS-14g) is the Secret
  Service (`org.freedesktop.secrets` on the session bus). The secret is an item with the attributes
  `{application: "space.symbolon.desktop", store: <store id>}` (`store id` = 16 random bytes in hex, chosen at setup
  and kept in clear in the device record) in a
  **dedicated collection** labelled `Symbolon`, never in the default (login) collection. The app creates the
  collection at setup; the keyring daemon asks the user for its password in its own prompt.
- KS-2 (presence): the collection is kept locked. To read the secret the app calls `Unlock` on the collection (the
  daemon shows its own prompt, outside the app's process: this is the user presence of DV-3), reads the item and
  calls `Lock` on the collection right after, also when the read failed. A dismissed prompt is `cancelled`; the
  app retries only on a new user action.
- KS-3 (transport): the session uses the `plain` algorithm. The session bus is a channel of the same user; the
  optional DH session encryption of the Secret Service API protects nothing against that user and would need
  primitives outside `core/crypto`.
- KS-4 (storage): the device registers `storage = "software"` (DV-2): the secret is protected by the keyring
  password and the daemon's lock, not by hardware.
- KS-5 (lock): the platform secret, `KEK_dev`, the device keys, AK, the TKs, `K_state` and every decrypted item
  exist in memory only while the app is unlocked; it drops them (and overwrites the buffers it owns) when it locks:
  after an idle time without a call from the UI (default 5 minutes), when the session is locked or the system
  prepares to sleep (logind `Lock`, `LockedHint`, `PrepareForSleep`; macOS: `com.apple.screenIsLocked`,
  `NSWorkspaceWillSleepNotification`, and a switch to another user), or on the user's request. Unlocking repeats
  KS-2 (Secret Service) or KS-10 (security keys). The only thing that survives a lock is the memory-only
  `session_wrap` of KS-16, and only an idle lock. Values copied to the
  clipboard are cleared after 30 s or at the lock, but only while the clipboard still holds them. A copied value is
  marked as a secret for clipboard managers and histories (Linux: the extra target `x-kde-passwordManagerHint` with
  the value `secret`, honoured by Klipper, CopyQ, GPaste, cliphist and others; macOS: the type
  `org.nspasteboard.ConcealedType`, and no transfer to other devices by Universal Clipboard), goes to CLIPBOARD only (never to the
  PRIMARY selection, which a middle click pastes) and is never handed to a clipboard manager for storing. A manager
  that ignores the hint can still record it; the 30 s clearing does not reach such a copy.
- KS-5a (a lock does not wait, desktop and Android app): a lock MUST NOT wait for the user, a server, the key store or
  another program. It first cancels the context of every running operation and then drops the session.
  - File dialogs, prompts and requests whose answer nobody needs under the lock run without the app's mutex. What such
    a call returns after a lock is discarded, also when the app was unlocked again in between: an operation belongs to
    the session it started in. It writes no plaintext after the lock, removes its temporary file and reports `locked`.
  - A cancelled server call may have been carried out: the server's answer is lost, not the change. This is the same
    case as a lost connection, and the next unlock or sync continues from the journal and the server's state (CS-10,
    05 §18 RB-4). A cancelled unlock is `cancelled`, opens no session and does not fall back to the offline copy.
  - Not cancelled, because breaking off would lose something: the steps that create or pair a device (the app is
    locked while they run; a lock during such a step takes effect as soon as the step ends), the
    deletion of the account (its local data is removed when the server confirms it) and the settling of a passkey
    registration that failed half-way.
  - Limit: a read or write on a file system that does not answer (a network mount) cannot be cancelled.
- KS-5b (sleep, desktop): the app holds a `delay` inhibitor for `sleep` at logind (`Manager.Inhibit`), so that the
  system sleeps only after the lock and no key is written to the disk by a hibernation. It releases the inhibitor as
  soon as the lock is done and takes a new one after waking up (`PrepareForSleep(false)`). Best effort: logind waits at
  most `InhibitDelayMaxSec` (default 5 s), and without logind, or when it refuses, the app works without the inhibitor.
  macOS waits for the app to handle the sleep notification; the app locks in it and holds up the sleep for at most 2 s.
- KS-6 (fallback): a 0600 file next to the device record, as in the CLI, only if the user explicitly selects it
  (`SYMBOLON_KEY_STORE=file`). The app never falls back on its own: without a Secret Service and without that
  setting it refuses setup. Such a device registers `"software"` as well, and the app shows that the key is in a
  file.
- KS-7 (limits): a process of the same user can call `Unlock` as well (the user sees the prompt and can refuse it),
  can read the item in the short time the collection is open and can read the app's memory while it is unlocked:
  a compromised endpoint stays outside the threat model (00). If the user lets the daemon unlock the collection at
  login or gives it an empty password, the presence check is gone; `docs/desktop.md` says so. The TPM2 store of
  Linux is §2.4a, the Secure Enclave store of macOS §2.4b; Windows (a TPM key with Windows Hello) implements the same
  interface later (OI-71).
- KS-8 (local preferences): favourites are a device-local preference, not part of the item (no format change): a
  file `favorites` of the data directory holds `CAEAD(K_state, "client-state", {holder, file: "favorites",
  counter: 0}, CBOR [item id, …])` (CS-2), the ids sorted, at most 4096.
- KS-9 (security-key wraps, Linux and macOS, AP 2.3, OI-233): the platform secret can be wrapped under FIDO2 security
  keys. The device record holds `security_keys = [SecurityKeyWrap]` with 1…4 entries:
  `SecurityKeyWrap = {credential: bytes, wrap: Wrap(K_unlock, "platform-secret", {authority, credential:
  H(credential_id)}, platform_secret), ?rp_id: text, ?authority: id, check: {passed: bool, aaguid: bytes(16)}}`,
  at most 4 keys and at most 8 entries (an anchor and an authority entry of the same key during KS-14f). `check` is
  the result of KS-14c for that key at enrolment; the sealed client state keeps a copy of every entry's `check`,
  and after each unlock the app compares the two and stops on a difference (a record edited at rest).
  `rp_id` is the RP ID the credential was
  created for (absent: `symbolon.space`; it is read before the unlock, when the client state is still sealed);
  `authority` is present when the credential is the one of a passkey authority of the account (KS-13) and absent for
  a **dedicated** credential. A dedicated credential is created by the app with the rules of 05 SK-1…SK-6 (the
  account's pinned RP ID, RI-7; not discoverable, `hmac-secret`, user verification; the client data carries a random
  challenge, because no server checks this ceremony; `credProtect: 1` when the key supports the extension, so that the
  silent probe of KS-10 finds it; the exclusion list names every credential already in the record, so that one
  key is not enrolled twice); it is not an authority, is not in the account log and the
  server never learns of it. For every entry, with `unlock_input = LABEL("unlock") ‖ authority_id` (the device
  authority), the app evaluates `hmac-secret` with the salt of 02 PK-2 over `unlock_input` and derives `K_unlock =
  HKDF(ikm = prf_out, salt = authority_id, info = LABEL("security-key-unlock"), L = 32)`. The sealed copy is the file
  `security-keys` beside the favourites (KS-8), sealed under `K_state`: `[{credential: H(credential_id), check, ?anchor:
  H(credential_id), ?device_only: true, ?name: text}]`, at most 8 entries; `anchor` is set on an authority entry and names the anchor
  of the same key (KS-14f), `device_only` marks a key the user keeps a lock of this device only (05 §1.1 step 1; the app
  does not offer step 7 for it), `name` is the user's name of a key that is no authority (05 SH-8a), read only while unlocked.
  The app shows every touch a ceremony waits for and what it is for. Adding a key writes the copy first and the record second, removing one the record
  first; so the copy may hold more entries than the record (a crash between the two writes), never fewer, and the next
  unlock drops the extra ones. A record with entries but without a copy, or with an entry whose check is missing from
  the copy or differs, stops the unlock (`account.ErrSaved`). The AAGUID is shown only while unlocked, from the copy. A
  record whose `rp_id` is no valid RP ID never reaches the key; a changed one only makes the key miss the credential (it
  is scoped to its RP ID). A key that already holds one of the record's credentials is not enrolled again (the silent
  probe of the exclusion finds it; "this key already unlocks this device"). One ceremony of this kind runs at a time,
  and the lock cancels it (KS-5, KS-14e).
- KS-10 (unlocking with a key): the app finds which connected key holds which entry's credential with the silent
  probe of 05 SK-7 step 3 (`up: false`, no UV, no extension; nothing of it is kept), then runs `getAssertion` over
  that credential with the salt of KS-9 (touch and PIN or built-in verification, SK-5, SK-6) → `K_unlock` →
  unwrap. A key that holds none of the credentials (a reset key, another key) is "this security key does not unlock
  this device"; a wrong output fails the unwrap (`crypto.ErrAuth`). If the record changed while the key waited (an
  unlock or a change of the keys in between), the unlock opens nothing and asks to try again. A device with the Secret Service store then offers
  the Secret Service prompt; a device with the `security-key` store offers nothing else (KS-14, 27 HB-6). The rest
  of the unlock is KS-2 onwards with the unwrapped secret; the idle lock and the lock events of KS-5 apply, with
  KS-16 for the unlocks after the first one of a session.
- KS-11 (properties): a wrap is useless without its key and the key's user verification; KS-14c decides whether the
  key enforces that verification for `hmac-secret`. On a device with the Secret Service store the Secret Service copy
  stays unless the user deletes it (KS-14d); the device keeps `storage = "software"` either way (DV-2: the weaker
  of its ways in, DV-4). A device that deleted its Secret Service item switches its record to `key_store =
  "security-key"`, keeps `"software"`, and KS-10 offers no Secret Service prompt any more. Deleting needs
  an unlock with one of the keys (KS-10, with verification) that yields the
  session's platform secret; then the item is deleted (a missing item is no error), and only then the record
  switches. A crash, a lock or a failed write in between leaves the old record, which the keys open, and the user
  repeats the action. The key store's dialog and the touch run outside the app's lock, which cancels them. A malicious server learns
  nothing of a dedicated credential. Removing a key deletes its entry from the record; the credential stays on the
  key (it takes no slot). The PIN travels from the app's dialog through the bindings to the Go side, which is the
  process that already holds the decrypted vault while it is unlocked; it is not stored (SK-6, KS-14e).
- KS-12 (CLI, OI-38): `symbolon init`, `pair`, `recover` and `unlock --key` take `--key-store
  file|secret-service|tpm2` (`tpm2`: §2.4a).
  With `secret-service` the CLI keeps its platform secret as in KS-1…KS-3 (same collection and attributes, its own
  store id) through `internal/keystore` and `internal/keystore/secretbus`; the device record names the store and the
  store id (`key_store`, `store_id`, both absent for the file). Every command that opens the device runs KS-2 (the
  daemon's prompt is the user presence of DV-3 for that command) and keeps the secret only for the process's
  lifetime. The 0600 file of §2.2 stays the default and the explicit choice for servers and scripts (KS-6); both
  register `storage = "software"` (KS-4; `tpm2`: KS-22) and `symbolon status` names the store. The CLI never falls
  back from one store to another: without a Secret Service the command stops (`keystore.ErrUnavailable`); a dismissed prompt is
  `keystore.ErrCancelled`. Deleting the account removes the item as well. KS-7 applies unchanged.
- KS-13 (one credential for authority and lock): a security key that is a passkey authority of the account (02 §3.2)
  also serves as a lock of the device, with no second credential:
  - KS-13a (new authority): when the app registers a key as a passkey authority (05 SK-4, 05 §1.1), the assertion
    of SK-4 step 4 evaluates `hmac-secret` with **two** salts (05 SK-8): `salt1` = PK-2 over `prf_input`
    (authority) and `salt2` = PK-2 over `unlock_input` (KS-9). Output 1 derives the authority (PK-4), output 2
    `K_unlock`; the entry gets `authority` = the new authority id.
  - KS-13b (existing authority): a device that finds a connected key holding the credential of an active passkey
    authority of its **validated** account log (LC-2) does not register it again; it runs one assertion over that
    credential with both salts, derives the authority from output 1 and checks PK-4 and AB-2 against the log before
    it uses output 2. A credential the server lists but the log does not, or one whose derived kid differs, stops
    with `logs.ErrBinding` and no entry is written. The app takes its candidates from the validated log only (the
    active passkey authorities that no entry of the device uses yet) and asks the server nothing for them;
    `RegisterKeyAuthority` probes the connected key for the device's anchors and then for these credentials, and
    runs KS-13b when it finds one, else KS-13a (`internal/vaultapp/keyauthority.go`). The anchor of the key goes as
    in KS-14f. A device whose registration stored the passkey but not its entry (05 §1.1 step 7) takes it this way
    at the next attempt.
  - KS-13c (separation): `hmac-secret` is an HMAC under a per-credential secret, so the two outputs are independent;
    the prefixes `LABEL("prf")` and `LABEL("unlock")` keep the two inputs apart, and the server chooses neither
    the device authority id nor `unlock_input`. The server already lists the credential as an authority; the lock
    adds nothing it can correlate.
  - KS-13d (removing the authority): removing the passkey authority from the account log (on any device, including
    Android) changes no wrap: `hmac-secret` keeps working and the entry stays valid. The device shows "this key is no
    longer an authority of the account; it still unlocks this device" and offers to remove the entry. Entries are
    removed only by an action on the device itself, never the last one of a `security-key` store (KS-14b). Whoever
    removes a stolen key removes it on each own device as a lock as well; the dialogs say so.
- KS-14 (key store `security-key`): a device can hold its platform secret **only** as security-key wraps.
  - KS-14a (record): `key_store = "security-key"`, no `store_id`; `security_keys` has 1…4 entries (KS-9). The
    platform secret is 32 random bytes and exists at rest only inside the wraps. The app does not talk to the
    Secret Service at all.
  - KS-14b (a way back): after the first key the setup asks for a second one at once. With a single key the app
    says: "If you lose this key, set this device up again with the recovery sheet." The last entry cannot be removed
    except together with the device (removal of the device, 05 §6).
  - KS-14c (`storage = "hardware"`): the device registers `"hardware"` (02 DV-2) only if **every** key in its record
    passed all three checks when it was enrolled; otherwise `"software"`:
    1. `authenticatorGetInfo` lists `FIDO_2_0` or later, the extension `hmac-secret`, and `clientPin: true` or
       `uv: true`. No minimum version beyond that: the measurement of 2 is decisive (a YubiKey 5 reporting only
       `FIDO_2_0` and `FIDO_2_1_PRE` passes it, measured 2026-12-18).
    2. **Measurement:** right after the key's first evaluation with UV, one assertion over the same credential with
       `salt2`, user presence and **no** UV (05 SK-3, SK-5 exceptions). Passed if the answer is an output that
       differs from the UV output with flags UP set and UV clear, or if the key refuses to answer without UV
       (`PUAT_REQUIRED`, `NO_CREDENTIALS` under credProtect, `authenticatorGetInfo` with `alwaysUv: true`, or an
       answer with UV set): such a key enforces verification, and KS-16 is not offered for it. An equal output fails;
       any other error fails. The output is dropped at once. A second UV evaluation then unwraps the new wrap (the
       probe unlock of 05 §1.1 step 3), which shows that the UV output is stable.
       
       Scope: the measurement finds keys that are faulty or do not separate UV for `hmac-secret` (CTAP 2.1 §12.5,
       `CredRandomWithUV`), whatever version they report. It does not find a malicious key, which can derive both
       outputs from one secret; against those only 3 helps.
    3. **Attestation:** the local attestation check of 05 SK-4a passed for the credential's registration.
    
    A key that fails 1 or 2 is refused for the `security-key` store (it may still be a passkey authority through
    SK-4). The desktop app refuses it as a lock on every device, because a Secret Service device becomes a
    `security-key` device when it deletes its item (KS-11). 3 checks against the root list compiled into the app
    (05 SK-4a, `internal/ctap/attestation`); a key with self attestation, another format than `packed` with `x5c`,
    or a vendor not in the list fails 3, and the app then shows "origin not confirmed" instead of the model. A key
    that fails only 3 is offered with the warning of SK-4a; if the user accepts before the genesis
    (05 §1.1 steps 3 and 4), the device registers `"software"`. After the genesis `storage` is fixed (02 DV-4): a
    `"hardware"` device refuses such a key, a `"software"` device takes it.
  - KS-14d (never overstate, 02 DV-4): a `"hardware"` device never adds a weaker way in: no Secret Service item, no
    file, no key that fails KS-14c; the app refuses those with the reason. A `"software"` device may add keys and
    may delete its Secret Service item once it has at least one key (the user's choice); it stays `"software"`.
  - KS-14e (PIN within one setup ceremony, an exception to 05 SK-6): the enrolment of one key (05 §1.1 steps 2, 3
    and 7 for that key, or KS-13a / KS-13b) needs several pinUvAuthTokens. In that ceremony only, the app keeps
    `LEFT(SHA-256(PIN), 16)` in memory, bound to the open connection of that key (27 HB-4) and, once it exists, to
    the credential the probe found there, so that the user types the PIN once. It never sends the hash to another
    connection: a key that is removed and connected again, or another key, asks for the PIN anew. It overwrites the
    hash when the ceremony ends, fails or is cancelled, when the key is removed, when the app locks, before the
    recovery sheet (05 §1.1 step 5) and after 5 minutes at the latest, and asks again after `PIN_INVALID`.
  - KS-14f (dedicated anchor): every key of a new `security-key` device is enrolled with a dedicated credential
    before anything reaches a server (05 §1.1); KS-13a adds the authority's entry later. Two entries belong to the
    **same key** when one silent probe (KS-10) on one connection finds both credentials; only then does the authority
    entry take the anchor's `check` (KS-9); the sealed copy records the pair (`anchor`), so that the device counts,
    shows and removes the two entries as one key. The registration (KS-13a) probes the connected key for the
    device's anchors first and refuses a key that holds none ("this security key does not unlock this device"). The
    anchor entry is removed only after an unlock with the authority entry of the same key succeeded, never earlier:
    KS-10 tries the authority entries first, so a key holding both opens with the authority entry, and the app then
    writes the record without the anchor (a failed write keeps it until the next such unlock). If the user chose
    "protect only this device", the anchor stays the key's entry (`device_only` in the sealed copy); the user may still
    register such a key later. Implemented in `internal/vaultapp/keyauthority.go`.
  - KS-14g (choice at setup): the app offers, in this order and preselecting the first available: (1) a security
    key (`security-key` store, as authority and lock, or with "protect only this device" as a dedicated lock);
    (2) the system's key store (Linux: the Secret Service, KS-1, with KS-15); (3) the TPM with a PIN where the app
    reaches one (Linux, KS-25); the file store replaces (2) only with `SYMBOLON_KEY_STORE=file` (KS-6). It names the chosen way and its `storage` value, and it never picks a weaker way
    without the user's choice (27 HB-6).
- KS-15 (Secret Service without a prompt, a hint): when `Unlock` on the collection completes without a prompt (the
  call returns the prompt path `/`), the app shows a lasting hint: "The keyring did not ask for a password. If it has
  no password or unlocks itself at login, it does not protect the vault against someone who can read your files,
  including a backup." It recommends a security key (KS-14) or a password for the collection. This is a heuristic,
  not a check: `/` also means that another program opened the collection a moment ago. Nothing else changes.
- KS-16 (touch-only unlock within a session): on a device with the `security-key` store, after an unlock with UV
  (KS-10), the unlocks after an **idle** lock in the same login session need a touch of the same key only.
  - Creation: right after a successful unwrap with UV, the app draws a random 16-byte `s` and runs one assertion
    over the same credential with user presence, **no** UV (05 SK-3, SK-5 exceptions) and the salt of 02 PK-2 over
    `touch_input = LABEL("touch") ‖ authority_id ‖ s`; it derives `K_touch = HKDF(ikm = prf_out, salt =
    authority_id, info = LABEL("security-key-touch"), L = 32)` and keeps `session_wrap = Wrap(K_touch,
    "platform-secret-session", {authority, credential: H(credential_id), session: s}, platform_secret)` and `s`
    **in memory only**; it drops `K_touch` and the output at once. Because `s` is fresh for every session, an output
    taken from the key at another time (including by a page of the RP ID's domain with `userVerification:
    "discouraged"`, 02 §13) is useless. A key that answers this assertion with UV set, `PUAT_REQUIRED` or
    `NO_CREDENTIALS` offers no touch-only unlock; nothing else changes.
  - Use: an idle lock (KS-5) keeps `session_wrap`; the next unlock is one assertion over that credential with
    `touch_input`, user presence only → `K_touch` → unwrap.
  - Dropping: the app drops `session_wrap` and `s` on a lock on the user's request (Ctrl+L, the lock button), when
    the login session locks or becomes inactive (logind `Lock`, `LockedHint = true`, session `Active = false`), when
    the system prepares to sleep or shut down (`PrepareForSleep`, `PrepareForShutdown`; the app holds a logind
    `delay` inhibitor for sleep and releases it only after dropping), when the app exits, 12 hours after the UV
    unlock that created it and after a failed unwrap. The next unlock is KS-10 again.
  - Fail closed: KS-16 is available only while the app watches these logind signals on a live system-bus
    connection; on macOS, which has no such watch yet, it is not offered. If the watch cannot be set up or the
    connection drops, the app drops `session_wrap` at once and offers no touch-only unlock until the watch is back. The
    setting "unlock with a touch until the screen locks" is on by default only where the session reports `LockedHint`
    (GNOME, KDE Plasma); elsewhere (for example wlroots lockers that do not set it) it is off, and the settings say why.
  - Memory: `session_wrap` and `s` live in memory that is locked (`mlock`) and excluded from core dumps
    (`MADV_DONTDUMP`); the desktop app sets `PR_SET_DUMPABLE` to 0 at start, which also refuses `ptrace` by other
    processes of the user. Nothing of KS-16 is written to disk; it does not change `storage`, and the server is not
    involved.
  - Limits (accepted by the owner, 2026-12-18): while `session_wrap` exists, an idle-locked app opens with a touch
    of the key. Whoever sits at the **unlocked** desktop session while the key is connected (a key that stays in the
    port, such as a Nano) needs only that touch, no PIN and no memory access: after an idle lock the touch is a
    presence check, not a verification (02 DV-3 holds through the system's own screen lock, which drops the wrap).
    The settings and the setup say so; users who leave the key connected may turn KS-16 off.

### 2.4a TPM2 key store (Linux, OI-72)

A device can keep its platform secret sealed by the machine's TPM 2.0 under a PIN (`key_store = "tpm2"`). The CLI
(`--key-store tpm2`, KS-12) and the desktop app on Linux (KS-25) offer it (the store `internal/keystore/tpmstore`, the
TPM client `internal/tpm2`). The client is a thin layer over
`github.com/google/go-tpm` (package `tpm2`, pinned; docs/entscheidungen.md 2026-12-21), which encodes the commands,
runs the sessions of KS-20 and checks their response HMACs; the client chooses templates, policy and sessions and
checks what go-tpm leaves to the caller (KS-18, KS-20).

- KS-17 (device): the store opens the kernel's resource manager `/dev/tpmrm0`, never `/dev/tpm0`: the kernel flushes
  every transient object and session of a descriptor when it is closed. On Fedora and Debian the node is
  `root:tss 0660`, so the user must be a member of the group `tss` (docs/cli.md). That membership lets every process of the user
  send commands to the TPM: use up the PIN attempts of other TPM users (for example a LUKS volume with TPM and PIN) and,
  while the TPM's lockout authorization is empty, reset the count of wrong PINs (KS-21) and clear the TPM; docs/cli.md
  says so and recommends a lockout authorization. A missing node is "no TPM" (`keystore.ErrNoTPM`), a node the user may
  not open "no access, group `tss`" (`keystore.ErrTPMAccess`). The client never falls back to another store (KS-12).
- KS-18 (sealed object): nothing is stored in the TPM (no NV index, no persistent object).
  1. **Storage key:** `TPM2_CreatePrimary` in the owner hierarchy, authorized with the empty owner password, with
     the ECC template of the TCG provisioning guidance: NIST P-256, restricted decryption key, AES-128-CFB, nameAlg
     SHA-256, `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA`, unique x and y 32 zero bytes.
     The TPM derives the same key from its owner seed every time until it is cleared. The client checks that the
     returned public area is that template with a P-256 point and that the returned name is nameAlg ‖ H(public
     area). A persistent key of another program (for example at `0x81000001`) is never used: any member of `tss` can
     place one there. A TPM whose owner hierarchy has a password (`TPMA_PERMANENT.ownerAuthSet`, read before) is
     refused (`keystore.ErrOwnerPassword`): the client never sends a wrong owner authorization.
  2. **Object:** `TPM2_Create` under the storage key: a keyed-hash object without a scheme (sealed data), nameAlg
     SHA-256, `fixedTPM`, `fixedParent`, `adminWithPolicy`; `userWithAuth` clear (only the policy authorizes), `noDA`
     clear (every failed authorization counts, KS-21); `authPolicy` = `TPM2_PolicyAuthValue`, then
     `TPM2_PolicyCommandCode(TPM_CC_Unseal)`; data = the 32-byte platform secret drawn by the client, XORed with the
     mask of KS-19; `userAuth` = the authValue of KS-19. The policy allows nothing but `Unseal` with an HMAC that proves
     the authValue: no password session that would carry it in clear, no `ObjectChangeAuth`, no duplication.
  3. **Probe:** before anything else is written the store unseals the new object once and compares (KS-23).
  4. **File:** `tpm-<store id>` (0600) in the data directory, next to the device record, strict canonical CBOR
     `{v: 2, public, private, srk, manufacturer, limited}` of at most 4 KiB: `public` the object's `TPMT_PUBLIC`, `private` the
     content of its `TPM2B_PRIVATE` (encrypted and integrity-protected by the TPM under the storage key), `srk` the
     storage key's name at sealing, `manufacturer` `TPM_PT_MANUFACTURER` at sealing (printable ASCII, padding removed),
     `limited` whether the TPM limited PIN guesses at sealing (KS-21). The device record holds
     `key_store = "tpm2"` and the store id (16 random bytes in hex, as KS-1).
- KS-19 (PIN): at least 6 characters (Unicode code points after NFC) and at most 128 bytes of UTF-8, asked twice at
  setup and once by every command that opens the device; an input that breaks these rules is refused without an
  attempt at the TPM. A **new** PIN needs at least **10** characters if the TPM does not limit PIN guesses at that moment
  (KS-21), on every way to a new device (`init`, `pair`, `recover`, `unlock --key`); the store checks it itself
  (`keystore.ErrPIN`), and the client names the reason and the minimum before the user types. The longer minimum never
  applies to an unlock: a PIN chosen while the TPM limited the guesses keeps opening. The PIN is stretched first:
  `K = Argon2id(PIN, salt = LABEL("tpm-pin-stretch") ‖ store id, m = 256 MiB, t = 3, p = 4, 32 bytes)`,
  authValue = lowercase hex of `HKDF-SHA-256(ikm = K, salt = store id, info = LABEL("tpm-pin-auth"), 16)` (32 ASCII
  bytes), mask = `HKDF-SHA-256(ikm = K, salt = store id, info = LABEL("tpm-pin-mask"), 32)`.
  - **Parameters:** they belong to the file version and are not in the file, so whoever can write the file can
    neither weaken them nor make the client allocate more memory. A file of another version is refused.
  - **What the stretching is for:** the mask never reaches the TPM. Whoever reads the TPM's secrets (a broken
    firmware TPM, a decapped chip) no longer gets the platform secret, but has to guess the PIN with one Argon2id
    run per guess. It does **not** slow down guessing at the TPM itself: the store id is in the file, so the guesses
    can be computed ahead and in parallel. The limit there is KS-21, or the PIN's length.
  - **Hex:** the encoding keeps zero bytes out of the authValue: go-tpm v0.9.8 cuts an authValue at its first zero
    byte when it computes a session's HMAC key (fixed upstream after that release), so about one PIN in eight would
    fail for ever and use up attempts; `internal/tpm2` refuses an authValue with an inner zero byte
    (`tpm2.ErrAuthValue`).
  - **No PIN change:** a copy of the old file would keep opening with the old PIN, so a real change needs a new
    platform secret (a new device: pair it, then remove the old one).
- KS-20 (the bus): every session that carries the authValue or the secret is an unbound session **salted** with the
  storage key (an ephemeral P-256 key, `salt = KDFe(Z, "SECRET", x_e, x_srk)`), with SHA-256 and AES-128-CFB
  parameter encryption: `Create` runs in an HMAC session with `decrypt` (the sensitive part travels encrypted),
  `Unseal` in a one-time policy session with `encrypt` (the secret travels encrypted), each session started with a
  fresh salt for every attempt. go-tpm checks the response HMAC of both; the client additionally refuses a response
  frame whose size field is not its length, larger than 4096 bytes, or an error code with a body or sessions. It sends
  again only after `TPM_RC_RETRY`, `TPM_RC_YIELDED` or `TPM_RC_TESTING` (at most 4 times; the TPM did
  not run the command). Before every unseal the storage key's name must equal `srk`; another key is
  `keystore.ErrTPMChanged` and is never used as the salt key. Protected: a passive listener on the bus between CPU
  and TPM (an SPI or LPC sniffer) learns neither the PIN's authValue nor the secret. Not protected: an active
  attacker on the bus or in the transport **at setup**, who can substitute the storage key (trust on first use, as
  systemd does; certifying the storage key with the endorsement key is open, OI-72), and a process that talks to the
  TPM directly (KS-17), which learns nothing without the PIN but can use up attempts.
  - **No PCR binding** (decision 2026-12-21): a policy over PCRs locks the user out after every firmware, boot
    loader or kernel update unless the object is resealed under a signed policy (`PolicyAuthorize`, systemd-pcrlock),
    infrastructure the client does not have. Its gain would be that a thief cannot try PINs after booting another
    system. The dictionary-attack limit bounds those tries only if the lockout authorization is set (KS-21);
    otherwise only the PIN's length does. A user who wants measured boot binds the disk
    encryption to the PCRs.
- KS-21 (dictionary attack): `noDA` is clear, so every wrong PIN increments the TPM's failure counter. Before it asks
  for a new PIN the store reads `TPM_PT_PERMANENT` and the dictionary-attack parameters (`TPM2_GetCapability`, not
  authenticated: these checks find a misconfigured TPM, not an attacker) and refuses a TPM in lockout
  (`keystore.ErrLockout`) and one whose `TPM_PT_LOCKOUT_INTERVAL` is 0, which has no dictionary-attack protection
  (`keystore.ErrNoDA`). At unlock: a TPM in lockout is `ErrLockout` before the PIN is asked for; a wrong PIN
  (`TPM_RC_AUTH_FAIL`, `TPM_RC_BAD_AUTH`) is `tpmstore.WrongPINError` with the attempts left (`TPM_PT_MAX_AUTH_FAIL`
  − `TPM_PT_LOCKOUT_COUNTER`, unknown if the TPM does not say); `TPM_RC_LOCKOUT` is `ErrLockout`. The client never
  changes the dictionary-attack parameters and never resets a lockout: that needs the lockout authorization, the
  machine owner's (docs/cli.md).
  - **When this is a limit:** `TPM2_DictionaryAttackLockReset` needs the lockout authorization. While that is empty
    (`TPMA_PERMANENT.lockoutAuthSet` clear, the normal state under Linux), everyone who can send commands to the TPM,
    such as a thief who boots another system, resets the counter as often as they like. The TPM limits PIN guesses
    only if `lockoutAuthSet` is set **and** the parameters allow at most 100,000 guesses in a year
    (`TPM_PT_MAX_AUTH_FAIL` + one year / `TPM_PT_LOCKOUT_INTERVAL`).
  - **Otherwise** the store still works (no refusal: it would exclude most machines), but the client says so before
    each PIN prompt: at setup in full (what a thief could do, the longer minimum of KS-19, a lockout authorization,
    removing a stolen device), at every unlock in one line; and the device does not register `"hardware"` (KS-22).
- KS-22 (`storage`): the device registers `"hardware"` (02 DV-2) only if the TPM limits PIN guesses at setup (KS-21):
  otherwise the PIN is not enforced by the hardware, as with a security key that does not enforce user verification
  (KS-14c). It also registers `"software"` if `manufacturer` is that of a known software TPM: `"IBM"`, the reference
  implementation that swtpm and libtpms run (also behind the vTPM of QEMU and libvirt). This is a heuristic against a
  misconfiguration, not an attestation: the answer is not authenticated, and a virtual TPM of another hypervisor
  (Hyper-V answers `"MSFT"`, as Microsoft Pluton does) passes. A check of the endorsement key's certificate against
  vendor roots, like 05 SK-4a for security keys, is open (OI-72). `systemd-creds` never counts as `"hardware"`
  (docs/entwurf-security-key-standard.md §5).
- KS-23 (unlock): every command that opens the device reads the file, opens the TPM, checks for lockout, asks for the
  PIN, creates the storage key and compares its name (KS-20), loads the object (password session: the private part is
  encrypted and integrity-protected by the TPM), runs the policy and `Unseal`, and flushes the transient objects. The
  secret lives only for the process's lifetime (as KS-12). Errors: a missing file is `keystore.ErrNotFound`; a file that
  does not decode or has an unknown version, an object the TPM refuses (`TPM2_Load` answers a parameter error, such as
  an integrity failure) or an unsealed value that is not 32 bytes is `keystore.ErrCorrupt`; another storage key is
  `keystore.ErrTPMChanged`.
- KS-24 (life cycle): the TPM keeps nothing, so deleting the account removes the file with the data directory. A
  cleared TPM (firmware setup, `TPM2_Clear`) or a replaced mainboard loses the platform secret: the device is
  recovered with the recovery sheet (05 §4) or paired from another device into a new data directory. A backup of the
  data directory is useless without that TPM and the PIN.
- KS-25 (desktop app): the app on Linux offers the TPM at the creation of an account, at pairing and at recovery
  (KS-14g), with a new PIN typed twice (KS-19 minimum length), and never as a silent replacement of another store.
  - KS-25a (PIN): a device with `key_store = "tpm2"` opens with the PIN only. The app asks for it on the lock screen and again
    before an export (11); it is normalised to NFC, kept for the one call and written nowhere. Without a PIN the unlock
    answers "PIN required": a request of the SSH agent at a locked app (09 S12) shows the lock screen and is refused,
    as on a device that only security keys open. After a wrong PIN the app shows how many more the chip takes. The
    warning of KS-21 appears where the PIN is chosen, not at every unlock: the PIN cannot be changed there.
  - Emergency access (12 EA-24) asks for a new PIN for the owner's account when the TPM keeps the own device key.
  - KS-25b (no descriptor in the sandbox): the sandbox does not grant `/dev/tpmrm0` (only `--device=all`, which 27 §1
    rejects), and a descriptor of it would give the sandboxed process, which runs the network code and the webview (26),
    the whole TPM of the user (KS-17: other users' PIN attempts, `TPM2_Clear`). In the Flatpak the app reaches the TPM through
    a **relay** in the device broker (27 HB-11); outside it opens the node itself. Only a missing node leads to the relay.
  - KS-25c (allow-list, `internal/tpm2/relay`): the relay has a descriptor of its own per connection and passes, one
    command at a time, only `TPM2_GetCapability` of the TPM properties; `TPM2_CreatePrimary` byte for byte as KS-18 sends it;
    `TPM2_StartAuthSession` salted with a key of this connection and bound to nothing; and `TPM2_PolicyAuthValue`,
    `TPM2_PolicyCommandCode`, `TPM2_Create`, `TPM2_Load`, `TPM2_Unseal` and `TPM2_FlushContext` on a handle that this
    connection created; a session only until a command with an authorization succeeded, because the TPM then frees a one-time
    session and gives its handle to another program. Any other command (`Clear`, `DictionaryAttack*`, NV, `EvictControl`, `HierarchyChangeAuth`, …) ends the
    connection, as do 2 minutes.
  - KS-25d (what the relay learns): commands and responses but no secret: the sensitive parameters are encrypted under a salt
    it cannot recover (KS-20), and a relay that substitutes the storage key is caught by `srk`, except at setup (as an
    attacker on the bus). A compromised app can use up PIN attempts through it, as any member of `tss`.

### 2.4b Secure Enclave key store (macOS, OI-71)

The key store of the macOS desktop app (`key_store = "secure-enclave"`; `keystore.Enclave`, the calls to CryptoKit in
`desktop/internal/enclave`). KS-5 and KS-5a apply.

- KS-26 (key): a P-256 key agreement key generated in the Secure Enclave (`SecureEnclave.P256.KeyAgreement`), never
  exportable, with the access control `privateKeyUsage` and `userPresence` and the class
  `WhenUnlockedThisDeviceOnly`: every use asks for Touch ID or the login password in the system's own prompt (DV-3),
  or for an Apple Watch if the user allowed that in the system settings. `userPresence` has no smart card: with a PIV
  card the prompt still asks for the login password.
  CryptoKit returns the key as a block that only this Secure Enclave opens. It is not a keychain item: the data
  protection keychain needs an entitlement that only a signed app with a provisioning profile has.
- KS-27 (secret): at setup the client also generates an ephemeral P-256 key in software. `platform_secret` = the ECDH
  secret (the 32-byte x coordinate) of the two keys, which `KEK_dev` takes through HKDF (02 §7). The private half of
  the ephemeral key is discarded. Before anything is written the store derives the secret once more through the
  Secure Enclave, with its prompt, and compares; a prompt that fails or is refused ends the setup and leaves an
  earlier file as it was.
- KS-28 (file): `enclave-<store id>` in the data directory, mode 0600, written atomically, canonical CBOR
  `{v: 1, key, peer, sum}` of at most 4096 bytes: `key` = the block of KS-26, `peer` = the ephemeral public key
  (uncompressed, 65 bytes), `sum = H(peer ‖ key)`. Neither `key` nor `peer` is secret. A file that does not decode, has
  another version or a wrong `sum` is `keystore.ErrCorrupt` and never reaches CryptoKit, which ends the whole process on
  some damaged blocks. `sum` finds damage, not an attacker: whoever can write the file can make the app fail or lose
  the device key, but every other key or peer gives another secret, which opens nothing.
- KS-29 (unlock): a refused or failed prompt, and one that a lock closes, is `keystore.ErrCancelled`, retried only on a
  new user action; a block that this Secure Enclave does not open (another Mac) is `keystore.ErrCorrupt`; a Mac without a
  Secure Enclave is `keystore.ErrUnavailable`. The app never falls back to a file (KS-6).
- KS-30 (storage and limits): the device registers `storage = "hardware"` (02 DV-2): the store has no software variant
  (DV-4). The login password is an accepted authenticator, so whoever knows it can unlock; for that reason the key is
  not invalidated when a fingerprint is enrolled (as KA-5). A process of the same user can read the file and
  start the prompt itself: the user sees it, with that program's name, and can refuse it (as KS-7). The Secure
  Enclave keeps nothing, so deleting the file loses the key, and a backup of the data directory is useless on another
  Mac: the device is recovered (05 §4) or paired again.

### 2.5 Platform secret of the Android app (AP 3.4)

The Android app is a device authority of its own like the desktop app (§2.4): its data directory lies in the
app's private storage and is excluded from backups and device transfer; `KEK_dev`, the wraps of §2.2 and the sealed
saved device are derived and stored as there. Its key store implements the `KeyStore` interface of the gomobile
surface (`mobile/`), which `internal/vaultapp` uses as a `keystore.Store` (kind `"android-keystore"`).

- KA-1 (key): an HMAC-SHA-256 key in the Android Keystore under the alias `symbolon-platform-<store id>`, generated in
  StrongBox when the device has one (else in the TEE), never exportable, with user authentication for **every** use
  (`setUserAuthenticationParameters(0, BIOMETRIC_STRONG | DEVICE_CREDENTIAL)`) and only while the device is
  unlocked (`setUnlockedDeviceRequired`).
- KA-2 (secret): `platform_secret = HMAC-SHA-256(key, "symbolon/android/platform-secret/v1" ‖ store id)` (32
  bytes), computed after a `BiometricPrompt` whose `CryptoObject` carries the `Mac` (02 §7: "an HMAC with a
  StrongBox key bound to user authentication"). Nothing else is stored: the key is the only state, and the secret
  exists in memory only while the app is unlocked (KS-5). Creating the device runs the prompt once as well.
- KA-3 (storage): the device registers `storage = "hardware"` (DV-2) when the key lives in secure hardware
  (StrongBox or TEE, `KeyInfo`), else `"software"` (an emulator without a hardware key store).
- KA-4 (lock): KS-5 applies; the app locks after 5 minutes without a call, when the screen turns off and on the
  user's request. A cancelled prompt is `cancelled` and retried only on a new user action.
- KA-5 (limits): the device PIN or password is an accepted authenticator, so whoever knows it can unlock; for that
  reason the key is not invalidated when a fingerprint is enrolled (it would only lock the owner out). A rooted or
  otherwise compromised device stays outside the threat model (00).

### 2.6 Offline copy and local sessions of the apps (OI-74)

The desktop and Android apps (`internal/vaultapp`, `mobile/`) open read-only when the server cannot be reached at
unlock. Blobs and the logs of other objects are not part of the state (CS-9), so the apps keep one more file beside
it: the offline copy, built only from what the device has already validated. The CLI keeps none.

```
OfflineCopy = { v: 1,
  logs:  [ { log: { kind, id }, entries: [ bytes ] } ],             # from genesis to the mark, sorted by log
  heads: [ { vault: id, seq: uint, record: bytes,                   # the record of the accepted head (HD-2)
             blobs: [ { item: id, rev: uint, bytes: bytes } ] } ],  # the blobs of its triples (HD-7)
  envelopes:       [ { key: bytes, envelopes: [ Envelope ] } ],     # last served per recipient tag (cursor 0)
  vault_envelopes: [ { key: bytes, envelopes: [ Envelope ] } ],     # last served TK envelopes per vault
  vaults: [ { id, role } ], has_vaults: bool }                      # the vault list last served (a hint)
```

- CS-18 (offline copy): the file `offline` is `CAEAD(K_state, "client-state", {holder, file: "offline", counter:
  0}, OfflineCopy)` (CS-2) and holds everything but the blobs. The blobs are in `offline-00` … `offline-3f`, sealed the same
  way: the first six bits of a blob's hash name its file, so a changed item writes one of them and not the whole copy.
  `offline-digest` holds, sealed the same way, a hash per file (of the blobs' hashes, and of the content of `offline`): only
  files that differ are written, the digests last. An online session
  records the server's answers and the device's own writes (`devicelayer.OfflineCopy`) and keeps of them only what
  the persisted state vouches for: for the own account log (`logs.account`; the CS-13 copy fills in), every org
  and vault log with a mark and every pinned peer with a `seen` position, the entries from genesis to that
  position, chained backwards from it (the last entry hashes to the mark, every entry to the `prev` of the next);
  per vault of `heads`, the head record whose signed head hashes to the state's head and the blobs of its triples
  (by content hash). Objects served at a validated position that are not on that chain (a fork, a rollback, a
  substituted head) and unvalidated objects beyond the mark never enter the copy. Envelopes, TK envelopes and the
  vault list carry no freshness; they are kept as last served and authenticated on use as online (AK
  commitments, TK epochs against the vault log, roles in the vault log). The copy is written after every sync and
  at the lock; where the session did not sync a vault, the stored copy fills in once per session if it still
  matches the mark. A file beyond 16 MiB − 4 KiB is not kept (it is emptied: the app then needs the server for what it
  held). Until the next write the copy may trail the state (a crash, a failed write): offline the
  vaults it does not cover fail validation and are left out; it never runs ahead of the state.
- CS-19 (local session): an app opens a local session only at unlock and only when (a) the server cannot be
  reached at sign-in or when fetching the account log (`client.ErrUnavailable`), or (b) the served account log
  does not hold the persisted mark at its hash (FR-2 fork: FR-4 stops writes, the device's own branch stays
  readable, CS-13), or (c) it ends before the mark (FR-2 rollback; 28 RU-5), or (d) the first sync finds that the server
  lacks changes of the personal vault that this device knows (28 RU-6), or shows others in their place. A refused sign-in (a removed device), a damaged state
  and every other failure fail the unlock as before; so does a device without the CS-13 copy or the offline copy. The account is restored from
  the CS-13 copy (`ClientState.AccountCopy`; with the journal's saved state if the copy holds the journalled
  rotation, RB-4), the vaults from the offline copy by an engine over the persisted state that validates every
  object again against the same marks (LV, AL, VL, HD, FR-2; `devicelayer.Replay`). A copy that does not even
  yield the keyring and the personal vault fails the unlock with the cause of (a), (b) or (c); under (d) the online session stays.
  - Read-only: the replay answers only reads of the copy and refuses everything else (`ErrOffline`, code
    `unavailable`); the engine's state writes are dropped; the device record, the copy and the journal are not
    written; no maintenance step (05 RV-5, AL-5, SH-9, PN-4, AN-2) and no gossip runs; every vault is read-only.
    Device-local preferences (favourites, settings) stay writable. Attachments, older versions, links and
    everything else the copy does not hold need the server.
  - Status: the bindings report `localCopy: true`, with `state: "offline"` and problem `unavailable` for (a) and
    `state: "error"` and problem `integrity` or `withheld` for (b) to (d). A server that falls silent after it
    showed something else does not change that: the alert stays, and so does the SSH agent's lock (17 SA-19). An alert names the way out: compare and decide (03 FR-4, FR-5) or
    upload again (28 RU-5).
  - Return: every sync of a local session (also on a push ping or an agent poll) tries the server: a new session
    runs the unlock's checks (sign-in, account log, FR-2 against the persisted mark, journal) and a full sync, and
    replaces the local session only if both succeed. A server that comes back with an older or forked state is
    detected as at an online unlock (`sync.ErrRollback`, `sync.ErrFork`, `items.ErrRollback`) and the local view
    stays.
  - Other vaults: a secrets or shared vault of which the server shows another version, or lacks something this device
    knows, stays readable in an online session as a vault that contradicts its log does (04 HD-11): read-only, from what
    the device accepted, if the held logs still let the account use it. The fork of a contact's log (03 FR-12) stops the
    vault without that: the user decides about the contact.
  - No downgrade: an online session never switches to its local copy; a sync that fails for want of a server keeps
    the session and its validated in-memory state (CS-10). The local view is never older than the device's marks
    (the copy is checked against them) and never holds anything the device did not validate.
  - Limits: whoever controls the network or the server can force a local session at unlock (denial of service,
    as withholding always was): the user sees the device's last validated state, marked as such, and cannot write.
    A thief who can satisfy the key store's user presence (KS-2, KA-5) reads the offline copy without the server,
    so the server-side revocation of a removed device (05 RV-5) no longer protects what that device had synced;
    the removal plan's advice to change the secrets a lost device could read covers this (05 §6).

- CS-22 (size, OI-310): a state is only written if this client can read it again: its content decodes within the limits
  of 01 EN (16 MiB, lists of at most 65 536 elements) and the stored file is at most `MaxStateFile` = 16 MiB
  (`SealState`, checked on the encoding before the file is replaced). A state that does not fit loses the copies of
  CS-16, then the copy of CS-13; they are evidence for the resolution of a fork, not needed to detect one, and the next
  syncs write them again when there is room. If it still does not fit, the operation fails (`sync.ErrStateTooLarge`)
  and the stored state stays as it was.
  - So that one large object does not stop the rest, the transparency view (20 TL-3) and the accepted items of every
    vault other than the personal one must leave `StateReserve` = 2 MiB free, not counting the copies. A tree that does
    not fit stops only the scan (`tlog.ErrTooLarge`), a vault that does not fit only its own sync: its log and mark
    advance, its head is not accepted, the clients report it and go on. The gossip comparison and the handover skip
    the head of such a vault and a tree head beyond such a view (§5, §7).
  - Which vaults fit depends on the order in which they were first synced. An item takes about 55 bytes and 16 more per
    revision ever seen, so a state holds about 100 000 items with five revisions each; a client that needs more needs
    another storage of the head states (OI-310).

## 3. Protection

- CS-2: the state file and every local cache file (log entries, signed heads, item blobs, envelopes, the decrypted
  search index) are encrypted as `CAEAD(K_state, "client-state", {holder, file: text, counter: uint}, content)`.
  `file` names the file ("state", "log/<kind>/<id>", "blobs/<vault>", "index", "health" for the
  health-check cache of 10 HE-22, "favorites" for the desktop app's favourites of KS-8, "offline",
  "offline-00" … "offline-3f" and "offline-digest" for the apps' offline copy of CS-18, "emergency-setup" for an unfinished
  setup of 12 EA-7; these are written with counter 0); `counter` is the state's write counter at the time of writing. The own account log is not a separate file: its copy is part of the state (CS-13).
- CS-3: `K_state` is independent of AK, so the state survives AK rotations and is readable before the server is
  reachable. It is wrapped under `KEK_dev` only.
- CS-4: writes are atomic (write new file, sync, rename). `counter` increases by one per write of the state file. An
  operation that leaves the state as it is stored writes nothing; it still makes the check of CS-4a.
  A stored file is `{v: 1, counter: uint, sealed: bytes}` with `sealed` the CAEAD of CS-2: the counter travels in
  clear because it is part of the associated data; the decrypted state must carry the same `counter` and `holder`
  (`sync.SealState`, `sync.OpenState`).
- CS-4a (several processes, OI-324): processes that share a data directory (commands of the CLI, a running
  `symbolon ssh-agent`, services that each read a machine's secrets) must not take back each other's marks, pins and
  follow-ups. Two lines:
  1. **Lock.** A process holds an exclusive lock on the directory (an empty file `.lock-session` that is never
     deleted; the operating system drops the lock when the process ends, so none is left over after a crash) around
     every section that reads the state, changes it and writes it. It reads the state **after** it took the lock. The
     wait is bounded and ends with an error that names the reason. It does not hold the lock while it waits for the
     user or for another device (except for the question of 04 HD-12, during which another process would give the right to
     write back); after such a wait it checks whether the stored state is still the one it holds, and
     otherwise opens the device again or ends before it writes. A process that runs for long takes the lock for each
     sync and goes on from the stored state.
  2. **Check before every write** (`sync.Guarded`). The client state and a machine's state are replaced only if the
     file still holds exactly what this holder read or wrote last (by hash, under a second short lock `.lock-write`);
     otherwise nothing is written and the operation fails (`sync.ErrStateChanged`). The content of an own write that
     reported an error counts as own: it may have replaced the file before the directory was synced. This line also
     holds for an app or library that takes no lock.
  The device record is written only while the client state is unchanged in this sense. The files of CS-11 are read,
  changed and written under a lock of their own; settings with another counter than the one read are not replaced.
- CS-24 (view while the server is asked): an app answers what only reads single items (the list, an item, revealing, copying,
  opening a URL, a one-time code, autofill) also while an operation waits for the server, from what the open session held when
  the operation began. A lock ends this view at once.

  Early view: an app may show the items right after the key store released the platform secret, before it asked the
  server: it opens a local session (CS-19: the same checks against the same marks, the same files, nothing written) and runs the
  sign-in and the first sync afterwards. While these run, only what reads single items answers from that session (the list, an
  item, revealing, copying, opening a URL, a one-time code, autofill); whatever writes, asks the server, signs or reports on the
  account waits for the end of the first sync. The status is `syncing`, not that of a local session.
  - End: the app is then where an unlock without the early view ends: on the synced session, on a local session with its
    reason (CS-19), or locked with the reason (a refused sign-in). The early view is dropped with its keys. A lock (KS-5a)
    drops it at once and breaks the first sync off.
  - Not for a device whose setup, client state or copies are incomplete: it waits for the server as before. An SSH sign
    request that unlocks the app (09 SA-19) waits for the first sync as well.
  - Blobs: in the first sync of a session the app takes the blobs that its stored copy holds from there and asks the server only
    for the others; the engine checks them like served ones, and a blob's hash names it. After that sync it asks the server
    for everything that the session does not hold. A server that lost blobs which this device has is therefore not noticed at
    an unlock, only by what asks for them (older versions, a device without them, 28 RU-6 for lost heads).
  - Limits: a removed device, and the state before a change on another device, stay readable until the server answers. CS-19
    gives the same to anyone who keeps the device off the network.

- CS-23 (missing files, OI-324): a device stores its first client state before its device record, so a record without
  a state means that the state was lost. A client does not go on with an empty state, which would accept any older
  state of the server; it reports the missing file and writes nothing, so that a restored file counts as before. Only
  on the user's explicit request does it start a new state from what the server serves; the device is unconfirmed
  then (UC-2), and a head confirmation brings the marks and pins of another device (§5). A missing platform secret of
  a device or machine is reported as well and never replaced; one is created only during setup. A setup does not take
  over a state that an abandoned one left. A machine cannot tell a lost engine state from a first start, since its
  seed (21 KE-2) carries none; it checks every fetched log and head against the marks of its own state
  (MachineState `logs`, `heads`) instead. A rotation journal that is still there does not make the device confirmed
  again: it completes the uploads, but no write into a vault.
- CS-10: a client advances its persisted state only by complete operations: a sync that fails at any point (a
  rejected entry, head, blob, gossip or handover position) leaves the persisted high-water marks, heads and pins as
  they were. In-memory copies may hold validated entries beyond them; those are lower bounds as well. A fresh
  in-memory copy (after a restart) first validates a served log in a scratch copy against the persisted mark, so
  that a rollback or fork presented after a restart cannot replace the copy. The one exception are follow-ups (05
  SH-9): an operation adds them to the persisted state before it uploads the entries they follow (one extra write),
  so that they survive a failure of the rest of the operation. A second exception are transparency alarms (20 TL-7):
  the alarm is written although the operation that found it fails. A third exception are heads that violate a barrier (04
  HD-11, OI-308): the vault log's mark and copy are kept although the sync of the vault fails, so that a restart does not
  forget the barrier. If the same operation dropped own entries of that log before (03 FR-9), the drop is kept with it, and
  so is the removal of the vault's head state (FR-10).
- CS-5: a local attacker who replaces the state file by an older copy is outside the threat model (compromised
  endpoint). Platforms with a rollback-resistant counter (TPM NV index, Android rollback-resistant keys) MAY bind
  `counter` to it.
- CS-6: the decrypted index is never written in clear; search runs on the decrypted index in memory.

## 4. Confirmation status (formal finding F1)

- UC-1: `status = "confirmed"` for the genesis device and for devices that joined by pairing (their head is
  authenticated by `mac_c`, PR-2). Devices that joined through a PRF passkey, a security key or a recovery code start
  `"unconfirmed"`.
- UC-2: an unconfirmed device MAY read and decrypt. It MUST NOT create or modify items or heads, grants, keyring or
  other wraps, envelopes, or account-log entries other than its own `add-authority` (AL-12), and MUST NOT register
  passkeys or create share links. Attempts fail with `logs.ErrUnconfirmed`. The UI shows "unconfirmed device".
  The core enforces it, not only the frontends (review note H1, 2026-12-21): `account.Device` for account-log entries
  and wraps, and the sync engine for every vault, org and head write (`core/sync` `writerOf`: a device that is
  unconfirmed, or whose account log forked (03 FR-4, `logs.ErrFork`), gets no signing identity for a write;
  `WriteHead` and `AppendVault` check the engine's own device, and a replica that is not a device, a machine or a
  verifier, writes neither). Frontends still check first, so that they do not offer the write.
- UC-3: the device becomes confirmed through head confirmation by a device the user holds (05 §3.1, CF-1…CF-4) or,
  if no other device of the account is active, through explicit user confirmation of the full authority history
  (CF-5). The way it was confirmed is recorded (`joined` stays; a CF-5 confirmation is shown in the device list).
- UC-4: in the recovery flow the rotation that removes the used code happens only after confirmation (05 §4 step 9).

## 5. Handover (pairing and confirmation)

```
Handover = { logs: { account: LogRef, orgs: [ { id, hwm } ], vaults: [ { id, hwm } ] },
             heads: [ { vault, seq, hash } ], peers: [ Pin ], orgs: [ … ], machines: [ … ], min_version: uint,
             ?tlog: { generation: uint, head: { size: uint, root: hash },
                      witnesses: [ { name: text, keys: [ vkey ] } ], threshold: uint, ?pq_min: uint },   # 20 TL-6a, CL-4
             ?rp_id: text }                                    # HO-5, stored form as in §2
```

Sent inside the SC payload of the pairing envelope (op `ak` with `pairing`) and of the confirmation envelope (op
`confirm`); authenticated by the sender's signature and by `mac_c` / `mac_r`.

- HO-1: per log and per vault head the receiver takes the higher position and validates up to it; if the server does
  not serve it, that is a rollback (`ErrRollback`). The same seq with different hashes is a fork alarm (FR-2).
  Accepting a head opens its blobs, so before it validates the heads of a vault the receiver loads the vault's keys
  (keyring wraps and the envelopes the vault log references, 05 SH-6) unless every epoch of the synced log already
  has one (OI-41: a device paired after the account joined or created shared or secrets vaults). A vault log that
  the server refuses to serve to the account (forbidden or not found: the account was removed from the vault, 05 §9)
  is not compared: the receiver cannot read the vault, so there is no state to roll back; the handed-over position
  becomes its high-water mark if higher (a floor for a later sync, FR-1; the same seq with another hash is a fork),
  and the vault's head is not compared. If the server still serves the log and the log, validated up to the handed-over
  position, names the account no principal, a receiver without the vault's keys does not compare the head either (a
  grant that lost the race for its position leaves such a membership). The head of an org vault whose org policy requires an IdP login that the receiver does not hold
  (24 IP-17: a paired device has none yet) is not compared either: the receiver loads none of its keys and accepts
  none of its heads (fail closed), its vault log is still validated up to the handed-over position (the log needs no
  login, IP-18), and the heads follow at the first sync after its own login. A handed-over vault is used with the
  giver's acceptance of its owner: the pins (HO-2) and org pins are merged first (05 SH-11). Pairing does not fail on a
  vault whose owner is not accepted (it is left out, as in the gossip comparison, XC-2). A vault that waits (XC-2)
  does not stop the merge: its handed-over log position becomes the high-water mark, and its head is compared with the
  next gossip. Org logs are compared in the same way, after the org pins are merged
  (HO-3): a handed-over position is fetched and validated; for an org without a pin, a log the server refuses to serve
  and a log that waits for an anchor (03 AN-1) it becomes the high-water mark. The position of an org whose pin
  conflicts (HO-3) names another log and is ignored.
- HO-2: pins are merged by account id: `verified` wins over `tofu`, `tofu` over `seen` (PN-1); the earlier `since` (and the earlier `verified`)
  is kept; `seen` is the higher position (the same seq with different hashes is a fork alarm). Two different genesis
  kids for the same account id are not resolved automatically: the own pin stays and the account is reported as key
  change (PN-3): the CLI names it when the pairing or confirmation ends, the apps keep an alert until the user
  acknowledges it (CS-21).
- HO-3: `min_version` = max of both. Machine fingerprints are merged by machine id; a conflicting kid is shown. Org
  pins are merged **before** the handed-over logs are reached (HO-1): the log of an org-owned vault validates only
  against the pin of its org (PN-4, VL-7), so a device paired into an account that owns an org vault would otherwise
  fail the pairing (found with AP 3.5, `TestHandoverOrgVault`). For the same reason a paired device merges the
  handover right after it loaded its identity and keyring, before it syncs any vault (05 §3 step 7,
  `devicelayer.MergeHandover`, OI-215). A device whose pairing broke off after its device record was written but
  before the merge holds no org pins; like a device that joined without a handover it pins the orgs its account
  recorded in the personal vault (`tofu`, 05 §4 step 9, OI-83) on its next run, so it is not left unusable.
- HO-4: no key material is part of the handover; AK travels in the `ak` envelope only, TKs come from the keyring and
  grants.
- HO-5 (RP ID): the giver puts its pinned RP ID into the handover (absent for the default); the receiver takes it as
  its own (`rp_id` of §2), also over the value it was started with: the giver is a confirmed device of the same account
  and the handover is authenticated by its signature and `mac_c` / `mac_r`, so a server cannot change it (02 RI-3).
  A handover without it sets the default.

## 6. Machines and the secrets cache

```
MachineState = { v: 1, holder: id (machine id), server: text, trust: { account: AccountRef } | { org: OrgRef },
                 min_version: uint, logs: { accounts: [ { id, hwm } ], orgs: [ … ], vaults: [ … ] },
                 heads: [ { vault, seq, hash } ], cache: [ { vault: id, head: hash, fetched: uint, ttl: uint } ],
                 ?hint_key: bytes(32), counter: uint }
```

- MS-8: `hint_key` is the `K_hint` of an agent identity's last decision (23 AG-28); a decision with the same key writes
  nothing. A directory that takes no writes keeps none, and the agent's requests then have no hint.
- MS-1: `trust` is set once by `symbolon machine init --trust` (05 §10) and never changed by the server. Init pins
  the full `AccountRef` only after the admin approved the machine and the machine's first sign-in fetched the owner's
  account log; nothing is stored before.
- MS-5 (grants): the machine state keeps, per accepted vault, its local name, the vault id, the hash of the
  vault-log grant entry and the TK envelope (`grants`, an extension of MachineState); the envelope comes from the
  server (`GetMachineEnvelopes`) and is checked against the vault log when it is accepted and on every fetch. The
  machine's engine state has `joined: "machine"`.
- MS-2: the cache holds, per vault, the vault log, the accepted head chain, the blobs of the accepted head, the TK
  envelope(s) and the decrypted TKs, all under `K_state` (`wrap/state-key` with `KEK_machine`). Its index entry is
  `CAEAD(K_state, "secrets-cache", {machine, vault, fetched, ttl}, CBOR{head, files})`.
- MS-3: the machine always tries the server first. It uses the cache only if the server is unreachable **and**
  `now < fetched + ttl` by its own clock; `ttl` is configured locally (default 72 h, maximum 30 days). After expiry it
  fails closed (non-zero exit, no output).
- MS-4: the cache never moves a HWM backwards; a server response older than the cached state is a rollback. This holds
  for the owner's account log, the vault logs and the heads, also when the engine state is gone (CS-23).
- MS-6 (OI-324): the operations of several processes on one machine directory run one after the other (CS-4a), each on
  the state as it is stored. The sign-in happens before the lock, so an unreachable server does not queue them. In a
  directory that takes no lock file (a read-only mount) reads from the cache still work; nothing is written there.
- MS-7 (vault keys of later epochs): a grant carries the keys of the epochs up to its own, each later `rotate` an
  envelope with the key of the new one (03 VL-5). If an item needs a key the machine does not have, it fetches its
  envelopes (`GetMachineEnvelopes`) **once** in that read and takes those that pass the checks of MS-5: referenced by
  hash for this machine in a `grant` or `rotate` of the validated vault log, sealed by the admin who signed it,
  `tk_commit` (03 VL-6). The others are ignored. If the key is still missing, the read fails with
  `machine.ErrNoEnvelope`, without values and without the cache (the server was reachable, MS-3); the next read asks
  again. If the server becomes unreachable at this request, MS-3 applies. After a successful read the machine keeps the
  envelopes per vault in the file `envelopes-<vault id>`,
  `CAEAD(K_state, "client-state", {holder, file, counter: 0}, CBOR{v: 1, envelopes: [ { entry, envelope } ]})`, and
  checks them against the vault log on every read. The file is a copy of what the server holds: missing or damaged, it
  is fetched again. It is not part of MachineState, so that versions that do not know it keep reading the state. A
  machine that is no longer a principal of the validated vault log gets `machine.ErrRevoked`, never the cache.

## 7. Head cross-check between own devices (phase 1)

- XC-1: on every sync, at most once per hour, each confirmed device stores
  `CAEAD(AK_e, "state-gossip", {account, authority, epoch: e, counter}, CBOR{logs, heads, time})` with the server.
  `counter` increases per upload. A time the device recorded more than 600 s after its present clock (the clock ran
  ahead) counts as passed, here, in XC-4 and in 20 TL-3b, TL-9 and TL-10: one wrong clock reading must not suspend
  a check until the clock reaches it. The first sights of 15 BG-4 and 12 EA-14 are excepted: there a wrong clock may
  delay a release but never bring one forward. The stored record is `{authority: id, epoch: uint, counter: uint,
  sealed: bytes}`
  (the associated data travels in clear); `heads` are 07 head references `{vault, seq, hash}`. The server keeps
  the newest record per (account, registered authority) and replaces it on every upload (`PutGossip`; `GetGossip`
  lists them by authority id); it cannot read the records.
- XC-2: devices fetch the gossip of all active device authorities of the account, ignore counters they have already
  seen (§2 `gossip`) and compare: a higher HWM elsewhere means "fetch and validate up to it" (a log the server serves
  shorter is a rollback); the same position with a different hash is a fork alarm. This holds for the account log, org
  logs, vault logs and heads alike. Keys, orgs and vaults the server
  refuses to serve to the account are handled as in HO-1. A vault whose owner is not accepted on this device (05 SH-11)
  is not compared and leaves no mark; once its owner is accepted, the next gossip record compares it. A vault that waits,
  because its log or heads wait for an anchor (03 AN-1), because the envelope with its key has not arrived (05 SH-9) or
  because the log of another account that it references stops at that account's pin (03 FR-12, 02 PN-3),
  stops only its own comparison: the client goes on with the other vaults, shows the waiting one, and does not record the
  gossip as seen, so that the next check compares it again (`Engine.Uncompared`). Another entry at a reported position of
  the log that was read is a fork also while it waits.
- XC-3: gossip is a hint. It never makes a client accept state; it only triggers fetching and alarms. A removed
  authority cannot produce gossip under `AK_{e+1}`. Records that do not decode, that name an authority which is not
  an active device of the account (or the holder itself), that use another AK epoch than the reader's, whose counter
  was already seen, or that do not open are ignored. A reported head older than the reader's own is not compared:
  the reporting device detects the divergence when it sees the reader's gossip (it cannot extend its chain to the
  reader's head).
- XC-4: the device list shows, per active device, when its gossip was last seen; it warns if an active device has not
  been seen for 7 days (the server may be withholding it).
- XC-5 (phase 4, 20 TL-6): the payload carries the device's transparency view as `?tlog: {n, size, root}`; a reader
  compares it with its own view (20 TL-5a). Witnesses (20 §4) extend the check beyond the own devices; head gossip
  with contacts is OI-201. `n` is the tree generation; a head of another generation is not compared (20 CL-4).

## 8. Loss of state

| Situation | What survives | Limit |
|---|---|---|
| New device by pairing | handover: HWMs, heads, pins, min version, RP ID | none beyond the existing device's own knowledge |
| New device by passkey, security key or recovery code, another device available | after confirmation: handover from that device | none beyond the confirming device's knowledge; until confirmed: read-only (UC-2) |
| Full loss (no other device) | pins stored as items in the personal vault (PN-1); optional `largeBlob` head (CF-6); the transparency log verdict (05 CF-7); optional checkpoint item (CS-7, MAY, not implemented); the RP ID from the user and the recovery sheet (RI-3) | a removed authority colluding with the server can present a forked or older account state; the user must recognise the authority history (CF-5); pins can be lost by rollback but not forged |
| Existing device that missed a rotation before a removed secret leaked | its own stale HWM | same as full loss until it sees gossip or a newer head |

- CS-7 (MAY, after 1.0, OI-3): after each account rotation and at most daily, a confirmed device may write an item of
  type `state-checkpoint` with a `Handover` into the personal vault. A fresh client would use it as a lower bound for
  all logs other than the account log and the personal vault. No client writes or reads it yet; until it is
  specified in 04 §1.1 it is an unsupported item. The full-loss case does not depend on it: the transparency log
  (20 TL-10, 05 CF-7) shows a recovering device whether the account history it is served is the logged one, and the
  pins in the personal vault (PN-1) keep peer identities; a checkpoint would only add a lower bound for the vault and
  org logs (the backfill OI-80 lacks).
- CS-8: a client never deletes its state because the server says so; deleting local state is a user action on the
  device (sign out, remove device).

## 9. SSH agent files (09, phase 2)

- CS-11: a device that runs an SSH agent keeps two more files beside the state, both encrypted as in CS-2 with
  `file` = `"ssh-agent"` (the device's key settings, 09 SA-7) and `"ssh-log"` (the local signature log, 09 SA-20),
  each stored as `{v: 1, counter, sealed}` with its own write counter (CS-4) that the decrypted content repeats.
  They are never uploaded and are not part of a handover: which keys a device loads is that device's decision.
  A file that does not open (other holder, other name, other counter, tampered) stops the agent; a missing file is
  an empty one. The desktop app is a device of its own (§2.4): it keeps both files in its data directory under its
  own K_state and never reads the CLI's (09 SA-23); setting up a new device there removes leftover files.

## 10. Browser extension pairings (14, phase 2)

- CS-14: the desktop app keeps the pairings of browser extensions (14 BX-13) in one more file beside the state,
  encrypted as in CS-2 with `file` = `"browser-pairings"`, stored as `{v: 1, counter, sealed}` with its own write
  counter (CS-4) that the decrypted content repeats. It is never uploaded and not part of a handover: a pairing
  belongs to this installation of the app. A file that does not open stops the extension channel (every `hello` is
  answered `unpaired`, the app shows the problem); a missing file is an empty one; setting up a new device there
  removes a leftover file. A same-user attacker who restores an older copy of the file brings back a removed
  pairing (rollback of a local file, the compromised-endpoint limit of 00). The release log of the pairings (14
  BX-42) is a second file beside it, encrypted as in CS-2 with `file` = `"browser-releases"` and `counter` 0, at most
  2 MiB; it is also never uploaded, not part of a handover and removed when a new device is set up there.

## 11. Website icons (19, phase 3)

- CS-15: a device that uses website icons keeps the switch, the icon service's origin and the cached icons in the
  file `icons` beside the state (19 IC-11), sealed as in CS-2 with `file` = `"icons"` and counter 0 like the health
  file (10 HE-22), stored as `{v: 1, sealed}`. It is a cache: never uploaded, not part of a handover, discarded as a
  whole (icons off) when it does not open or validate; setting up a new device removes a leftover file. A same-user
  attacker who restores an older copy only brings back an older switch, origin or icons (the compromised-endpoint
  limit of 00).

## 12. Auto-Type (25, phase 4)

- CS-17: the desktop app keeps the Auto-Type switch and the device's sequences (25 TY-1…TY-3) in the file
  `autotype` beside the state, sealed as in CS-2 with `file` = `"autotype"` and counter 0 like the settings file,
  stored as the sealed bytes only. It is never uploaded and not part of a handover: whether and how a device types is
  that device's decision. A missing file means off and no sequences; a file that does not open, decode or validate
  stops the session from opening (it was not written by this device). A same-user attacker who restores an older
  copy brings back an older switch or older sequences (the compromised-endpoint limit of 00).

## 13. AI agents (23, phase 4)

- CS-20 (decided agent requests, OI-240): when a device stores a decision of an agent request (23 AG-11), the same
  state write records the request id with `until` = the request's `created` + 600 s, the last second of the
  holder's clock at which AG-9 would still accept the request. A listed request whose id is recorded with `until` ≥
  now is refused before anything else is checked (`sync.ErrAgentDecided`): the server cannot show a decided request
  again within its window, also not after a restart of the client. A write drops the entries whose `until` has
  passed (AG-9 refuses them as stale anyway) and keeps at most 256; when it would hold more, the entries that run
  out first are dropped, never the new one. A failed `PutAgentDecision` records nothing. The list lives in the
  state under `K_state` (CS-2), is not uploaded and not part of a handover: another device of the account may still
  show the request once, and the server keeps one decision per request.

## 14. Notification area of the apps (OI-75)

- CS-21: the desktop and Android apps keep, in the file `alerts` beside the device record, sealed as in CS-2 with
  `file` = `"alerts"` and counter 0 like the settings file, which changes of the account log (AL-11) the user
  acknowledged (a mark below which everything is acknowledged and the acknowledged positions above it, at most
  4096) and the access follow-ups the app performed (15 TG-6, BG-5) and the key conflicts of a handover (HO-2; both
  together at most 64, the oldest goes first) until the user acknowledges them. Everything else the notification area
  shows is derived from the validated state and the last sync (a transparency alarm, conflicts, stale witnesses,
  unseen devices, open requests, a pending vault rotation of 05 RV-7) and cannot be acknowledged away.
  A missing file starts at the entry after the one that added this device; a file that does not open, decode or
  validate is treated as missing, so it fails towards more alerts. Changes signed by this device alone are not
  shown. It is never uploaded and not part of a handover. A same-user attacker who restores an older copy only brings
  back acknowledged alerts (the compromised-endpoint limit of 00). The apps keep the breach-check cache in the file
  `health` (10 HE-22) like the CLI; a local session (CS-19) does not write it.
