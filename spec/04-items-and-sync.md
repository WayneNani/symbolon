# 04 Items, vault heads, sync

Draft 1. Implements review H1 (ordering against the vault log), LOW "Merkle" (flat hash), LOW "attachments" and the
per-revision item key. AP 2.6 adds the revision chain (`prev`, HI-1), attachment transfer and quota (§4, AT-6…AT-13),
the trash (§5, TR-1…TR-8) and the verifiable history with client-side diff (§6, HI-2…HI-8). AP 2.8 adds the
password change time `pw_changed` of login items (IT-14, used by the health check, spec/10). OI-77 (AP 2.2 follow-up)
stores item blobs by content (SY-6), so that a writer that loses the head race leaves no blocking revision behind.

## 1. Item revision

```
Header = {
  v:         1,
  vault:     id,
  item:      id,
  rev:       uint,                          # 0 for a new item, then +1 per revision
  prev:      hash | null,                   # blob_hash of revision rev − 1; null exactly for rev 0 (HI-1)
  epoch:     uint,                          # TK epoch that wraps IK
  ik_kid:    id,                            # fresh per revision
  vault_log: LogRef,                        # vault-log position the author wrote against (H1)
  author:    { account: id, ref: LogRef }   # author's account-log position (H1, author_account_seq)
}
Plain  = CBOR({ type: text, ?title: text, ?urls: [text], ?fields: [Field], ?notes: text, ?totp: map,
                ?passkey: map, ?tags: [text], ?attachments: [AttachmentRef], ?trashed: uint, ?pw_changed: uint,
                ?signin: [map], ?unchecked: true })
Blob   = {
  header:     Header,
  wrapped_ik: bytes,                        # Wrap(TK_epoch, "ik", {vault, item, rev, epoch, ik_kid}, IK)
  body:       bytes,                        # CAEAD.Seal(IK, "item", Header, pad(Plain))
  sig:        Signature                     # Sign(author identity, "item", {header, wrapped_ik: H(wrapped_ik), body: H(body)})
}
blob_hash = H(CBOR(Blob))
```

### 1.1 Item schema (OI-21, implemented in `core/items/plain.go`)

```
Plain         = { type: text, ?title: text, ?urls: [text], ?fields: [Field], ?notes: text, ?totp: TOTP,
                  ?passkey: Passkey, ?tags: [text], ?attachments: [AttachmentRef], ?ssh: SSHRules, ?agent: AgentRecord,
                  ?trashed: uint,                                 # Unix seconds when moved to the trash (§5)
                  ?pw_changed: uint,                              # Unix seconds of the last password change (IT-14)
                  ?signin: [SignIn],                              # ways to sign in outside the item (IT-16)
                  ?unchecked: true }                              # content that the author only took over (IT-18)
Field         = { kind: text, ?label: text, value: text }
SignIn        = { kind: "security-key" | "passkey" | "totp" | "push" | "phone" | "email" | "codes" | "other", ?where: text }
TOTP          = { secret: bytes, ?algorithm: "SHA1" | "SHA256" | "SHA512", ?digits: 6 | 7 | 8, ?period: uint,
                  ?issuer: text, ?account: text }                 # defaults SHA1, 6 digits, 30 s
Passkey       = { credential_id: bytes, rp_id: text, user_handle: bytes, ?user_name: text, private_key: bytes,
                  ?counter: uint, ?device_bound: true }           # device_bound: 29 PA-4
AttachmentRef = { id: id, name: text, media_type: text, length: uint, chunks: uint, hashes: [hash], key: bytes }  # §4
SSHRules      = { ?confirm: true, ?hosts: [ { key: bytes, ?ca: true } ], ?namespaces: [text] }  # 09 SA-6, never empty
AgentRecord   = { id: id, kid: bytes(32), ?expires: uint, secrets: [AgentSecret] }            # 23 §2.2
AgentSecret   = { handle: text, item: id, ?field: text, hosts: [text], ?plain: true, ?window: uint, ?allow: [AgentRule],
                  ?broker: AgentBroker, ?totp: true }             # 23 §2.2 (AgentRule, AgentBroker), AG-16, AG-17, AG-23
```

- IT-10 (encoding): strict deterministic CBOR (EN-1…EN-3). Optional keys are absent when empty: an empty text, list,
  zero number or `false` that is present is not canonical and is rejected. Every text value is valid UTF-8 in NFC
  (EN-4, checked by `core/text`); writers normalise user input before sealing.
- IT-11 (types): each type allows only the optional keys and field kinds below; anything else is a schema violation.
  `common` field kinds are `text`, `hidden`, `email`, `phone`, `date`.

| `type` | Allowed optional keys | Required | Field kinds |
|---|---|---|---|
| `login` | title, urls, fields, notes, totp, passkey, tags, attachments, trashed, pw_changed, signin | – | `username`, `password`, `pin`, common |
| `note` | title, fields, notes, tags, attachments, trashed | – | common |
| `totp` | title, urls, notes, tags, totp, trashed | totp | – |
| `card` | title, fields, notes, tags, attachments, trashed | – | `card-holder`, `card-number`, `card-expiry`, `card-cvv`, `pin`, common |
| `identity` | title, fields, notes, tags, attachments, trashed | – | `given-name`, `family-name`, `address`, `company`, `username`, common |
| `ssh-key` | title, fields, notes, tags, attachments, trashed, ssh | – | `ssh-private-key`, `ssh-public-key`, `passphrase`, common |
| `api-key` | title, urls, fields, notes, tags, attachments, trashed | – | `api-key`, `api-secret`, `username`, common |
| `file` | title, notes, tags, attachments, trashed | attachments | – |
| `agent` | title, notes, tags, trashed, agent | title, agent | – (no fields; 23 AG-4) |
| `tombstone` | none (IT-7) | – | – |

  Every type but `agent` and `tombstone` also allows `unchecked` (IT-18).

- IT-12 (limits, bytes or elements): `type` and field `kind` ≤ 255, `title` ≤ 1024, `urls` ≤ 64 of ≤ 2048 each,
  `fields` ≤ 256 (`label` ≤ 256, `value` ≤ 64 KiB), `notes` bounded by the plaintext limit (IT-2), `tags` ≤ 64 of
  ≤ 128, `attachments` ≤ 64 with unique ids; TOTP `secret` 1…128, `period` ≤ 300, `issuer`/`account` ≤ 256; passkey
  `credential_id` 1…1023, `rp_id` 1…253, `user_handle` 1…64, `user_name` ≤ 256, `private_key` 1…512 (the kinds of key: 29 PA-2);
  attachment `name`/`media_type` 1…255; `signin` ≤ 32, no two equal, `where` ≤ 128. URLs, list entries and `rp_id` are non-empty. `ssh` (09 SA-6): at least one
  rule; `hosts` ≤ 64, each `key` an SSH public key of a 09 SA-2 type; `namespaces` ≤ 16, each 1…64 bytes of
  `a-z A-Z 0-9 @ . _ -`. Key data, passphrase and public key field of an ssh-key item are checked only when the key
  is used (09 SA-3, SA-5), not by the schema. A client older than the `ssh` key shows such an item as unsupported
  (IT-13), so it never uses a key without its rules (09 SA-6a).
- IT-13 (readers): a plaintext that is not canonical or violates IT-10…IT-12 is shown as an unsupported item
  (`items.ErrUnknownFormat`); the revision itself stays valid for heads (HD-5 requires only IT-1…IT-6). A plaintext of
  an unknown `type` that passes the generic limits is "unsupported" (IT-9): nothing but its type is exposed. Field
  values (including URL-like ones) and `rp_id` never drive network requests (IT-8).
- IT-14 (password change time, AP 2.8): `pw_changed` is the writer's clock in Unix seconds (≥ 1) when the value of a
  `password` field of the item last changed: a writer sets it to its clock when it creates an item with a password
  field or changes the value of one (including adding or removing one), and carries the previous value over
  otherwise (moving to the trash, restoring, editing other fields). A copy to another vault (MV-1) carries the value over.
  Like `trashed` it is informational: readers use
  it only for the "old password" hint of the health check (10 HE-26) and never for validation (EN-5). It is inside
  the ciphertext, so the server does not learn when passwords change (G10). Items without it have an unknown age.
  `Diff` (HI-6) does not list it: it changes only together with a password field, which the diff shows.
- IT-15 (reserved tags): tags that begin with `symbolon:` mark the clients' own records (directory of vaults, vault
  names, orgs, groups, contacts, names of the own devices and keys, offboarding, favourites). Lists and exports hide such items, and clients read them as records. No
  input of a user sets such a tag: the CLI (`--tag`), the app and the import (11 IE-9) refuse it.
- IT-16 (ways to sign in): `signin` documents how the user signs in to the account beyond what the item holds: the kind of
  the way and `where`, the user's name for the place ("YubiKey A", "phone"). A TOTP secret or passkey in the item itself is
  not repeated there. It is display data and holds nothing that signs in: clients say so where the user types, never fill
  or send it, and never treat it as proof. What depends on a key is the set of items that name its place, there is no
  second list: clients offer the places in use where the user enters one, compare names without case, and find items by them. The server learns nothing of it (it is inside the ciphertext); the members
  of a shared vault read it like the rest of the item, and clients say so where the user types.
- IT-17 (favourites): the favourites of an account are one record of its personal vault with the tag `symbolon:favorites` and a text
  field per vault: the vault id as the label, the item ids in hex, sorted and separated by a space, as the value; at most 1000 items
  in 256 vaults. At a limit, ids in vaults that the account no longer has go first. A change adds or removes ids on the
  record of the accepted state, looked up again in every attempt (SY-3a), and writes nothing if it changes nothing. Of several
  records the one with the lowest item id counts. Ids of purged items go with the next change; other ids that the client cannot read
  stay and are not shown, ids in the trash stay as well. A record with this tag in any other vault is ignored. So every device of the
  account has the favourites, no other member of a shared vault sees them, and marking one needs no right in its vault. The server
  learns that one item of the personal vault changes often, and from its size class (IT-2) roughly how many favourites there are.
- IT-18 (checked content): the author of a revision is who wrote it, not always who wrote its content. `unchecked` in a
  revision says that its author took over title or values that another account wrote, or that were `unchecked` already,
  without checking them. So an account has checked a revision if it is its author and the mark is absent; the mark in a
  revision of another account says nothing. Only 23 AG-9 uses it.
  A check is that the user saves the item in the editor (app, `item edit`), changed or not, on the revision that the editor
  was opened with: that is a decision about this one item, whose values the user can reveal before (`item get --reveal`). If
  another revision came in between, it is none. Every other write on a revision that the account has not checked sets the
  mark: trash and restore (TR-1, TR-2), also the restore that a move makes on its own (MV-2), attachments, ways to sign in,
  and a password that the browser or autofill updates. Restoring an older version replaces all of the content, so only that
  version counts: one that the account had checked is not marked, any other is (HI-8). A move or copy (MV-1) of unchecked
  content is marked: there the user agrees to the readers and sees no value. The writer sets the mark in one place for all
  writes, so a new kind of write is no check unless it says so. A personal copy of a draft (05 RV-9) is a check under the same
  condition as saving it. The mark can be there without need, as when another member only moved the item to the trash; then the
  user saves the item once more. New items are the user's own content, also those of an import, and answers to a request link,
  which the user accepts one by one (18); exports do not carry the mark. A new vault key re-encrypts no item (HI-5).
  The mark is inside the ciphertext: the members of the vault can read it, the server cannot. `Diff` (HI-6) does not list it.
- Still missing (OI-21 remainder): the pin item type (PN-1) and `state-checkpoint` (07 CS-7, MAY, after 1.0, OI-3);
  until they are added they are unsupported items.

- IT-1: the whole item is one CAEAD ciphertext; fields have no separate encryption and cannot be swapped (paper BW05,
  LP02). The header is the AD, so a revision cannot be moved to another vault, item, revision or epoch (BW04, DL01).
- IT-2 (padding): `pad(x) = x ‖ 0x80 ‖ 0x00…` up to the next size class: 256 B, 1 KiB, 4 KiB, 16 KiB, then multiples
  of 16 KiB up to 1 MiB. Unpadding strips trailing zero bytes and requires exactly one `0x80` before them; anything else
  is `items.ErrIntegrity`. Plain larger than 1 MiB − 1 is rejected (attachments carry large data).
- IT-3 (author): the signature verifies under the identity of `author.account` current at `author.ref` (SR-2 applied
  to items, including AN-1), and that account holds `write` or `admin` in the vault-log state at `vault_log`.
- IT-4 (log binding): `vault_log` is a position in the client's validated copy of the vault log
  (`vault_log.hash` matches).
- IT-5 (IK): `IK` and `ik_kid` are fresh random values for every revision (IK-1). Re-using an `ik_kid` within a vault is
  rejected.
- IT-6 (epoch): `epoch` equals the current epoch of the vault-log state at `vault_log` (a pending rotation does not
  change it). Readers reject any other value (`items.ErrEpoch`). Together with HD-4 this means a revision under an old
  epoch cannot appear after a head that references the rotation.
- IT-7 (tombstone): final deletion (purge, TR-4) is a revision with `Plain.type = "tombstone"` and no other keys.
  After it the server drops the **older** revisions and the item's attachments (TR-5); the tombstone revision stays
  and stays in every head (LOW Merkle). A revision after a tombstone is valid at the format level (OI-25: decided as
  "allowed, never written": clients do not write one, a restore goes through the trash, §5).
- IT-8 (R13): only `urls` is ever used for network requests (icons, matching), only after a user action or through
  the icon service (19: only the host of a URL, never its path or another part); no other field triggers a request.
- IT-9: unknown `Plain.type` values are shown as "unsupported item" and never interpreted.
- HI-1 (revision chain, AP 2.6): `prev` is null exactly for `rev = 0` and otherwise the `blob_hash` of revision
  `rev − 1` of the same item. Writers take it from the triple of their accepted head (`VaultState.NextRevisionKey`);
  a header with `prev` null for `rev > 0` or set for `rev = 0` is `items.ErrIntegrity` (readers) or
  `items.ErrInvalid` (writers). The header is AD and signed, so every revision commits to its whole history: the
  server cannot swap an older revision for another validly signed revision with the same number (for example the
  loser of a race, SY-3), reorder revisions or present a revision of another item as history (§6).

### 1.2 Matching for autofill (AP 3.1, implemented in `core/autofill`)

Autofill offers a login only to the app or web page it belongs to. The matching is local, runs on the decrypted
index only (CS-6) and uses only `urls` (IT-8); no request leaves the device. Matching is exact, never fuzzy: a
credential that is offered to the wrong origin is a phishing loss, a credential that is not offered costs a tap.

- AF-1 (targets): a request names exactly one target. A **web target** is an origin `scheme://host[:port]` with
  scheme `https` or `http`, without user info, path, query or fragment; the host is an ASCII host name (labels of
  `a-z 0-9 -`, 1…63 bytes, at most 253 bytes in all, compared lowercase without a trailing dot) or an IPv4 address.
  An **app target** is a platform application id (Android package name) of 1…255 bytes of `A-Z a-z 0-9 _ .`
  without empty segments. Anything else is rejected (`autofill.ErrTarget`).
- AF-2 (who vouches for a web target): the platform layer passes a web target only when the requesting app is a
  browser the app trusts to report the page's origin. A browser is identified by its package name **and** the
  SHA-256 digest of its signing certificate; a package name alone is not enough, because an app can take the name of
  a browser that is not installed. Android: the allowlist ships with the app (`BrowserAllowlist.kt`, with its source
  URL and fetch date) and is a subset of the privileged-apps allowlist that Google publishes for Credential Manager
  (release signatures only); the caller's certificates come from the package manager
  (`GET_SIGNING_CERTIFICATES`). A single signer matches when one certificate of its proven rotation history is
  pinned, an app with several signers only when every signer is pinned. A listed package name with any other
  signature, or whose signing cannot be read, gets no target at all (neither the web target nor its app target).
  The Credential Manager provider takes the web origin only from `CallingAppInfo.getOrigin` with the same allowlist,
  after the same check. For every other app the platform layer passes the app target; a web domain that an ordinary
  app reports for its own views is ignored (it could claim any domain).
- AF-3 (web match): an item URL with scheme `https` or `http` matches a web target if its host equals the target's
  host and its port equals the target's port, both after AF-1 normalisation and with the scheme's default port
  (443, 80) written as absent. Scheme: a target `https` matches item URLs `https` and `http`; a target `http`
  matches only `http` (a credential saved for `https` is never offered to a cleartext page). An item URL without
  `://` is read as `https://` followed by the URL. Subdomains do not match (a list of public suffixes would be
  needed to do that safely); the user adds every host as a URL of its own.
- AF-4 (app match): an item URL `androidapp://<id>` (scheme compared case-insensitively, one trailing `/` ignored)
  matches the app target `<id>` exactly, case-sensitively. Web and app targets never match each other's URLs; there is
  no mapping between package names and domains.
- AF-5 (what matches): only live (not trashed), supported items of type `login` match; recognised URLs that do not
  parse never match.
- AF-6 (two steps): the lookup returns, per matching item, only its id, title and user name (the first `username`
  field). The secret (the first `password` field) is released only for one item the user picked, and only after the
  match of AF-3/AF-4 is checked again for the same target; an item that does not match is `not-found`.
- AF-7 (unlocked only): both steps need an unlocked app; a locked app answers `locked` and the platform layer asks
  the user to unlock first.
- AF-8 (saving, OI-89): a platform save request is resolved to a target exactly like a fill request (AF-2), from
  the request's own structure. Nothing is written without the user's confirmation in the app. A new login gets as its
  only URL the URL of the checked target (the web origin, or `androidapp://<id>`), which the core derives itself, so
  that it matches that target and nothing else (AF-3, AF-4). Replacing a password is allowed only for a login that
  matches the same target (checked again in the core like AF-6) and keeps every other field. The typed values stay in
  the app's memory behind a random token (at most 10 minutes, taken once); the platform's intent carries the token
  only.
- AF-9 (inline suggestions, OI-89): when the keyboard asks for inline suggestions, the entries of a
  fill response may also be shown there, each with exactly the text of its dropdown entry and nothing else: before
  the unlock the single unlock entry (AF-7), after it per match the title and the user name (AF-6). Every inline
  entry is behind the same pick as in the dropdown; the secret is released only after it. The presentation carries
  no slice hints, the part of it the keyboard can read (the platform draws the text in its own renderer and hands
  the keyboard only a surface). The keyboard's limits are kept: the i-th entry takes the i-th presentation spec (the
  last one for every further entry); if there are more matches than the request's maximum, or a spec that an entry
  would take does not support the inline UI version the app draws with, no entry is shown inline and the dropdown
  lists them all (the platform shows no dropdown once one entry is inline, so a shortened list would hide matches).
  Without an inline request the response is the dropdown only.

## 2. Vault head

```
Head = {
  v:         1,
  vault:     id,
  seq:       uint,                          # 0 for the first head, then +1
  prev:      hash | null,                   # head_hash of seq-1
  vault_log: LogRef,
  author:    { account: id, ref: LogRef },
  items:     hash                           # flat hash, below
}
SignedHead = { head: Head, sig: Signature }  # sig = Sign(author identity, "vault-head", Head)
head_hash  = H(LABEL("vault-head") ‖ CBOR(Head))
items      = H(LABEL("vault-items") ‖ CBOR([ [item, rev, blob_hash], … ]))   # one triple per item, sorted by item id
```

The list contains exactly one triple per item that ever existed in the vault (live or tombstone), with its latest
revision. An empty vault hashes `CBOR([])`.

- HD-1: the first head of a vault (`seq = 0`, `prev = null`) references the vault-log genesis or a later position.
- HD-2 (chain, H1): a client accepts a new head only through a chain of heads `h_{k+1} … h_n` that starts at its last
  accepted head `h_k` (`prev` = `head_hash(h_{i−1})`, `seq` + 1 each). A head that does not extend the client's last
  accepted head is a rollback (`sync.ErrRollback`) or a fork (`sync.ErrFork`).
- HD-3: each head's signature verifies under its author's identity at `author.ref` (SR-2, AN-1), and the author holds
  `write` or `admin` in the vault-log state at `head.vault_log`. A head signed by an identity that a later `rotate`
  superseded is anchored by a later head of the same account in the chain with `author.ref.seq` at or after the
  rotation, or (OI-26) by a later vault-log entry, after `head.vault_log`, signed by another principal and in the
  usable part of the vault log (AN-1 applies to that entry itself: one signed with a superseded identity counts only
  once its signer is anchored or its obligations were cleared), that either removes the author's write (the author
  holds `write` or `admin` before the entry and neither after it: a `revoke` or `set-role` of the author) or releases
  the author (`anchor {release}` naming it, AN-4); otherwise the chain is not accepted (`logs.ErrAnchorPending`).
  Entries that leave the author's rights unchanged do not anchor, also when the author had already given up `write`
  by its own entry (review 2026-12-21: otherwise any unrelated entry of another admin, an empty `anchor` or a grant to a
  third party, would let a removed authority of a self-demoted writer, with the server, place a head at a position
  before the demotion). An admin accepts such a head only by a decision about the author: a release, or a removal
  after granting `write` again. The admin's client lists such heads (seq, author) for a release only when the author
  holds neither `write` nor `admin` at the vault log's head (a writer anchors its heads itself, AN-2) or when the
  release names it anyway because of a waiting entry (AN-4), and builds the release on the last head it showed (05
  RV-2b, OI-297). It lists every head for which a new device would wait, also those it accepted itself before the
  author rotated, and says which these are: it checks the chain from the first head with its content, and that chain
  must be the one that continues its own accepted head (HD-2), so a head placed before that one later is never offered
  (OI-340). With HD-11 an entry that carries `head` anchors only heads up to the one it names.
- HD-4: `vault_log.seq` never decreases along the chain, and every `vault_log` is in the client's validated vault log.
- HD-5 (diff): the triples of `h_i` differ from those of `h_{i−1}` only by new items (`rev = 0`) and by revisions
  `rev + 1` of existing items; no triple disappears. Every new or changed triple refers to a blob whose header has the
  same `vault`, `item`, `rev`, `vault_log` and `author` as `h_i`, whose `prev` is the blob hash of the item's
  triple in `h_{i−1}` (HI-1; null for a new item), and that blob passes IT-1…IT-6.
- HD-5a (purged items, AP 2.6): when a client accepts several heads at once, the blob of a change may be missing
  only if the same chain later changes the same item again and the item's last revision in the chain is a tombstone
  that opens (IT-7, TR-5: the server dropped the older revisions of a purged item). The missing revision's triple
  comes from the head record (SY-5) and is authenticated by the flat hash of its signed head (HD-7); `rev + 1`
  (HD-5) and HI-1 of the following revision are still checked against it. Its own header checks (author, vault-log
  position, IT-1…IT-6, IT-5) are skipped: the revision was superseded and purged and is never shown. Any other
  missing blob is `sync.ErrMissing`.
- HD-6: per author account, `author.ref.seq` never decreases along the chain (SR-3).
- HD-7 (completeness, R14): the client holds a blob for every triple of the accepted head and recomputes `items`.
  A missing blob is a selective deletion (`sync.ErrMissing`). A client names every blob by the hash it computed when it
  received the bytes, so a blob with other content is a missing one. The signature of a revision is verified when its triple
  is accepted; opening it later (an unlock) checks the hash in the triple and everything else, not the signature again
  (`items.Reader.OpenAccepted`). An older version (HI-2) has no accepted triple: its signature is verified. Before it accepts
  further heads, a client that holds no blobs (after a restart) re-checks only the triples the new chain does not
  change; a changed triple is verified through the chain (HD-5, HD-5a), so a revision dropped by a purge (TR-5)
  does not stop it (`items.VaultState.CheckUnchanged`).
- HD-8 (empty heads): a head with the same triples as its predecessor is valid. It is used to move the vault-log
  position forward and for re-anchoring after an identity rotation (AN-2).
- HD-9 (G7, conditional): a writer that has not yet seen a `revoke` + `rotate` writes under the old epoch; HD-4 and
  IT-6 make readers reject such revisions once the head references the new state, but a writer that never sees the
  rotation (server withholds it) keeps writing under the old epoch. G7 is therefore conditional on writers having seen
  the rotation; own devices cross-check heads from phase 1 (07 §7).
- HD-10 (closing head after an entry without `head`): dropped (2026-12-24); every such entry names a head (03 VL-11).
  What stays of it: a head is judged at the log position it names (IT-3, HD-3), and a reader does not refuse a head only
  because it names an older position than a removal the reader knows. A writer that has not seen the removal yet writes
  exactly such heads (HD-9), other readers accept them, and the chain would split between honest clients. HD-11 settles
  which count.
- HD-11 (barriers, OI-308): a barrier is a vault-log entry at position `q` that carries
  `head` (03 §5.1), here `(s, K)`; `null` counts as `s = −1`. The barriers in the usable part of the log count, that is
  before the first entry that waits for an anchor (AN-1); while the log waits, no heads are accepted, as today. For every
  barrier:
  - (a) a head whose `vault_log.seq` is below `q` has a `seq` of at most `s`, whoever signed it and whenever;
  - (b) the head with `seq = s` has the hash `K`;
  - (c) a chain is accepted only if it reaches `s`.

  That heads for positions from `q` on have a `seq` above `s` follows from (b) and (c): such a head contains the barrier's
  hash and the barrier contains `K`. A client checks a new barrier against its last accepted head (`n`, position `p`)
  alone, also when no new heads came: `n < s`: the further chain must lead over the own head to `K`; `n = s`: the own head
  is `K`; `n > s` and `p < q`: contradiction; `n > s` and `p ≥ q`: it knew the barrier when it accepted the head. No new
  state is needed. Every barrier counts for every head, in the client as in the server (SY-10), not only the nearest one.
  - A violation of (a) or (b) is `sync.ErrFork`: the vault's heads stop, its log goes on, nothing is written, and the
    client shows the own head, the named head and the barrier's signer (`items.BarrierError`) and, as far as it knows
    them, the items whose accepted revision the named head cannot contain. It never drops accepted heads by itself. The
    apps keep such a vault readable from their copy (07 CS-18); the way out is a new vault (OI-335). As long as it stops, a
    client releases nothing from it by itself or to somebody else: no filling in browsers, apps and by auto-type, no
    passkeys, no SSH agent, no agent requests, no share links, and it does not send anything derived from its contents
    (breach check, icons). Reading and copying by the user stay. This holds for the whole vault, since the items in doubt
    are not always known. A client that may not use the vault (13 PO-4 to PO-6, 24 IP-17, 15 TG-5, no role) does not keep
    it readable: these rules go first.
  - A violation of (c) is `sync.ErrMissing`, and the accepted state stays readable. It is reported only for heads that
    were fetched after the log (SY-8).
  - In both cases the log's high-water mark and copy are kept (07 CS-10); otherwise the server could hide the barrier
    again after a restart.
  - (a) and (b) are checked for a head as soon as its signature and position are, before its blobs: a server cannot hide a
    contradiction behind a missing blob. Without a validated vault log no head is accepted.
  - A writer checks its accepted head against the barriers before it uploads anything: a contradiction is `sync.ErrFork`;
    if a barrier names a later head, the chain went on, which is `sync.ErrConflict` (sync, write again).

  What stays: a member that is not shown the barrier accepts what it accepts today (HD-9, G7); what an account signed
  before its removal was signed stays valid; a malicious admin can, together with the server, stop the vault (it can
  remove everybody anyway), but not silently. Model M20 (spec/formal).
- HD-12 (naming a head, OI-308; `core/sync/bind.go`): the signer of an entry of 03 VL-11 names the end of the
  chain the server serves at that moment, including heads that wait for an anchor; `null` for an empty chain. The own
  last accepted head is not enough: one waiting head of a third account would then block every removal. Naming a head
  does not anchor it (HD-3), except for the account that the entry releases or takes the right to write from; the removal
  of an account that gave up `write` itself anchors nothing (HD-3, OI-340).
  - Before it signs, the client checks the chain from its own accepted head (HD-2, HD-3 without the anchor, HD-4, HD-6,
    AN-2 for the own superseded identities) and that the end satisfies HD-11 for **all** barriers of the valid log,
    including those in a part that waits for an anchor; without that check an honest admin could sign a barrier no chain
    satisfies. The signer of a `resolve-fork` starts at B's first head, because its own head falls with the switch
    (FR-10). What the user agrees to before (03 FR-10) is computed from the same heads as the end that is named: the
    client fetches them again after step 2 of 05 RV-9 and asks again if that shows more than the last question did.
  - Blobs and keys are not needed. If only content fails (HD-5, HD-7, a missing key, `items.ErrIntegrity`), `revoke`,
    `rotate`, `set-role` and `resolve-fork` stay possible, with a hint; a release does not, since it says that the
    admin saw the heads.
  - If the chain itself does not validate, everybody who is served it stops at it. The admin cannot tell whether that is
    everybody: the server may show it to this device alone, and an entry that names its end then stops the vault for the
    members that hold the valid chain (HD-11). A removal therefore names the served end only after an explicit
    confirmation of the user, never by itself; a release does not. The question is part of the operation
    (`Config.ConfirmBroken`): it is asked after the accounts that lose the right to write have lost it in the mirror (05
    RV-9 step 3) and while the operation holds the engine, so that no follow-up gives the right back before the entries
    stand. The answer holds for exactly the end that was shown and for this operation; another end asks again. Without
    somebody to ask the operation fails.
  - Such an end is offered only if an honest server could have it; otherwise the error is what is wrong with the chain.
    Its number is that of the last record served (the numbers have no gap; a number far ahead would keep every later entry
    from naming a head, VL-11). It lies after the own accepted head, and the served records begin with that head: a
    shorter or another chain would cut off what this device accepted. VL-11 allows it: no earlier entry named a later
    head. A device that is refused this way names no end until the server serves its accepted head again; another admin's
    device that did not accept it is not bound by it. The end of such a chain is what
    the server states, and the server has it from the writer of the head: if it is not the hash of the stored bytes, every
    client stops at the barrier, as it did at the chain.
  - A client asks only in an operation that its user started, and says that the step is final and that the chain may be
    intact for other members. A sync or another follow-up in the background answers no. A lock of the app answers no. What
    a "no" leaves open (the `rotate` of a removal or of an own account rotation) stays shown, and the user can start it
    again, with a new question.
  - All entries of one operation name the same head unless the chain moved on in between.
  - While the vault log itself waits for an anchor, the client checks the heads against the whole valid log (without the
    anchors). The own `rotate` that anchors it (AN-2) and the entries of other admins are possible then, since naming
    accepts nothing; a release shows waiting entries and heads in one list.
  - An end that the client cannot know is never signed: not from a copy without the server (07 CS-18;
    `sync.HeadPage.Copy`), not when the served
    chain is shorter than the own accepted head or than a named head, not when the log moved on meanwhile.

## 3. Sync

- SY-1: `Sync(vault, since)` returns vault-log entries after the client's vault-log HWM, signed heads after its head
  HWM and the blobs referenced by new triples. The client fetches account logs of authors and signers as needed
  (SR-2). Transport is Connect; payloads are opaque bytes. The client asks for log entries and head records from its
  last validated position on (inclusive), so that a server that serves less than that is a rollback and a different
  object at that position a fork (FR-2, HD-2); it fetches the blobs of the new triples and, after a restart, of every
  triple of its accepted head (HD-7), each by its triple `(item, rev, blob_hash)` (SY-6). Implemented in `core/sync`
  (`Engine.SyncVault`).
- SY-2: server-sent events only announce "vault X has a new head". They carry no content.
- SY-3 (conflicts): the server accepts one write per head position (`prev` must be the current head); the losing client
  re-bases on the new head and writes `rev + 1` again; it loads the vault's keys again first, since the winner may have
  rotated the vault (05 §9). Both revisions stay in history. A client writes on the state of its last sync: the server
  refuses a head that does not follow it or that a later entry of the vault log rules out (SY-10), so a stale state costs
  one more round and nothing else. Blob and head go in one request, and the loser leaves nothing behind (SY-12); if they go
  alone, the blob comes first, so that no accepted head names a missing blob, and it stays at the server as a
  revision no head references: SY-6 keeps it from blocking the item. A client checks its own head by HD-3 before it
  uploads it, like any reader: it can learn from the logs that its account was removed before the server's mirror
  changes (`logs.ErrUnauthorised`), or that another own device replaced the identity before it holds the new one.
- SY-3a (changes the user has not seen): re-basing never replaces content that the writer did not see. A change of parts
  of an item is applied to the winner's revision if that revision changed none of these parts (or changed them to the
  same value); otherwise nothing is written and the user is told which parts another device changed, by name and
  without values. A write that replaces or deletes the whole content (restoring a revision, a tombstone, a new agent
  record in place of an old one) is made only on the revision the user saw. A change that depends only on the winner's
  content (moving to and out of the trash, attachments) re-bases as in SY-3. Losing a revision to the history (§6) is not
  enough: nobody looks there for a change they do not know was dropped.
- SY-4: the client processes the vault log before heads, and heads before blobs; it never shows content from a head it
  has not accepted.
- SY-5 (head records): the server cannot read heads, so it cannot tell which blobs a head references. A head is
  stored and served as `HeadRecord = {head: bytes, changes: [ [item, rev, blob_hash], … ]}`: `head` is the encoded
  `SignedHead`, `changes` the triples that are new or changed relative to the predecessor (for the first head: all
  triples). `changes` is not signed; a wrong list makes the client fetch other blobs or none, which fails HD-5 or the
  flat hash (HD-7). Records are at most 64 KiB (the server's head size limit); a writer with more changes splits them
  over several heads.
- SY-6 (blob addressing, OI-77): the server stores an item blob under `(vault, item, rev, blob_hash)`, where
  `blob_hash = H(blob)` is computed by the server from the uploaded bytes (SHA-256, the `blob_hash` of §1); it never
  trusts a hash a client names. It accepts one write per `(item, rev, blob_hash)` (the same bytes again are
  `ErrConflict`), requires a stored blob at `(item, rev − 1)` for `rev > 0` (any of them) and never changes or
  replaces a stored blob. One request may carry several blobs, which are stored all or none. A response to a fetch may
  end early (512 KiB); the client asks again for what it lacks, and what a response with nothing new leaves is missing. Several blobs may therefore share `(item, rev)`: the revision a head references and race
  losers (SY-3) or blobs of writers that never wrote their head. Readers fetch only by the full triple: the hash comes
  from a triple of an accepted or offered head (SY-1, HD-5, HD-7) or from `prev` of an accepted revision (HI-2), so a
  blob no head references is never fetched by an honest client. Unreferenced blobs stay until the item is purged
  (TR-5 deletes every blob of the item below the tombstone's revision); collecting them earlier is OI-79.
- SY-7 (alternatives rejected, OI-77): the server cannot tell a referenced blob from a race loser (heads are
  opaque, the change list of SY-5 is unsigned, and the server parses no content, konzept "dummer Server"). A rule
  that lets any writer replace an "unreferenced" blob at `(item, rev)` would let a malicious co-writer replace the
  blob an accepted head names, or one an honest writer is about to name (between its `PutBlobs` and its `PutHead`):
  readers would see a missing revision and the server would hold two histories under one address. Letting only the
  uploader replace its own blob does not help when the uploader never comes back (an abandoned upload blocks every
  other writer). Chaining onto the served orphan is impossible (HD-5 binds a new blob to the author and vault-log
  position of its head), and one request for blob and head (SY-12) does not stop a malicious co-writer, who can send the
  blob alone. Content addressing has no
  race window: nothing is overwritten, the address is the content, and occupying an address needs exactly those
  bytes. HI-1 is unchanged: the loser is a validly signed revision with the same `rev` and `prev` that no accepted
  revision names as `prev` (§7 T6). The client protocol (headers, heads, signatures, HD-*, HI-*) is unchanged; only
  the server's storage key and the fetch request (which now names the hash) changed.

- SY-8 (a log older than the object that names it): the logs are fetched before the heads (SY-4), and the log of
  another account or org once per operation, so another writer can extend a log and write an object that names the new
  position before the client fetches that object. A position beyond the client's copy is therefore no proof of a
  rollback yet. When a served head, revision, vault-log or org-log entry names one (HD-3, IT-4, SR-2, VL-7), the client
  fetches that log (vault, org, own or other account) once more and checks the same objects again; keys of vault epochs
  that came with it are loaded. A `grant` with an identity that the copy of the grantee's log does not hold (VL-3) is
  treated the same way: the grantee may have rotated since. Every log the objects name is then at least as new as they
  are, so an honest race ends here. If the position is still missing, the operation fails with `sync.ErrRollback` (a
  grant: `logs.ErrMalformed`) as before and accepts nothing. If the log cannot be fetched again, it accepts nothing
  either and fails with the error of that fetch: a lost connection proves no rollback, and a server that wants to stop
  a client can refuse every request anyway. The same holds when the client validates its own copy of a log again (the
  copy ends below the high-water mark) and cannot fetch the log of a signer: it reports that error, not a broken chain. The rule never delays FR-2: a log that ends below the client's copy or
  high-water mark fails on that fetch, the first or the repeated one. Per check a log is fetched again at most once, so
  a server cannot cause a loop. A client that prepares its own log entries on the served log (`AppendVault`, rotation,
  re-anchoring, release) does the same. If the own account's log that it fetched again holds a rotation, the checks of
  AN-2 run with it, the entry is signed with the identity in force after it, and an entry signed before is not uploaded
  (`ErrConflict`). An entry for a position that another one took meanwhile is `ErrConflict` as well. Fork resolution
  does not fetch again: a position beyond the copy stops it, and the user repeats the command. Implemented in
  `core/sync/recheck.go`; `logs.BeyondError` marks such a reference.
  With HD-11 the reverse case exists too: a log fetched again can hold a barrier whose head
  is newer than the heads fetched before. The client then fetches the heads once more before it reports that the chain is
  too short; if the log moved on in each of five rounds, the operation ends with `sync.ErrConflict` (try again), not with
  a warning. If that happens in the sync after the upload of an own head, the error is one of its own, not
  `sync.ErrConflict`: the head was not refused, and writing the change again would store it twice.
- SY-9 (a write counts once it is served): the server's acknowledgement of a write proves nothing. A client reports a
  change as done only after the server served it back:
  - Log entries (account, vault and org log): after the upload the client syncs the log; its validated copy must hold
    every uploaded entry, in the account log within the acknowledged part (05 RB-1). If an org or vault log waits for an
    anchor (AN-1) after the upload, and before a fork resolution moves the mark, the client reads the entries from the
    server: `logs.ErrAnchorPending` at the end of an upload means that the entries are stored and the log still waits.
  - Heads: the chain that the sync after the upload accepted must hold the own head. Later heads of other writers may
    follow it; another head at its position is not the own one.
  - Envelopes and wraps of the own account: the client fetches each one after storing it.
  The read may be part of the request that writes (SY-12).
  Otherwise the operation fails with `sync.ErrNotStored`, and the user is told that the change was NOT saved, for a
  removal also that the removed device or member may still have access. Follow-ups of an entry (envelopes, access mirror,
  SH-9) are sent only after the entry was served. If the entries of an account operation were served and a wrap, an
  envelope or the personal-vault entry after them was not, the change stands but is incomplete: `sync.ErrMissing`, and the
  journal (05 RB-4) completes it. TK envelopes for other accounts and machines cannot be checked: only their recipient can
  read them, who reports a missing one (`sync.ErrNoKey`). The rule covers the moment after the write; a server that
  withdraws the change later serves an older state (FR-2, HD-2). Implemented in `core/sync/stored.go`.
- SY-10 (both chains in one step, OI-308; implemented in the server): without the server's help honest clients would
  split: some accept a head that arrives while an admin appends a barrier, others refuse it. The server therefore checks
  two values that the client copies from the signed objects: the `head` of a vault-log entry and `vault_log.seq` of a
  head. It parses and verifies nothing, as before.
  - An entry with `head = (s, K)` is stored only if the stored chain ends exactly at `s` with the hash `K`; one with
    `null` only if the vault has no head.
  - A head with `seq = n` for position `p` is stored only if for every stored entry with `head = (s, K)` at `q`:
    `q > p` ⇒ `n ≤ s`; `n = s` ⇒ its hash is `K`; `q ≤ p` ⇒ `n > s`. A head
    without a position is refused. All such entries count, not only the two around `p`: on a server that lost heads `s`
    can fall along the log.
  - Both checks and the insert run in one transaction under one lock per vault, and read after they hold it.
  - A refusal is `ErrConflict`, an ordinary lost race: sync, build again, retry. A refused object was never part of the
    chain, and an acknowledged write is never lost.
  - Wrong values of a member help it nothing: clients check the signed ones. It can stop the vault that way, as it can
    today with bytes nobody can read.
  - There is no exception, also not after a restore (OI-336, owner 2026-12-23): the re-upload (28 RU-3) stops before the
    first entry whose head the server lost, and an admin goes on with `resolve-fork` (03 VL-10).
  - Implemented in `app.check_log_chain` and `app.check_head_chain` and `testing/harness/memserver`; both
    pass one table of decisions (`testing/harness/headcases`). Clients state the position with every head
    (`sync.HeadAppend.LogSeq`).
- SY-11 (one request per sync): a client may ask for the reads of a sync in one request, `SyncService.Read`, and run the
  sync on the answers. The reads and every check stay the same; only the way of the bytes changes.
  - Server: each query passes the checks of its own method (privilege, input rules, IdP gate, access, access records) as if
    it had been sent alone, and counts as one request against the limit per client address. All answers show one state of
    the database. A query that is refused or left out (size) has no response. Only the reads listed in `sync.proto`
    are allowed, at most 64.
  - Client: an answer stands for the same request (method and bytes) of one sync and for nothing else. All answers end
    with the sync, where a rule fetches something again (SY-8), and before any other request is sent than one for logs,
    heads, envelopes or blobs: it may change something, or its answer (gossip, tree head, a list) may be newer than a held
    log, which would then look like a rollback. What has no response is asked for alone; it never means "nothing new".
  - Heads can then be older than a vault log fetched alone: before a head that the log names counts as withheld
    (HD-11), the client fetches the heads once more.
  - The request names what the sync would name anyway: the own account and the vaults and orgs whose logs the client
    has read before, no other account. The server learns nothing new, and it can serve an old state as before, with the same detection
    (FR-2, HD-2, gossip). Implemented in `core/client/ahead.go`, `core/sync/ahead.go` and `server/internal/api/sync.go`.
- SY-12 (one request per change): a client may send the writes of a change in one request, `SyncService.Write`, with the
  reads that check them (SY-9). The steps of the change, their order and every check stay the same.
  - Server: the writes are done in order in one transaction, all of them or none; then the queries are answered as in SY-11.
    Each write passes the checks of its own method as if it had been sent alone and sees the ones before it. The first
    refusal ends the request with the error of its method. Only the writes listed in `sync.proto` are allowed, at most 64.
    A log entry or an authority that the server holds already, with the same bytes, is a repeated request and succeeds.
  - Client: an answer stands for the same write (method and bytes, without the random id of an envelope), once. After a lost
    race (`ErrConflict`) nothing was done, and the operation starts over as in SY-3. After any other refusal nothing was
    done either, and the client takes the steps one after the other: the one that is refused says why. Any other error
    leaves open whether the change was made, as with a single write; the follow-ups were saved before (05 SH-9).
  - One request holds the blobs and the head of a write; or the keyring wrap, the entries, the envelopes and the roles of a
    change of a vault or org; or the wraps, the entries and the envelopes of an account operation. What needs an answer
    first stays a request of its own, such as lowering a role before the end of the head chain is read (05 RV-9). A change with more
    writes than fit goes in several requests in order, and only each of them is done as a whole.
  - Trust: an answer that comes with the write proves as much as one that is fetched after it. The server could always
    answer with what it was just sent; that it goes on serving it is checked by every later sync (FR-2, HD-2).

### 3.1 Storage quota of item revisions (OI-315)

- IQ-1 (quota): every stored item revision counts against a **vault quota** (all revisions of the vault, referenced or
  not) and an **account quota** (all revisions the account wrote, in every vault), with the length of its blob plus
  1 KiB for the rows around it. A revision that would exceed either is refused: `ResourceExhausted` with the detail
  `StorageQuotaExceeded`, which names the vault's or the account's quota and tells both from a rate limit
  (`client.ErrStorageFull`); nothing is stored and nothing is deleted to make room. A repeated upload of stored bytes
  stays `ErrConflict` (SY-6) and is not counted. The database keeps the sums and checks them in the transaction that
  stores the revision, so concurrent writers cannot exceed a limit together. The defaults are 1 GiB per vault and 4 GiB
  per account (server configuration `SYMBOLON_ITEM_VAULT_QUOTA`, `SYMBOLON_ITEM_ACCOUNT_QUOTA`, in bytes), separate from
  the attachment quotas (AT-8).
- IQ-2 (a full vault stays cleanable): further revisions (`rev` > 0) of at most 8 KiB may use a reserve of 1/16 above
  each limit, so that the tombstone a purge needs (TR-4) still fits: it has the size of the smallest item, mostly its
  signature. New items may not. `PurgeItem` (TR-5) and the erasure of an account give the bytes of the
  deleted revisions back to the vault and to their authors. Data stored before the quota existed counts, and stays
  readable above a limit.
- IQ-3 (limits of the rule): the quota bounds what one vault and one account store, not the instance: the operator
  bounds the number of accounts (invites) and watches the disk. The quota of a shared vault is shared, so a member
  with `write` can use it up; an admin removes the member and purges the items. These are honest-server properties.

## 4. Attachments

```
chunk i (0-based, n chunks): CAEAD.Seal(K_att, "attachment-chunk",
                                        {vault, item, attachment, index: i, last: (i = n − 1)}, pad_att(data_i))
AttachmentRef.key = Wrap(IK, "att", {vault, item, attachment}, K_att)       # IK of the revision carrying the ref
```

- AT-1 (OI-23): chunks carry 1 MiB of data each; only the last chunk may carry less. Chunks are bound to vault, item
  and attachment id, **not** to an item revision. `K_att` is fresh per attachment (random 32 bytes, with a fresh
  random attachment id) and is wrapped under the IK of every revision that references the attachment (AT-K1).
- AT-2 (LOW attachments): for an attachment of `len` bytes, `n = ⌊len / 1 MiB⌋ + 1`. Chunks `0 … n−2` carry exactly
  1 MiB of data and are not padded. The last chunk carries the remaining `len mod 1 MiB` bytes (possibly zero) and is
  padded with the IT-2 format (`0x80`, then zeros) to the smallest power of two that is ≥ its data length + 1, at
  least 4 KiB and at most 1 MiB. Readers reject chunks whose padded size is not one of these classes.
- AT-3: the `AttachmentRef` inside the item plaintext carries attachment id, name, media type, exact length, chunk
  count, the list of chunk ciphertext hashes (`H(chunk)`) and `key`. The `last` flag, the length, the chunk count and
  the hash list in the authenticated plaintext prevent truncation, reordering and substitution of chunks; the AD
  prevents moving chunks to another item or attachment.
- AT-4 (carrying over, OI-23): a new revision that keeps an attachment copies its `AttachmentRef` unchanged except
  `key`, which the writer re-wraps: `Unwrap(IK_old, "att", …)`, then `Wrap(IK_new, "att", …)` with the same AD. The
  chunks are neither re-encrypted nor re-uploaded. Changed content is a new attachment with a new id and a new
  `K_att`; an attachment id is never reused for other content.
- AT-5 (G7): a carried-over attachment stays readable by anyone who held an IK of an earlier revision that referenced
  it (for example a member removed before a rotation). They already had access to exactly this content; attachments
  created after the rotation use fresh keys. A writer that must exclude former readers from a kept file re-adds it as
  a new attachment.

### 4.1 Transfer and storage (AP 2.6)

```
PutAttachmentChunk(vault, item, attachment, index, chunk)     # writers; index 0 creates the attachment
CommitAttachment(vault, attachment, chunks)                   # its uploader; afterwards it is immutable
GetAttachmentChunk(vault, attachment, index) -> chunk         # readers; committed attachments only; audited
```

- AT-6 (chunk RPCs): attachments travel as one unary request per chunk (Connect, request proofs as for every other
  call, 05 §17). There is no streaming RPC: a chunk is the unit the client authenticates (AT-3), each request stays
  below the request-body limit, an interrupted upload resumes at the next index, and the server needs no stream
  state. The writer uploads every chunk and commits **before** it uploads the revision that carries the
  `AttachmentRef` (AT-4: a carried-over attachment is not uploaded again).
- AT-6a (lost race, OI-77): an upload never blocks a later write the way an item blob did before SY-6: the
  attachment id is fresh per upload (AT-1) and an attachment belongs to no revision number. A writer that loses
  the head race after committing uploads the file again under a new id (CLI `item attach`); the earlier upload,
  which no revision references, stays committed until the item is purged and counts against the quota (AT-8,
  OI-79).
- AT-7 (server checks, honest-server properties): a chunk ciphertext has the length `2^k + 73` for `12 ≤ k ≤ 20`
  (the padded classes of AT-2 plus the CAEAD overhead; full chunks are `2^20 + 73`), so the server learns at most
  the padded total `(n − 1) · 1 MiB + class(last)`, never names, media types or exact lengths. Index `i > 0` needs
  index `i − 1`; one write per index; at most `MaxChunks` (4096) chunks; only the uploader adds chunks, only while
  the attachment is not committed. `CommitAttachment(n)` requires exactly the indexes `0 … n − 1`, all but the last
  of full size. Uncommitted attachments are deleted 24 hours after their creation (by the next upload or the
  hourly run of 05 AU-3). The item id is a hint for TR-5;
  the server cannot check it.
- AT-8 (quota): every stored chunk counts against a **vault quota** (all attachments of the vault) and an
  **account quota** (all chunks the account uploaded, in every vault), uncommitted chunks included. A chunk that
  would exceed either is refused like a revision in IQ-1 (`StorageQuotaExceeded`, `client.ErrStorageFull`). The defaults
  are 2 GiB per vault and 8 GiB per account (server configuration `SYMBOLON_ATTACHMENT_VAULT_QUOTA`, `SYMBOLON_ATTACHMENT_ACCOUNT_QUOTA`, in
  bytes). Clients additionally refuse attachments above their own limit before encrypting (CLI: 256 MiB by default).
- AT-9 (storage choice): chunks are stored in Postgres (`bytea`) rather than a blob directory: the
  same RLS + FORCE, role checks and audit trigger as item blobs, no file paths built from request data (no traversal,
  no symlink races, no file-descriptor exhaustion), deletion in the same transaction as the purge (TR-5), one backup
  path (the existing Postgres backup) and no second store to secure and monitor. The cost (database size, about
  1 MiB per row) is bounded by AT-8. An S3-compatible store (konzept 6.4) stays an option for larger instances.
- AT-10 (reader, R14 for files): a reader downloads chunk `i` only through the `AttachmentRef` of a revision it
  accepted and opens it with `Revision.OpenChunk` (hash from the authenticated ref, size limit before allocation,
  CAEAD with index and last flag, padding of the last chunk). A missing chunk is `sync.ErrMissing`, any other
  failure `items.ErrIntegrity`. Plaintext is written to a temporary file that becomes the requested file only after
  all `n` chunks verified (`Revision.OpenAttachment`); a truncated download never yields a shorter file.
- AT-11 (removal): a revision without the ref detaches an attachment. Its chunks stay (earlier revisions in the
  history still reference them, §6) until the item is purged (TR-5). Deleting chunks of attachments that only
  pruned history references is not implemented yet (OI-60).
- AT-12 (shared vaults, G7): a removed member loses server access to the chunks with its role (the audited fetch
  checks the role). Cryptographically AT-5 applies: carried-over attachments keep `K_att`.
- AT-13 (machines): machine sessions have no attachment RPCs (the secrets store reads fields only).

## 5. Trash (AP 2.6)

- TR-1 (move to trash): a revision `rev + 1` with the same plaintext plus `trashed` = the writer's clock in Unix
  seconds (≥ 1), attachments carried over (AT-4). The trash state is inside the ciphertext: the server cannot tell
  a trashed item from a live one (G10). Items in the trash are hidden from lists, search and autofill and shown only
  in the trash view; their content stays readable for restore.
- TR-2 (restore): a revision `rev + 1` without `trashed`, otherwise unchanged. An agent record is not restored, neither from the
  trash nor from an older version (HI-8): the server does not take its machine back (23 AG-5).
- TR-3 (retention): an item may be purged by its writers at any time and **should** be purged by any writer's
  client once `now ≥ trashed + 30 days`: by the apps after every successful sync, by the CLI in `trash purge` without arguments.
  - Only in vaults that this sync brought up to date and the device may write (TR-6): not on an unconfirmed or forked device, not on
    the local copy (07 CS-18), not in a vault that stopped (HD-11) or waits for a comparison (07 XC-2).
  - The tombstones of a vault go into one head per sync, at most 100; if nothing is due, the server is asked nothing. A lost race for
    the head is not repeated: the next sync does it. Items that changed since and types the client does not know (IT-9) stay.
  - Never an agent record: while the server accepts a machine, a record in the trash can be all that still shows it in the list of
    agents (23 AG-5). So only a person deletes it.
  - Clocks: a `trashed` in the future counts from the present, and a `trashed` before 2026-01-01, from a clock that was never set,
    makes nothing due; such an item is purged by hand. What remains: a writer whose clock was behind, or a purging device whose
    clock is ahead, shortens the 30 days by that much. An honest server prevents both, since it refuses requests whose time is
    more than a minute off (05 SV-6); with a server that does not, a wrong clock can cost the time to restore.
  - Retention is a client rule: the server sees no trash state and a malicious server can keep anything forever
    anyway (00 "Adversary" 1). A writer that lies about `trashed` can only do what it could do itself: purge the item.
- TR-4 (purge): the purging client writes a tombstone revision (IT-7) through a head, then calls
  `PurgeItem(vault, item, rev)` with the tombstone's revision number.
- TR-5 (server purge): `PurgeItem` requires `write` or `admin` in the vault and that `rev ≥ 1` is the item's newest
  stored revision. It deletes every revision of the item below `rev` and every attachment the uploads named the item
  for, with their chunks, in one transaction (audit rows for each deleted revision and attachment). The tombstone
  stays. The server cannot check that `rev` is a tombstone; a malicious writer could purge the history of a live
  item (see §7 T8).
- TR-6 (shared vaults): moving to the trash, restoring and purging are writes (IT-3): members with `read` cannot do
  them, a member removed from the vault cannot either (server role and IT-3 at the current vault-log position).
  Items a removed member trashed stay in the trash until a remaining writer restores or purges them. Purging
  removes server copies only: a removed member keeps what it decrypted before (00 "Revocation of past knowledge").
- TR-7: `item rm` moves to the trash (TR-1); `trash purge <item>` and `item rm --purge` purge (TR-4). The previous
  behaviour (tombstone right away) is `item rm --purge`.
- TR-8 (readers): a tombstone is shown in no list; a revision with `trashed` only in the trash view. A reader that
  accepts heads after a purge copes with the dropped revisions through HD-5a.

### 5.1 Moving and copying items to another vault

Implemented in `internal/devicelayer/transfer.go` as steps of at most 100 items each (MV-9). Whatever breaks off, the content
is live in the source or in the target, except for the gap that MV-2 names.

- MV-1 (copy): a copy is a new item of the target vault: a fresh item id, revision 0 and a fresh `IK` (IT-1). Its plaintext is
  that of the accepted source revision, `pw_changed` included (IT-14), except for the attachments (MV-5) and the mark of
  IT-18. The history is not copied.
- MV-2 (order): every step first syncs the target and the source. If the sync of the source fails and the error stops the vault
  (HD-11), MV-6 decides; any other error ends the step. Moving is copying, then moving the source to the trash (TR-1), never
  purging it. The source is trashed only if the state of the target that the server served **in this step** holds the copy, as a
  live item at the revision that was written or found; that its head is in the chain (SY-9) is not enough. A copy that is saved
  but not read back, or whose answer is missing, leaves the source as it is.
  After the source went to the trash the client syncs the target **once more**: meanwhile somebody can have put the copy in the
  trash, most of all by moving it back, and then the content would be in two trashes until TR-3 purges both. If the copy is not
  live there any more, or the sync fails, the client writes the source live again (TR-2), only on top of its own revision, and
  asks the user again or reports the failure. Of two such moves the one that gets to its source last sees what the other did;
  if both do, both items stay. The gap: if the app ends, is locked or loses the connection between the trash of the source
  and this check, nobody makes it. Both items can then be restored by hand for 30 days.
- MV-3 (only what was copied): the source is trashed only at the revision that was copied, by its blob hash, checked again in
  every attempt. If the accepted revision is a later live one, the source stays and the user is told where the newer one is. A
  source that is trashed or purged by then needs nothing.
- MV-4 (repeating): in every attempt, a live item of the accepted target state with the same plaintext, whether marked (IT-18)
  or not, counts as the copy, and no other is written. It counts for at most one source item of the step. An item with
  attachments never counts: the same names and sizes prove no equal content. Nothing is remembered: repeating a move resumes
  it. Of two equal items that are moved in different steps one can therefore take the copy of the other for its own; then one
  of them is left, the other is in the trash. Two devices that move an item to and fro take each other's item for the copy in
  the same way; MV-2 keeps one of them.
- MV-5 (attachments): each attachment becomes a new one (fresh id and `K_att`, AT-1) in a head of the item's own. The client
  verifies every chunk of the source, an empty last one included, holds a few chunks in memory and writes no plaintext to disk.
  The upload can take minutes: after it the client syncs both vaults again, completes a rotation it owes (05 RV-7), repeats every
  check of MV-3, MV-6 and MV-8 and only then takes the position and the key it seals with.
- MV-6 (who may): moving needs the right to write in both vaults, copying the right to read the source and to write the target.
  Items of an org vault whose policy forbids `export` go only to a vault of the same org (13 PO-6). Items of a stopped vault
  (HD-11) are only copied, from the accepted state, and only to a vault that no other account and no machine reads; if the user
  did not know that it is stopped, the client asks again. Checked in every attempt, right before sealing.
- MV-7 (what): records (IT-15), agent records (23 AG-5, AG-6), items that the client does not read (IT-9) and items in the trash
  are neither moved nor copied. A step that is given one of the first three writes nothing, and the client asks again.
- MV-8 (consent): before a move or copy the client names the accounts and the machines that read the target, including those
  that were removed while the key is still the old one (05 RV-7). For a move it also names who loses the items, whose vault the
  target is if not the user's, what has to be set up again, and that older revisions stay in the source's trash. Consent covers
  the readers that were shown: if the accepted log of the target names another one in any attempt, nothing is written and the
  client asks again. A `grant` names no head (03 VL-11), so the server does not refuse a head for a position before it: a grant
  that arrives within the request that writes the copy counts as one right after it. A server that withholds a grant can hide a
  reader until the log is served (as in G7). If others can let themselves into the target in an emergency, the client names them as
  well (15 BG-1); they are no readers, so a new one does not stop a step. The user's own trusted persons (12) get the whole
  account, whichever of its vaults holds the item; the client does not repeat that.
- MV-9 (requests): one head carries at most 100 copies or 100 trashed items of one vault. The sync of a step is one request
  (SY-11) whose answers are used for nothing later, and so is the last check of MV-2. A copy takes two requests and a move four,
  if nothing is new and the contents fit (SY-6, SY-12). The server can link the two writes of a move by time, number and size
  class, and conclude from a step that writes only to the source that the target held the same content already (G10).

## 6. History and diff (AP 2.6)

- HI-2 (history): the history of an item is the chain of revisions reached from its accepted revision through
  `prev` (HI-1). A client fetches the previous revisions one at a time by `(item, rev − 1, prev)` with
  `GetItemBlobs` (SY-6: the server may hold race losers under the same number) and accepts revision
  `r − 1` only if `H(blob) = prev` of revision `r`, the blob opens (IT-1…IT-6 at its own vault-log position, so the
  author's write right and the epoch are those of its time), it names the same vault and item and `rev − 1`, and its
  `vault_log.seq` is not above that of revision `r` (HD-4 along the item). The history ends at revision 0 and at a
  tombstone (IT-7): what a purge removed does not come back when a writer continues the item against IT-7, and HD-5a
  lets a client accept the revisions below a tombstone without seeing them. Implemented in `items.Reader.History`.
- HI-2a (named revisions only): a reader opens a blob only as the revision that an accepted head or a verified
  successor names: item, number and hash must match (`items.Reader.Open` takes the triple).
- HI-3 (depth): clients show and verify the newest `N = 10` previous revisions by default (`item history --depth`
  1…100). An honest server keeps every revision of an item until it is purged (TR-5), so it serves the whole
  window.
- HI-4 (withholding): a previous revision inside the window that the server does not serve is reported as withheld
  (`sync.ErrMissing`, the versions verified up to there are still shown). A blob with the wrong hash, another item,
  revision or vault, a failed signature or an author without write right at its position is `items.ErrIntegrity`
  or the authority's error; the history stops there. History is not shown for a tombstone (TR-5 dropped it).
- HI-5 (keys): a revision under an older epoch needs the TK of that epoch; a member that only holds later epochs sees
  it as unavailable (`sync.ErrNoKey`), not as withheld.
- HI-6 (diff): `items.Diff(a, b)` compares two plaintexts client-side: title, type, URLs, fields (matched by kind and
  label, in order), notes, TOTP, passkey, ways to sign in (IT-16), SSH agent rules (09 SA-6), agent record (23 AG-2), tags, attachments (by id)
  and the trash marker; only `pw_changed` (IT-14) and `unchecked` (IT-18) are left out. Every change names the path, the kind (added, removed, changed) and whether it is secret. Secret are: field kinds `hidden`, `password`,
  `pin`, `card-number`, `card-cvv`, `ssh-private-key`, `passphrase`, `api-key`, `api-secret` (`items.SecretKind`),
  notes, the TOTP configuration, the passkey, the SSH agent rules and the agent record. The last four are compared as
  a whole and never carry values: the agent record shows that an agent's rights changed, not which.
- HI-7 (masking): front ends show the values of secret changes only after an explicit reveal (CLI `--reveal`, UI
  reveal button with timeout); otherwise they show only that the value changed. Diffs never leave the client.
- HI-8 (restore from history): restoring an older version is a new revision `rev + 1` with the older plaintext
  (attachments carried over with AT-4 if their chunks still exist); history is never rewritten. The restored
  revision is signed by the restoring writer (IT-3 at the current vault-log position) and chained to the accepted
  revision through `prev` (HI-1), like any edit. The older revision must have been verified through the chain
  (HI-2) inside the window of HI-3 (CLI: the last 100); a withheld or substituted revision stops the restore before
  anything is written (HI-4). The attachment keys are unwrapped with the older revision's IK and re-wrapped under
  the new one (AT-4 from that revision, not from the accepted one); their chunks exist while the item lives (AT-11,
  TR-5), so they are carried over without a check. The restored plaintext is live (`trashed` removed, a restore out
  of the trash as well), `pw_changed` follows IT-14 against the accepted revision (a restored password that differs
  from the current one counts as a change now). A revision of an unsupported type (IT-9) is not restored.
- HI-9 (older attachments): an attachment of an older revision is downloaded through that verified revision: its
  `AttachmentRef` and IK (AT-10), so the reader needs the TK of that revision's epoch (HI-5). CLI: `item download
  --rev N`.

## 7. Threats against a malicious server (AP 2.6)

| # | Server attack | Detected or prevented by | Client reaction |
|---|---|---|---|
| T1 | Withholds chunks, a whole attachment or a previous revision | AT-10, HI-4 | `sync.ErrMissing`; download fails, no partial file; history "withheld" |
| T2 | Rolls back an attachment (serves chunks of an older attachment of the item) | AT-3 (hash list in the authenticated ref), AT-4 (new content → new id) | `items.ErrIntegrity` |
| T3 | Reorders chunks | per-chunk hash and index in the AD (AT-3) | `items.ErrIntegrity` |
| T4 | Truncates (drops the last chunks, or serves chunk `n − 2` as the last) | chunk count and length in the ref, `last` flag in the AD (AT-2, AT-3) | `items.ErrIntegrity` / `sync.ErrMissing` |
| T5 | Mixes chunks of different attachments, items or vaults | hash list; AD binds vault, item, attachment (AT-1) | `items.ErrIntegrity` |
| T6 | Swaps a previous revision for another validly signed revision with the same number (race loser, other item) or reorders the history | HI-1, HI-2 | `items.ErrIntegrity` |
| T7 | Rolls the item back to a previous revision as current | head chain (HD-2, HD-5, HD-7) | `sync.ErrRollback` / `items.ErrIntegrity` |
| T8 | Drops the history of a live item (also a malicious writer through `PurgeItem`) | HI-4 (inside the window) | "withheld"; availability only, the current revision is unaffected |
| T9 | Hides the trash state or restores a trashed item | `trashed` is in the authenticated plaintext; restore needs a signed revision | — (cannot) |
| T10 | Keeps purged data | — (00 "Adversary" 1; backups and copies) | stated limit; purge is an honest-server property |
| T11 | Learns names, types or exact sizes of files | names and lengths only in the ciphertext; padded chunk sizes (AT-2, AT-7) | — (learns padded totals and timing, G10) |
| T12 | Serves a forged diff | diffs are computed client-side from verified revisions (HI-6) | — |
| T13 | Serves another blob than the one requested by `(item, rev, blob_hash)`: a race loser, an older revision, a blob of another item | hash of the triple or of `prev` (HD-5, HD-7, HI-2) | `items.ErrIntegrity` / `sync.ErrMissing` |
| T14 | A malicious co-writer stores extra blobs under an item's revision numbers (garbage, or validly signed revisions that no head references) to freeze the item, to make readers take them or to rewrite its history | SY-6 (content addressing: a stored blob is never replaced, honest readers fetch by hash), HD-5, HI-1 | — (nothing is accepted; extra storage only, within the quota IQ-1; OI-79) |

## 8. Open points

- OI-5: account deletion (GDPR, work package 2.9); retention of history and tombstones is decided in §5 and §6.
- OI-60: deleting chunks of attachments that only pruned history references; history pruning beyond `N`.
- OI-61: restoring an older version (HI-8) and downloading attachments of older revisions (HI-9) in the desktop
  bindings and the UI (the CLI has `item restore --rev`, `item download --rev`).
- OI-62: `PurgeItem` is unchecked by the server (T8); no automatic retry after a failed purge.
- OI-79: unreferenced item blobs (SY-6; only where blob and head went alone, SY-12) and committed attachments that no
  revision references (a lost race after the upload, AT-6) stay until the item is purged; both count against a quota (IQ-1, AT-8).
  A copy that breaks off after its upload (MV-5) leaves them under the id of an item that never existed, which nobody purges.
