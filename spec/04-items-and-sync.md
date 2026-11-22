# 04 Items, vault heads, sync

Draft 1. Implements review H1 (ordering against the vault log), LOW "Merkle" (flat hash), LOW "attachments" and the
per-revision item key.

## 1. Item revision

```
Header = {
  v:         1,
  vault:     id,
  item:      id,
  rev:       uint,                          # 0 for a new item, then +1 per revision
  epoch:     uint,                          # TK epoch that wraps IK
  ik_kid:    id,                            # fresh per revision
  vault_log: LogRef,                        # vault-log position the author wrote against (H1)
  author:    { account: id, ref: LogRef }   # author's account-log position (H1, author_account_seq)
}
Plain  = CBOR({ type: text, ?title: text, ?urls: [text], ?fields: [Field], ?notes: text, ?totp: map,
                ?passkey: map, ?tags: [text], ?attachments: [AttachmentRef] })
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
                  ?passkey: Passkey, ?tags: [text], ?attachments: [AttachmentRef] }
Field         = { kind: text, ?label: text, value: text }
TOTP          = { secret: bytes, ?algorithm: "SHA1" | "SHA256" | "SHA512", ?digits: 6 | 7 | 8, ?period: uint,
                  ?issuer: text, ?account: text }                 # defaults SHA1, 6 digits, 30 s
Passkey       = { credential_id: bytes, rp_id: text, user_handle: bytes, ?user_name: text, private_key: bytes,
                  ?counter: uint }
AttachmentRef = { id: id, name: text, media_type: text, length: uint, chunks: uint, hashes: [hash], key: bytes }  # §4
```

- IT-10 (encoding): strict deterministic CBOR (EN-1…EN-3). Optional keys are absent when empty: an empty text, list,
  zero number or `false` that is present is not canonical and is rejected. Every text value is valid UTF-8 in NFC
  (EN-4, checked by `core/text`); writers normalise user input before sealing.
- IT-11 (types): each type allows only the optional keys and field kinds below; anything else is a schema violation.
  `common` field kinds are `text`, `hidden`, `email`, `phone`, `date`.

| `type` | Allowed optional keys | Required | Field kinds |
|---|---|---|---|
| `login` | title, urls, fields, notes, totp, passkey, tags, attachments | – | `username`, `password`, `pin`, common |
| `note` | title, fields, notes, tags, attachments | – | common |
| `totp` | title, urls, notes, tags, totp | totp | – |
| `card` | title, fields, notes, tags, attachments | – | `card-holder`, `card-number`, `card-expiry`, `card-cvv`, `pin`, common |
| `identity` | title, fields, notes, tags, attachments | – | `given-name`, `family-name`, `address`, `company`, `username`, common |
| `ssh-key` | title, fields, notes, tags, attachments | – | `ssh-private-key`, `ssh-public-key`, `passphrase`, common |
| `api-key` | title, urls, fields, notes, tags, attachments | – | `api-key`, `api-secret`, `username`, common |
| `file` | title, notes, tags, attachments | attachments | – |
| `tombstone` | none (IT-7) | – | – |

- IT-12 (limits, bytes or elements): `type` and field `kind` ≤ 255, `title` ≤ 1024, `urls` ≤ 64 of ≤ 2048 each,
  `fields` ≤ 256 (`label` ≤ 256, `value` ≤ 64 KiB), `notes` bounded by the plaintext limit (IT-2), `tags` ≤ 64 of
  ≤ 128, `attachments` ≤ 64 with unique ids; TOTP `secret` 1…128, `period` ≤ 300, `issuer`/`account` ≤ 256; passkey
  `credential_id` 1…1023, `rp_id` 1…253, `user_handle` 1…64, `user_name` ≤ 256, `private_key` 1…512;
  attachment `name`/`media_type` 1…255. URLs, list entries and `rp_id` are non-empty.
- IT-13 (readers): a plaintext that is not canonical or violates IT-10…IT-12 is shown as an unsupported item
  (`items.ErrUnknownFormat`); the revision itself stays valid for heads (HD-5 requires only IT-1…IT-6). A plaintext of
  an unknown `type` that passes the generic limits is "unsupported" (IT-9): nothing but its type is exposed. Field
  values (including URL-like ones) and `rp_id` never drive network requests (IT-8).
- Still missing (OI-21 remainder): the pin item type (PN-1) and `state-checkpoint` (CS-7); until they are added they
  are unsupported items.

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
- IT-7 (tombstone): deletion is a revision with `Plain.type = "tombstone"` and no other keys. Hard deletion lets the
  server drop **older** revisions after the retention period; the tombstone revision stays and stays in every head
  (LOW Merkle).
- IT-8 (R13): only `urls` is ever used for network requests (icons, matching), only after a user action or through
  the icon proxy (phase 3); no other field triggers a request.
- IT-9: unknown `Plain.type` values are shown as "unsupported item" and never interpreted.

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
  rotation, or (OI-26) by a later vault-log entry, after `head.vault_log` and signed by another principal, after which
  the author holds neither `write` nor `admin`; otherwise the chain is not accepted (`logs.ErrAnchorPending`).
- HD-4: `vault_log.seq` never decreases along the chain, and every `vault_log` is in the client's validated vault log.
- HD-5 (diff): the triples of `h_i` differ from those of `h_{i−1}` only by new items (`rev = 0`) and by revisions
  `rev + 1` of existing items; no triple disappears. Every new or changed triple refers to a blob whose header has the
  same `vault`, `item`, `rev`, `vault_log` and `author` as `h_i`, and that blob passes IT-1…IT-6.
- HD-6: per author account, `author.ref.seq` never decreases along the chain (SR-3).
- HD-7 (completeness, R14): the client holds a blob for every triple of the accepted head and recomputes `items`.
  A missing blob is a selective deletion (`sync.ErrMissing`); a mismatch is `sync.ErrIntegrity`.
- HD-8 (empty heads): a head with the same triples as its predecessor is valid. It is used to move the vault-log
  position forward and for re-anchoring after an identity rotation (AN-2).
- HD-9 (G7, conditional): a writer that has not yet seen a `revoke` + `rotate` writes under the old epoch; HD-4 and
  IT-6 make readers reject such revisions once the head references the new state, but a writer that never sees the
  rotation (server withholds it) keeps writing under the old epoch. G7 is therefore conditional on writers having seen
  the rotation; own devices cross-check heads from phase 1 (07 §7).

## 3. Sync

- SY-1: `Sync(vault, since)` returns vault-log entries after the client's vault-log HWM, signed heads after its head
  HWM and the blobs referenced by new triples. The client fetches account logs of authors and signers as needed
  (SR-2). Transport is Connect; payloads are opaque bytes. The client asks for log entries and head records from its
  last validated position on (inclusive), so that a server that serves less than that is a rollback and a different
  object at that position a fork (FR-2, HD-2); it fetches the blobs of the new triples and, after a restart, of every
  triple of its accepted head (HD-7). Implemented in `core/sync` (`Engine.SyncVault`).
- SY-2: server-sent events only announce "vault X has a new head". They carry no content.
- SY-3 (conflicts): the server accepts one write per head position (`prev` must be the current head); the losing client
  re-bases on the new head and writes `rev + 1` again. Both revisions stay in history.
- SY-4: the client processes the vault log before heads, and heads before blobs; it never shows content from a head it
  has not accepted.
- SY-5 (head records): the server cannot read heads, so it cannot tell which blobs a head references. A head is
  stored and served as `HeadRecord = {head: bytes, changes: [ [item, rev, blob_hash], … ]}`: `head` is the encoded
  `SignedHead`, `changes` the triples that are new or changed relative to the predecessor (for the first head: all
  triples). `changes` is not signed; a wrong list makes the client fetch other blobs or none, which fails HD-5 or the
  flat hash (HD-7). Records are at most 64 KiB (the server's head size limit); a writer with more changes splits them
  over several heads.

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

## 5. Open points

- OI-5: retention period for history and tombstones; account deletion (GDPR, work package in phase 2).
