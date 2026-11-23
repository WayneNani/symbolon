# 11 Import and export (phase 3, AP 3.7)

Draft 1. Moving data in from other password managers and out to them. Importers parse files written by other
programs, which an attacker can craft (a "shared" KeePass file, a downloaded export, a file planted next to the
real one): every parser here is attack surface of the client (konzept §1.1 rule 3, "Import | Parser für fremde
Formate | isolierter Prozess, Fuzzing | an, auf Klick"). Rules carry the prefix `IE-`.

Implementation: `core/importer` (parsers, stream, limits; strict package), `core/crypto` (KDBX, Bitwarden and PPK
cryptography: `kdf.go`, `argon2.go`, `legacy.go`, `ppk.go`), `internal/sandbox` (process hardening of the worker,
one file per platform), `cmd/symbolon` (`import`, `import-worker`, `export`).

## 1. Threat model (addition to 00)

| Adversary | Can | Cannot |
|---|---|---|
| Author of an import file | craft any bytes in the file: malformed structures, huge sizes and counts, zip and gzip bombs, deep nesting, XML entities, KDF parameters that cost hours or gigabytes, values outside the item schema, look-alike items | run code with the user's keys or data directory (IE-2…IE-5); reach the network from the parser (IE-3); make the client write anything that is not a valid item of the target vault (IE-8); spend more than the limits of IE-6, IE-7 without the user's consent |
| Compromised parser (a memory-safety bug is unlikely in Go, a logic bug or a panic is not) | produce any item stream within the stream limits | read the device keys, the client state or other files (IE-3, IE-4); open network connections (IE-3); exceed the stream limits (IE-5); write items the user did not see in the summary of a dry run |
| Malicious server | — | the import is local; it sees the same encrypted items and heads as for any other write (G10) |

Importing a file is an explicit user action. The file's content is the user's data: a crafted file can always
deliver crafted items (phishing URLs, wrong passwords); the defence is that such items are ordinary items, never
code, never configuration and never a reason to make a network request (04 IT-8).

## 2. Formats

| Format | `--format` | Read | Notes |
|---|---|---|---|
| KeePass KDBX 4.0, 4.1 | `kdbx` | yes | AES-256-CBC or ChaCha20; Argon2d, Argon2id or AES-KDF; gzip; inner stream ChaCha20 (or Salsa20); password and/or key file (XML key file 1.0 and 2.0, 32 raw bytes, 64 hex digits, any other file hashed); attachments; TOTP; KeeAgent |
| KeePass KDBX 3.1 | `kdbx` | yes | AES-256-CBC, AES-KDF, hashed block stream, inner stream Salsa20 (or ChaCha20) |
| 1Password `.1pux` | `1pux` | yes | unencrypted export (zip with `export.data`, files under `files/`) |
| Bitwarden JSON | `bitwarden` | yes | unencrypted, and password-protected (PBKDF2-SHA-256 or Argon2id, AES-256-CBC with HMAC-SHA-256). Account-restricted encrypted exports cannot be opened outside Bitwarden (IE-15) |
| CSV | `csv` | yes | header row required; columns mapped by name (IE-12) or by `--map` |
| FIDO CXF 1.0 | `cxf` | yes | the JSON document of the Credential Exchange Format, Proposed Standard 2025-08-14 with errata 2026-03-09 (`version: {major: 1, minor: 0}`); not the protocol CXP (still a working draft, OI-90) |
| PuTTY PPK 2 and 3 | `ppk` | yes | one ssh-key item; also inside KDBX attachments (KeeAgent) |
| Symbolon CXF | `export --format cxf` | write | IE-20 |
| Symbolon CSV | `export --format csv` | write | IE-21 |

Formats are detected by content before the extension (`auto`): KDBX by its signature, PPK by its first line, zip
(`PK\x03\x04`) as 1pux, JSON by its top-level keys (`accounts` and `version` → CXF, `items` or `encrypted` →
Bitwarden), anything else as CSV. Detection reads at most the first 4 KiB in the parent and decides only which
parser the worker runs; the worker checks the format again.

## 3. Worker process

- IE-1 (separate process): the parent (`symbolon import`) never parses the file. It opens the file read-only and
  starts `symbolon import-worker` (the same binary, `/proc/self/exe` where available) with an environment of exactly
  one variable (`SYMBOLON_IMPORT_WORKER=1`), the file as descriptor 3, an optional key file as descriptor 4, the
  request (IE-5) on stdin, the item stream on stdout and stderr cut to 4 KiB. No other descriptor is inherited
  (close-on-exec). The worker exits after one file.
- IE-2 (hardening before the first byte of the file is read; Linux): the parent starts the worker in a new user,
  network, mount and IPC namespace (`CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWIPC`, mapping only the user's
  own uid and gid). The worker then, in this order: mounts a private, empty, read-only tmpfs and `chroot`s into it,
  sets `PR_SET_NO_NEW_PRIVS`, drops every capability of its user namespace, restricts itself with Landlock (every
  filesystem access right the kernel's ABI knows, no rule, so no path can be opened; from ABI 4 also TCP bind and
  connect; from ABI 6 abstract Unix sockets and signals), sets `PR_SET_DUMPABLE` to 0 and the resource limits of
  IE-6. Any step that the kernel refuses is reported in the stream's first record (`isolation`) and shown to the
  user; the steps the worker can perform itself (no-new-privs, dumpable, rlimits) are mandatory and their failure
  stops the worker.
- IE-3 (what isolation means): with namespaces the worker has no network interface but a down loopback (no route
  to anything), cannot see the host's filesystem (empty root, no `/proc`, no device nodes) and cannot reach
  abstract Unix sockets of the host (they are per network namespace). Landlock is the second layer and the only
  filesystem barrier where unprivileged user namespaces are disabled (Debian/Ubuntu sysctls, hardened kernels,
  some containers). Without both (old kernels, non-Linux systems) the worker runs with rlimits, no-new-privs and a
  minimal environment only; the CLI says so before the import ("reduced isolation") and the rest of this section
  still holds. A seccomp filter is not used: Go's runtime needs a broad system-call set, a list would be brittle
  across Go versions, and the namespaces and Landlock already remove the resources that matter.
- IE-4 (no keys in the worker): the parent does not open the device, decrypt the client state or connect to the
  server before the worker has finished (except to resolve `--vault` and to find duplicates, after the stream is
  complete). The worker gets the import password (if any) and nothing else secret.
- IE-5 (request and stream): the request is strict CBOR `{v: 1, format, ?password, ?map, limits}`. The stream is a
  sequence of frames `len32be ‖ CBOR(record)`, every frame at most 2 MiB, every record strict CBOR (01 §12, unknown
  keys rejected). Records: `isolation` (first), `item` (an item plaintext candidate, IE-8, with its attachment data
  in the frames before it), `attachment` (≤ 1 MiB of data of the next item's attachment `n`), `skip` (title and
  reason code), `hint` (KeeAgent, IE-14), `need` (a password, or confirmation of a KDF above the default limits,
  IE-7), `error` (a typed code), `end` (counts). The parent enforces: total stream ≤ `limits.stream` (default 512
  MiB), ≤ 100 000 items, attachment data per item ≤ 64 attachments and per attachment ≤ 256 MiB (AT-8 client
  limit), records in the allowed order, exactly one `end` or `error` and nothing after it, exit status 0. A
  violation discards the whole import (nothing is written).

## 4. Limits

- IE-6 (process limits, set by the worker on itself from the request; the parent also kills it after a wall-clock
  timeout of twice the CPU limit): CPU time 120 s (600 s after a confirmed expensive KDF), address space 1 GiB plus
  the confirmed KDF memory, file size 0 (no file can be written), no core dumps, at most 64 open descriptors. A
  worker killed by a limit is reported as "stopped by a resource limit"; nothing is written.
- IE-7 (key derivation parameters from the file): the worker checks KDF parameters before deriving. Defaults that
  run without asking: Argon2 memory ≤ 256 MiB, iterations ≤ 64, parallelism ≤ 16; AES-KDF ≤ 60 000 000 rounds;
  PBKDF2 ≤ 2 000 000 iterations. Above that the worker answers `need` with the parameters (no secret) and the CLI
  asks the user ("This file asks for 1 GiB of memory and 40 iterations; continue?", `--yes` answers yes); the parent
  then runs a new worker with the confirmed values. Hard limits that no confirmation raises: Argon2 memory ≤ 2 GiB,
  iterations ≤ 1024, parallelism ≤ 64, salt 8…1024 bytes; AES-KDF ≤ 1 000 000 000 rounds; PBKDF2 ≤ 10 000 000;
  PPK Argon2 the same. Argon2 version must be 0x13 (and 0x10 for KDBX only, as KeePass allows it).
- IE-8 (input and structure limits, worker): input file ≤ 256 MiB (checked with `fstat`, read through a limited
  reader); key file ≤ 16 MiB; KDBX: header ≤ 1 MiB, header fields and variant-dictionary entries ≤ 256 each,
  decompressed XML ≤ 256 MiB (gzip read through a limited reader: a gzip bomb ends at the limit with an error),
  XML nesting ≤ 64, groups nested ≤ 32, attachments in the binary pool ≤ 10 000; Go's XML decoder expands no
  entities (no DTD processing: an entity reference other than the five predefined ones is an error, so "billion
  laughs" and external entities do not apply). JSON (Bitwarden, CXF, 1pux): nesting ≤ 64, checked by a scanner
  before decoding. 1pux: ≤ 10 000 zip entries, `export.data` ≤ 64 MiB, every file read through a limited reader at
  its declared size and at most 256 MiB, total uncompressed data read ≤ 512 MiB (a zip bomb stops there);
  compression method store or deflate only; entry names with `..`, absolute paths or backslashes are refused. CSV:
  ≤ 100 000 rows, ≤ 64 columns, quoted fields per RFC 4180.
- IE-9 (parent validation): every `item` record is decoded into an item plaintext and checked against the item
  schema and limits (04 IT-10…IT-12: `items.Plain.Check`) before anything is written; text is normalised to NFC by
  the worker and must be NFC on arrival (EN-4). An ssh-key item must load (09 SA-3, SA-5, within the SA-3 limits)
  and a passkey's private key must be a PKCS#8 P-256, P-384, P-521 or Ed25519 key. Attachment records are checked
  against the item (count, names, declared lengths). An invalid item is skipped with a reason; it never stops the
  import of the others. The worker only proposes; the parent decides.

## 5. Mapping

- IE-10 (items): an item of the source becomes one item of 04 §1.1 with the type that fits (login, note, card,
  identity, ssh-key, api-key, file, totp). Values that have no own key become fields: `text` (or `hidden` where the
  source marks them protected, concealed or hidden), `email`, `phone`, `date`. Source folders, groups, collections
  and vault names become one tag each (`/`-joined path, at most 128 bytes, else the last component, else none);
  source tags are kept. Items in a source's trash, recycle bin or archive and entry histories are not imported
  (skipped with the reason; the history of a KDBX entry is read only to keep the inner stream in step). A value
  that exceeds an item limit makes the item a skip, never a silently truncated item.
- IE-11 (TOTP): `otpauth://totp/` URIs (secret base32, `algorithm` SHA1/SHA256/SHA512, `digits` 6…8, `period`
  1…300, `issuer`, label), bare base32 secrets, KeePass 2.47+ `TimeOtp-*` fields (secret as UTF-8, hex, base32 or
  base64), KeeTrayTOTP and KeePassXC legacy `TOTP Seed`/`TOTP Settings`. `otpauth://hotp/` and Steam codes are
  kept as hidden fields and reported.
- IE-12 (CSV): column names are matched case-insensitively against fixed synonym lists (title: `title`, `name`;
  username: `username`, `user name`, `login`, `login_username`, `user`, `email`; password: `password`,
  `login_password`; url: `url`, `uri`, `website`, `login_uri`, `web site`; notes: `notes`, `note`, `extra`,
  `comments`; totp: `totp`, `otp`, `otpauth`, `login_totp`, `one-time password`; tags: `tags`, `folder`, `group`,
  `grouping`; type: `type`). `--map title=Name,url=Site` overrides. Other non-empty columns become text fields
  labelled with the column name. A row without title, username, password and URL is skipped.
- IE-13 (passkeys): a passkey (CXF `passkey`, Bitwarden `fido2Credentials`, the Symbolon CXF export) is imported
  only with its private key (PKCS#8, IE-9), its credential id, its user handle and its RP id unchanged (the RP id is
  never derived from a URL). A passkey without private key material (1Password, which does not export it, or a
  truncated record) is skipped with the reason "passkey without private key"; the rest of the item is imported.
  CXF passkeys with a non-zero counter are not exported by conforming exporters; an imported counter is kept.
- IE-14 (SSH keys): key text in OpenSSH or PEM format is kept as is (09 SA-4); a PuTTY PPK file (v2: SHA-1 key
  derivation and HMAC-SHA-1, v3: Argon2 and HMAC-SHA-256; AES-256-CBC or unencrypted; RSA, ECDSA, Ed25519) is
  verified (MAC first, then the private key against the public key) and converted to the unencrypted OpenSSH format;
  the item is the protection, `ssh-key export` adds a passphrase. A KDBX entry with KeeAgent settings
  (`KeeAgent.settings` attachment, UTF-8 or UTF-16) whose key is an attachment of the entry becomes an ssh-key item:
  the attachment is the key (PPK converted), the entry's password is the passphrase of an encrypted key, "use
  confirm constraint" becomes the item rule `confirm` (09 SA-6, rules only tighten). "Add at database open" and a
  lifetime constraint are device settings (09 SA-7) and are never taken from a file: they become hints in the
  summary (`symbolon ssh-key load <title>`). Keys in files outside the database (KeeAgent location "file") and
  destination constraints are reported, not imported. A key that does not load (SA-3) skips the item.
- IE-15 (Bitwarden): `encrypted: false` exports and password-protected exports (`passwordProtected: true`: the
  password is checked against `encKeyValidation_DO_NOT_EDIT` before `data` is decrypted; key = PBKDF2-SHA-256 or
  Argon2id over the password and salt (Argon2id salt = SHA-256 of the salt), stretched with HKDF-Expand to an
  encryption and a MAC key; EncString type 2 only: the MAC is checked before decryption). Account-restricted
  exports (encrypted with the account key) are refused with a message. Folders and collections become tags; item
  types login, secure note, card, identity and SSH key are mapped; `deletedDate` items are skipped.
- IE-16 (1Password): `export.data` of a `.1pux`: every account and vault, items in state `active` (archived and
  deleted ones are skipped); categories login, password, secure note, credit card, identity, API credential, SSH
  key, document (file), software licence, server, database, wireless router, email account and the others as notes
  with their fields; section fields mapped by value type (`concealed` → hidden, `totp` → TOTP, `sshKey` → key text,
  `email`, `phone`, `url` → URL of logins, `date` → date); document and file attachments from `files/`.
- IE-17 (KDBX): entries of every group except the recycle bin (`Meta/RecycleBinUUID`) and its subgroups; `Title`,
  `UserName`, `Password`, `URL`, `Notes`; other strings as fields (protected → hidden); tags; attachments from the
  binary pool (KDBX 4 inner header, KDBX 3.1 `Meta/Binaries`, gzip-compressed ones decompressed within IE-8);
  `otp` and the fields of IE-11 become the TOTP configuration; KeeAgent per IE-14. Twofish and unknown ciphers or
  KDFs are refused. The header HMAC (KDBX 4) or the stream start bytes (KDBX 3.1) are checked first: a wrong password
  or key file is reported as such before any further parsing; every HMAC block (KDBX 4) or block hash (KDBX 3.1) is
  checked before its content is used.
- IE-18 (CXF): `version.major` must be 1 (a newer minor version is read, unknown keys ignored as the format
  requires); every account and item; credential types `basic-auth`, `passkey`, `totp`, `note`, `credit-card`,
  `ssh-key` (PKCS#8 converted to OpenSSH), `api-key`, `wifi`, `address`, `person-name`, `identity-document`,
  `passport`, `drivers-license`, `custom-fields`, `generated-password` (as a hidden field); `file` credentials carry
  no content without CXP and are skipped; `item-reference` and unknown types are skipped with the reason; TOTP with
  an unknown algorithm is ignored (the format says so). Collections become tags.
- IE-19 (duplicates and summary): before writing, an imported item whose title, first username and first URL
  (compared after NFC, case-sensitive for the title) equal those of a live item in the target vault or of an
  earlier item of the same import is a duplicate and not written (`--allow-duplicates` writes it). The CLI prints
  counts per type, every skip and duplicate with the item's title and a reason, the hints and the isolation level;
  never a password, key, TOTP secret, note or field value. `--dry-run` stops after the summary and writes nothing.
  Items are written in batches of at most 100 per head (04 SY-5); items with attachments one by one after their
  attachments were uploaded (AT-6). An interrupted import leaves the batches written so far; running it again skips
  them as duplicates.

## 6. Export

- IE-20 (CXF export): `symbolon export --format cxf --out FILE [--vault V]` writes a CXF 1.0 JSON document:
  `exporterRpId` `symbolon.tools`, one account (id = account id, username = handle), one collection per vault, every
  live item (not in the trash, no tombstones, no directory records) with credentials: login → `basic-auth`
  (+ `totp`, `passkey` with the stored PKCS#8 key, counter 0 only), note → `note`, card → `credit-card`, identity →
  `person-name`/`address`/`custom-fields`, ssh-key → `ssh-key` (PKCS#8; an encrypted key is decrypted with the item's
  passphrase, a key that does not load is reported and left out), api-key → `api-key`, remaining fields →
  `custom-fields`. Attachments are not part of a CXF file (they travel with CXP) and are listed as omitted.
- IE-21 (CSV export): columns `vault,type,title,username,password,url,totp,notes,tags` (totp as `otpauth://` URI,
  several URLs and tags joined with a newline); items of other types put their fields into notes as `label: value`
  lines. Lossy by design (stated in the warning).
- IE-22 (plaintext): both formats are plaintext. The rules of 05 EX-4 apply: the CLI writes only after the user typed
  `plaintext` at a warning naming the format and that every secret is in clear; files are created with mode 0600 and
  never overwritten. The encrypted `symbolon-export` (EX-2, EX-3) stays the recommended backup.

## 7. Open points

- OI-90: CXP (the transfer protocol) is a working draft; CXF files are read and written directly. When CXP is
  stable: export and import through the platform credential exchange (iOS, Android), files included.
- OI-91: CXF is "Copyright FIDO Alliance, all rights reserved" with an IPR policy for members; implementing the
  published format is common practice (Apple, Google, Bitwarden, 1Password), but the licence position for an open
  source implementation is not written down by FIDO. Check before 1.0.
- OI-92: importer for the own `symbolon-export` (05 EX-2, OI-57) and for attachments in exports.
- OI-93: import dialog in the desktop app (UI contract `importFile`/`importPreview` in `ui/src/backend/types.ts`);
  the CLI is the only front end so far.
- OI-94: Windows and macOS worker isolation (AppContainer / `sandbox_init` or a restricted token); until then the
  worker runs with "reduced isolation" there.
