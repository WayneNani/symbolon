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
| FIDO CXF 1.0 | `cxf` | yes | the JSON document of the Credential Exchange Format, Proposed Standard 2025-08-14 with errata 2026-03-09 (`version: {major: 1, minor: 0}`); not the protocol CXP (still a working draft, OI-100) |
| PuTTY PPK 2 and 3 | `ppk` | yes | one ssh-key item; also inside KDBX attachments (KeeAgent) |
| Symbolon export | `symbolon` | yes | the own export of `symbolon account export`, version 2 (05 EX-2), plaintext JSON or the encrypted container (EX-3, asks for the export code); IE-23 |
| Symbolon CXF | `export --format cxf` | write | IE-20 |
| Symbolon CSV | `export --format csv` | write | IE-21 |

Formats are detected by content (`auto`): KDBX by its signature, PPK by its first line, zip (`PK\x03\x04`) as
1pux, the encrypted Symbolon export by its header frame (a length below 1 KiB followed by the CBOR header of EX-3,
whose `kind` is `symbolon-export`), a JSON object whose first key is `"format"` with the value `"symbolon-export"`
as the plaintext Symbolon export, a JSON object with the key `"exporterRpId"` in its first 4 KiB as CXF, any other
JSON object as Bitwarden, anything else as CSV. Detection reads at most the first 4 KiB in the parent and decides
only which parser the worker runs; the parser checks the format again.

## 3. Worker process

- IE-1 (separate process): the parent (`symbolon import`, or the desktop app: IE-24) never parses the file. It opens the file read-only (a
  regular file of at most 128 MiB), reads at most its first 4 KiB to detect the format (IE-2 table) and starts
  `symbolon import-worker` (the same binary, `os.Executable`) with an environment of exactly two variables
  (`SYMBOLON_IMPORT_WORKER=1`, `SYMBOLON_IMPORT_NS=0|1`), the file as descriptor 3, an optional key file as
  descriptor 4, the request (IE-5) on stdin and the item stream on stdout. Its stderr is discarded (it could echo
  parts of the file). No other descriptor is inherited (close-on-exec), the worker dies with the parent
  (`PR_SET_PDEATHSIG`; on macOS it checks for it every 10 ms) and it parses exactly one file. The command refuses to run without the environment marker.
- IE-2 (hardening before the first byte of the file is read; Linux, `internal/sandbox`): the parent starts the
  worker in new user, PID, network, mount and IPC namespaces (`CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET|CLONE_NEWNS|
  CLONE_NEWIPC`; the user's own uid and gid are mapped to 0 inside, so that the worker may mount and `chroot` there;
  the worker is process 1 of its PID namespace and cannot name another process). If the kernel refuses unprivileged
  user namespaces, the parent starts it without them. The worker then, in this order: makes its mounts private,
  mounts an empty read-only tmpfs (`size=4k,nr_inodes=2`) over `/tmp` and `chroot`s into it; empties its capability
  bounding set, sets the securebits `NOROOT`, `NO_SETUID_FIXUP` (locked) and `KEEP_CAPS_LOCKED` and drops every
  capability; sets `PR_SET_NO_NEW_PRIVS`; restricts itself with Landlock (every filesystem right the kernel's ABI
  knows and no rule, so no path can be opened; from ABI 4 TCP bind and connect; from ABI 6 abstract Unix sockets and
  signals; above ABI 6, where the kernel knows them, also pathname Unix sockets and UDP); installs a seccomp filter
  (amd64 and arm64; a hand-written BPF deny list, `SECCOMP_FILTER_FLAG_TSYNC`) that fails with `EPERM`: `socket`,
  `socketpair`, `connect`, `bind`, `listen`, `accept4`, `sendto`, `sendmsg`, `sendmmsg` (every address family),
  `io_uring_setup`/`_enter`/`_register` (io_uring opens and connects sockets without those calls), `ptrace`,
  `process_vm_readv`/`_writev`, `tkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_open`/`_send_signal`/
  `_getfd`, `execve`, `execveat`, `kill` and `tgkill` unless their first argument is the worker's own process ID
  (the Go runtime signals itself for preemption and crashes), and every call of another architecture or of the x32
  ABI; sets `PR_SET_DUMPABLE` to 0 and the resource limits of IE-6. Per-thread settings (no-new-privs, capabilities,
  Landlock, seccomp) are applied to every thread (`LANDLOCK_RESTRICT_SELF_TSYNC`, else `AllThreadsSyscall`;
  `SECCOMP_FILTER_FLAG_TSYNC`); where that is not possible (a binary built with cgo) they apply to the parsing
  thread, to which the parsing goroutine stays locked, and the level says so. The namespace, root, capability,
  Landlock and seccomp steps are best effort and reported in the stream's first record (`isolation`), which the CLI
  prints ("Parser isolation: …"); no-new-privs, not-dumpable and the resource limits are mandatory: if one fails,
  the worker stops.
- IE-2a (macOS, binaries with cgo: the desktop app and the CLI in its bundle): the worker confines its whole process
  with `sandbox_init` and a profile that denies everything (files, every socket, Mach services, new programs, information about and signals to other processes); if
  that fails, the worker stops. The limits of IE-6 apply except `RLIMIT_DATA`, which macOS refuses: the worker checks its
  memory every 10 ms and ends itself above the limit. Tested like IE-3, with the same probe without the sandbox.
- IE-3 (what isolation means): the level is full only if the worker is cut off from all three of
  - the filesystem: namespaces with the empty root, or Landlock (any ABI);
  - every socket (TCP, UDP, pathname and abstract Unix sockets such as the session bus `/run/user/$UID/bus` or the
    agent sockets, netlink): namespaces with the empty root (no interface but a down loopback, abstract sockets are
    per network namespace, no socket path), or the seccomp filter, or Landlock with UDP and pathname Unix sockets
    (above ABI 6, so abstract sockets are scoped as well);
  - the user's other processes (signals, ptrace, their memory): the PID namespace, or the seccomp filter, or
    Landlock from ABI 6 (signal scoping; Landlock restricts ptrace from ABI 1).

  Otherwise the level is "reduced (…; not isolated: …)", naming what stays reachable, and the CLI also prints a
  warning on stderr. So Landlock 4 alone (TCP only, for example Ubuntu 24.04 with AppArmor's userns restriction) is
  not full; with the seccomp filter it is. Namespaces whose mount or `chroot` failed count as no empty root.
  Landlock and the seccomp filter are the only barriers where unprivileged user namespaces are disabled (Debian/
  Ubuntu sysctls, AppArmor's userns restriction, hardened kernels, some containers). Without any of them (old
  kernels, other architectures, Windows (OI-104), a macOS binary built without cgo) the worker runs with
  resource limits and a minimal environment only. The seccomp filter is a deny list of the calls above, not an allow list: Go's runtime needs a
  broad system-call set that changes between Go versions; it needs none of the denied calls in the worker. Tested
  by starting a probe under the sandbox that tries to open and create files next to the data directory, to connect
  to a TCP and a Unix socket of the parent, to send UDP to the parent and to a public address, to open a netlink
  socket and to signal the parent; every level that reports full must refuse all of it, with and without
  namespaces and with Landlock capped at ABI 4 with and without seccomp, the last of which must report reduced
  (`internal/sandbox` `TestWorkerIsolation`; the BPF program in `TestSeccompFilter`; the warning in
  `cmd/symbolon` `TestPrintImportIsolation`).
- IE-4 (no keys in the worker): the parent does not open the device, decrypt the client state or connect to the
  server before the worker has finished; then it opens the device to resolve `--vault`, find duplicates and write.
  The worker gets the import password (if any) and nothing else secret.
- IE-5 (request and stream): the request is strict CBOR `{v: 1, format, ?password, ?use_password, ?key_file, ?map,
  kdf, cpu, memory, files}` (at most 1 MiB). The stream is a sequence of frames `len32be ‖ CBOR(record)`, every frame
  at most 2 MiB, every record strict CBOR (01 §12, unknown keys rejected). Records: `isolation` (first), `item` (the
  plaintext candidate, IE-9, with the names, media types and sizes of its attachments; a file item is encoded as a
  note with `file: true`, because its required attachment references are created by the writer), `data` (at most
  1 MiB of attachment data, following the item in order until every declared size is reached), `skip` (title,
  reason, whether only a part was skipped), `hint` (KeeAgent, IE-14), `need` (the cost of a KDF above the confirmed
  limits, IE-7), `error` (a typed code, including "password needed"), `end` (the number of items). The parent
  enforces: total stream ≤ 512 MiB, ≤ 100 000 records of items, skips and hints, ≤ 64 attachments per item, each
  ≤ 256 MiB, ≤ 384 MiB of attachment data in all, records in the allowed order, exactly one `end`, `need` or
  `error` and nothing after it, an `end` count that matches, a `need` that a parser can ask for (a known kind
  `argon2d`, `argon2i`, `argon2id`, `aes-kdf` or `pbkdf2`, no Argon2 fields for the other kinds, every value within
  the hard limits of IE-7), exit status 0. A violation, a crash or a worker killed
  by a limit discards the whole import (nothing is written).

## 4. Limits

- IE-6 (process limits, set by the worker on itself from the request; the parent also kills it after a wall-clock
  timeout of twice the CPU limit): CPU time 120 s (soft; hard one second more), 600 s after a confirmed expensive KDF;
  private writable memory 2 GiB plus the confirmed KDF memory (`RLIMIT_DATA`; `RLIMIT_AS` is not used because the
  Go runtime reserves address space it never uses, depending on its threads; not set under the race detector, whose
  shadow memory is large); file size 0 (no file can be written); no core dumps; at most 64 open descriptors. A lower
  hard limit the worker inherits (systemd, a container) is kept rather than raised, which the kernel would refuse
  (`TestWorkerInheritedLimit`). A worker stopped by a limit is reported as "failed or hit a resource limit"; nothing is written. Tested with an injected
  CPU limit of one second and a memory limit of 256 MiB against Argon2 costs above them (`TestWorkerResourceLimits`,
  `internal/sandbox` `TestWorkerLimits`).
- IE-7 (key derivation parameters from the file): the worker checks KDF parameters against the hard limits, then
  against the confirmed limits, before deriving. Defaults that run without asking: Argon2 memory ≤ 256 MiB,
  iterations ≤ 64, parallelism ≤ 16; AES-KDF ≤ 60 000 000 rounds; PBKDF2 ≤ 2 000 000 iterations. Above that the
  worker answers `need` with the cost (no secret) and the CLI asks the user ("expensive key derivation (argon2id with
  100 iterations, 1024 MiB of memory and 4 lanes) … Continue? [y/N]", `--yes` answers yes); the parent then runs a
  new worker with exactly that cost allowed and the larger CPU and memory limits. The prompt names the kind with a
  fixed text of the client, never the bytes of the `need` record; the memory limit grows by at most the hard Argon2
  limit, whatever the record says. Hard limits that no confirmation
  raises (`core/crypto`): Argon2 memory ≤ 2 GiB, iterations ≤ 1024, parallelism ≤ 64, salt 8…1024 bytes, secret and
  associated data ≤ 1024 bytes, version 0x13 only; AES-KDF ≤ 1 000 000 000 rounds; PBKDF2 ≤ 10 000 000 iterations.
  The same limits apply to PuTTY files and to the Argon2id of Bitwarden. The Symbolon export has no cost parameter
  at all: its key comes from the 130-bit export code through HKDF (05 EX-3), so the file cannot ask for an
  expensive derivation. These derivations read parameters only from a file the user chose to import, never from
  the server (06 BW07, static check in `TestAttack_BW07_KDFParams`).
- IE-8 (input and structure limits, worker): input file ≤ 128 MiB (checked with `fstat` by the parent and by a
  limited read in the worker); key file ≤ 16 MiB. KDBX: header fields ≤ 1 MiB each and unique (so at most 256),
  variant-dictionary entries ≤ 256, decompressed payload ≤ 128 MiB (gzip read through a limited reader: a gzip bomb
  ends at the limit with an error), XML elements ≤ 4 000 000 and nesting ≤ 64, groups nested ≤ 32, binaries in the
  pool ≤ 10 000; Go's XML decoder expands no entities and the reader refuses any DTD (`<!DOCTYPE …>`), so "billion
  laughs" and external entities do not apply. JSON (Bitwarden, CXF, 1pux): nesting ≤ 64, checked by a scanner before
  decoding. 1pux: ≤ 10 000 zip entries, `export.data` ≤ 64 MiB, every file ≤ 256 MiB by its declared size and read
  through archive/zip, which stops at the declared size and checks it and the CRC; ≤ 512 MiB uncompressed data over
  the archive (a zip bomb stops there); only the methods store and deflate; entry names with `..`, absolute paths or
  backslashes are refused. Symbolon export: header frame ≤ 1 KiB, chunk frames ≤ 1 MiB plus the CAEAD overhead
  (checked before allocating), the decrypted document is never longer than the file, JSON as above. CSV: ≤ 64
  columns, RFC 4180 quoting, every row as wide as the header. Within one item the parser stops adding URLs, tags,
  fields and notes once they exceed their item limit (the item is skipped), so that a file with millions of values
  in one item costs linear time. Every import: ≤
  100 000 records (items, skips, hints), ≤ 384 MiB of attachment data (attachments beyond are skipped and reported).
- IE-9 (validation): every item is encoded and parsed back as a reader would (`items.ParsePlain`: canonical, within
  the schema and limits of 04 IT-10…IT-12, text valid UTF-8 in NFC, EN-4) and must be of a known type other than
  `agent`, without attachment references, trash marker or password time (the writer sets `pw_changed`, IT-14),
  without a tag that starts with `symbolon:`, with attachments that its type allows and whose names and media types
  are 1…255 bytes of NFC text; a file item needs at least one attachment; an ssh-key item must load (09 SA-3, SA-5,
  within the SA-3 limits) and a passkey's private key must be a PKCS#8 P-256 or Ed25519 key (29 PA-2). The worker
  applies these checks to skip what the parent would refuse; the parent applies them again to every record
  (`importer.Validate`), because it does not trust the worker. An invalid item is skipped with a reason; it never
  stops the import of the others. The worker only proposes; the parent decides. An import brings data, never grants
  or client records: an agent record (23 §2.2) gives an agent access to secrets, and items tagged `symbolon:…` are
  the CLI's records of vaults, vault names, orgs, groups and contacts (a planted contact record would send later
  shares for that name to another account, a planted vault record would add a vault to the directory). Both are
  skipped with their own reason in every format.

## 5. Mapping

- IE-10 (items): an item of the source becomes one item of 04 §1.1 with the type that fits (login, note, card,
  identity, ssh-key, api-key, file, totp). Values that have no own key become fields: `text` (or `hidden` where the
  source marks them protected, concealed or hidden), `email`, `phone`, `date`. Source folders, groups, collections
  and vault names become one tag each (`/`-joined path, at most 128 bytes, else the last component, else none);
  source tags are kept. Items in a source's trash, recycle bin or archive and entry histories are not imported
  (skipped with the reason; the history of a KDBX entry is read only to keep the inner stream in step). A value
  that exceeds an item limit makes the item a skip, never a silently truncated item. Kinds a type does not allow
  become `hidden` (secret kinds) or `text` fields labelled with the kind; types without fields (file, totp) get
  `label: value` lines in their notes, types without URLs a text field `URL`. An item without a title takes the
  host of its first URL, else "Imported item"; an item without any content is skipped.
- IE-11 (TOTP): `otpauth://totp/` URIs (secret base32, `algorithm` SHA1/SHA256/SHA512, `digits` 6…8, `period`
  1…300, `issuer`, label), bare base32 secrets, KeePass 2.47+ `TimeOtp-*` fields (secret as UTF-8, hex, base32 or
  base64), KeeTrayTOTP and KeePassXC legacy `TOTP Seed`/`TOTP Settings`. `otpauth://hotp/` and Steam codes are
  kept as hidden fields and reported.
- IE-12 (CSV): column names are matched case-insensitively against fixed synonym lists (title: `title`, `name`;
  username: `username`, `user name`, `login`, `login_username`, `user`, `email`; password: `password`,
  `login_password`; url: `url`, `uri`, `website`, `login_uri`, `web site`; notes: `notes`, `note`, `extra`,
  `comments`; totp: `totp`, `otp`, `otpauth`, `login_totp`, `one-time password`; tags: `tags` (split at `,`, `;` and
  newlines); folder: `folder`, `group`, `grouping`, `vault` (one tag); type: `type` (`note`, `securenote`, `secure
  note` make a note, anything else a login)), username also `email`, `e-mail`. `--map title=Name,url=Site`
  overrides. Bookkeeping columns of known exporters (`guid`, `id`, times, `favorite`, `reprompt`, `fields`, …) are
  ignored; other non-empty columns become text fields labelled with the column name. Several URLs in one cell are
  separated by newlines.
- IE-13 (passkeys): a passkey (CXF `passkey`, Bitwarden `fido2Credentials`, the Symbolon CXF export) is imported
  only with its private key (PKCS#8, IE-9), its credential id, its user handle and its RP id unchanged (the RP id is
  never derived from a URL). A passkey without private key material (1Password, which does not export it, or a
  truncated record) is skipped with the reason "passkey without private key"; the rest of the item is imported.
  CXF passkeys with a non-zero counter are not exported by conforming exporters; an imported counter is kept
  (29 PA-6). A KeePassXC passkey whose `KPEX_PASSKEY_FLAG_BE` is absent or not 1 was registered as not backup-eligible
  and gets `device_bound` (29 PA-4).
- IE-14 (SSH keys): key text in OpenSSH or PEM format is kept as is (09 SA-4); a PuTTY PPK file (v2: SHA-1 key
  derivation and HMAC-SHA-1, v3: Argon2 and HMAC-SHA-256; AES-256-CBC or unencrypted; RSA, ECDSA, Ed25519) is
  verified (MAC first, then the private key against the public key) and converted to the unencrypted OpenSSH format;
  the item is the protection, `ssh-key export` adds a passphrase. A KDBX entry with KeeAgent settings
  (`KeeAgent.settings` attachment, UTF-8 or UTF-16) whose key is an attachment of the entry becomes an ssh-key item:
  the attachment is the key (PPK converted), the entry's password is the passphrase of an encrypted key, "use
  confirm constraint" becomes the item rule `confirm` (09 SA-6, rules only tighten). "Add at database open" and a
  lifetime constraint are device settings (09 SA-7) and are never taken from a file: they become hints in the
  summary (`symbolon ssh-key load <title>`). Keys in files outside the database (KeeAgent location "file") and
  destination constraints are reported, not imported. A key that does not open or load (wrong passphrase, SA-3)
  leaves the entry a login with the key file as an attachment and is reported.
- IE-15 (Bitwarden): `encrypted: false` exports and password-protected exports (`passwordProtected: true`: the
  password is checked against `encKeyValidation_DO_NOT_EDIT` before `data` is decrypted; key = PBKDF2-SHA-256 or
  Argon2id over the password and salt (Argon2id salt = SHA-256 of the salt), stretched with HKDF-Expand to an
  encryption and a MAC key; EncString type 2 only: the MAC is checked before decryption). Account-restricted
  exports (encrypted with the account key) are refused with a message. Folders and collections become tags; item
  types login, secure note, card, identity and SSH key are mapped; `deletedDate` items are skipped.
- IE-16 (1Password): `export.data` of a `.1pux`: every account and vault, items in state `active` (archived and
  deleted ones are skipped); categories login and password → login, credit card → card, secure note → note,
  identity → identity, document → file, API credential → api-key, SSH key → ssh-key, every other category (software
  licence, server, database, wireless router, …) → note with its fields; section fields mapped by value type
  (`concealed` → hidden (api-key of an API credential), `creditCardNumber` → card number, `totp` → TOTP, `sshKey` →
  key text, `email`, `phone`, `url` → URL, `date` and `monthYear` → date or text, `address` → address lines, `passkey`
  → reported (no private key, IE-13)); document and file-field attachments from `files/<documentId>__<name>`.
- IE-17 (KDBX): entries of every group except the recycle bin (`Meta/RecycleBinUUID`) and its subgroups; `Title`,
  `UserName`, `Password`, `URL`, `Notes`; other strings as fields (protected → hidden); tags; attachments from the
  binary pool (KDBX 4 inner header, KDBX 3.1 `Meta/Binaries`, gzip-compressed ones decompressed within IE-8);
  `otp` and the fields of IE-11 become the TOTP configuration; KeePassXC passkeys (`KPEX_PASSKEY_*` fields with a
  PKCS#8 PEM key) the passkey (IE-13); KeeAgent per IE-14. An entry with credentials is a login, else a note.
  Twofish and unknown ciphers or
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
- IE-23 (Symbolon export): version 2 of 05 EX-2, as plaintext JSON or in the container of EX-3. For the container
  the worker answers "password needed" until the CLI passes the export code (prompt "Export code"); a code that
  does not open chunk 0 is a wrong password, a later chunk that does not open, a dropped last chunk or trailing
  bytes make the file malformed and nothing is imported. The document is decoded strictly (unknown keys, another
  `format` or another version are refused). Every vault's items go into the target vault: those of the personal
  vault unchanged, those of other vaults with the vault's name as one more tag (IE-10). Of each item the accepted
  revision is imported with the content of its attachments; type, title, URLs, fields, notes, TOTP, passkey, ways to sign in, tags,
  SSH rules and attachments (name, media type, content) equal the exported ones. Not imported: the item's id and
  revision (a new item is written), `pw_changed` (the writer sets it, IT-14) and the history (it stays in the
  file); items in the trash, unsupported items, agent records and `symbolon:` records are skipped with the reason
  (IE-9, IE-10). An attachment whose `data` is missing, is not base64url or does not decode to `length` bytes
  makes its item a skip, as does a value that is not decodable (TOTP secret, passkey). The limits of IE-8 apply:
  an export above 128 MiB, or one with more attachment data than the import takes, cannot be imported in one run
  (OI-273).

- IE-24 (desktop app, OI-103): the desktop app imports with the same worker, started from its own binary
  (`symbolon-desktop import-worker`, `os.Executable`, `internal/importworker`); the binary checks the argument and
  the marker of IE-1 first thing in `main`, before the UI toolkit, the data directory or the key store, and then only
  confines itself and parses. The app is unlocked while the worker runs: the worker is a new process of the binary
  (exec, not fork) and holds none of the app's memory; the app is not dumpable (09 SA-21) and the worker's seccomp
  filter refuses `ptrace` and `process_vm_readv` (IE-2); the request carries the file's password or export code and
  nothing else secret (IE-4). The app binary is built with cgo, so the per-thread settings of IE-2 cover the parsing
  thread and the level says so ("parsing thread only"). The bindings (`ui/src/backend/import-types.ts`):
  `ChooseImportFile` (the system file dialog; the app opens a regular file of at most 128 MiB, detects the format
  from its first 4 KiB and returns the file name and the format; the path does not reach the web view),
  `ImportPreview({format, vaultId, password, allowDuplicates, confirmKdf})` (runs the worker outside the app's lock,
  one at a time; answers `password` when the file needs its password or the export code, also after a wrong one,
  `kdf` with the cost of IE-7, after which `confirmKdf` allows exactly that cost for the next run, `failed` with the
  reason, or `ready` with the summary of IE-19: counts per type, attachments, every skip, duplicate and hint by title
  and code, and the isolation level, with a warning when it is reduced; never a value), `ImportCommit` (writes the
  items of the last ready preview into its vault as IE-19 does, minus items that became duplicates since, and ends
  the dialog) and `CancelImport`. The parsed items stay in memory only while the app is unlocked: locking ends the
  dialog and closes the file. A lock or a new unlock during the worker discards its result. KeePass key files and
  the CSV column map (`--map`) stay with the CLI.

## 6. Export

- IE-20 (CXF export): `symbolon export --format cxf --out FILE [--vault V]` writes a CXF 1.0 JSON document:
  `exporterRpId` `symbolon.space` (the identifier of the exporting provider, the program, not a passkey RP ID: it stays
  the same for accounts with a per-deployment RP ID, 02 §13), one account (id = account id, username = handle), one
  collection per vault, every live item (not in the trash, no tombstones, no directory records) with credentials: login
  → `basic-auth` (+ `totp`, `passkey` with the stored PKCS#8 key; one with a counter or `device_bound` is reported and
  left out, CXF cannot carry either), note → `note`, card → `credit-card`,
  identity → `person-name` (given, surname) and `address` (streetAddress), ssh-key → `ssh-key` (PKCS#8; an encrypted key
  is decrypted with the item's passphrase, the comment comes from the public key field, a key that does not load is
  reported and left out), api-key → `api-key`, totp → `totp`, notes → `note`, remaining fields → one `custom-fields`
  credential (secret kinds as `concealed-string`). Attachments are not part of a CXF file (they travel with CXP), and CXF has
  no place for ways to sign in (04 IT-16): both are listed as omitted.
- IE-21 (CSV export): columns `vault,type,title,username,password,url,totp,notes,tags` (totp as `otpauth://` URI,
  several URLs and tags joined with a newline); items of other types put their fields into notes as `label: value`
  lines. Lossy by design (stated in the warning); ways to sign in are listed as omitted.
- IE-22 (plaintext): both formats are plaintext. The rules of 05 EX-4 apply: the CLI writes only after the user typed
  `plaintext` at a warning naming the format and that every secret is in clear; files are created with mode 0600 and
  never overwritten. The encrypted `symbolon-export` (EX-2, EX-3) stays the recommended backup.

## 7. Open points

- OI-100: CXP (the transfer protocol) is a working draft; CXF files are read and written directly. When CXP is
  stable: export and import through the platform credential exchange (iOS, Android), files included.
- OI-101: CXF is "Copyright FIDO Alliance, all rights reserved" with an IPR policy for members; implementing the
  published format is common practice (Apple, Google, Bitwarden, 1Password), but the licence position for an open
  source implementation is not written down by FIDO. 1.0 ships it (owner, 2026-12-25); the FIDO Alliance is asked for
  a statement in parallel.
- OI-273: exports above the import limits (128 MiB of file, 384 MiB of attachments) need a streaming import or a
  selection (`--from-vault`); until then such an export stays readable with `account export --open`, but
  `symbolon import` refuses it as too large.
- OI-104: Windows worker isolation (AppContainer or a restricted token); until then the worker runs with "reduced
  isolation" there.
- OI-105: KeeAgent destination constraints and key files outside the database are reported, not imported.
