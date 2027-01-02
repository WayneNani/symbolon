# 09 SSH keys and SSH agent (phase 2, AP 2.11a–c, 2.12)

Draft 1. SSH keys are ssh-key items (04 §1.1) like any other item: end-to-end encrypted, synced, shareable. A
read-only SSH agent of Symbolon offers them to `ssh`, `scp`, `rsync`, Git and everything else that speaks
`SSH_AUTH_SOCK`; only signatures leave the Symbolon process. The rationale and the decisions S1–S20 are in
`docs/plan-ssh-agent.md` (German); where the two disagree, this file wins. Rules carry the prefix `SA-`.

Implementation: `core/crypto/ssh.go` (keys, limits, signatures, session binding, sign-data classification),
`core/items/sshkey.go` (rules in the item, key of an item), `core/sshagent` (protocol, state machine, policy;
no operating-system code), `internal/agentsock` (sockets, peer check, process hardening, accept loop, probe),
`internal/sshlocal` (the device-local files and the key of a setting, shared by CLI and app), `cmd/symbolon`
(`ssh-key`, `ssh-agent`, `ssh git-setup`), `internal/vaultapp/sshagent.go` and `ui/` (the desktop app, §8).

## 1. Threat model (addition to 00)

| Adversary | Can | Cannot |
|---|---|---|
| Malicious server | withhold items, newer revisions and revocations; serve older revisions | read private keys (E2E); loosen the rules (the local defaults are strict, SA-6) |
| Vault member with write access | change key data, rules and public key field of an ssh-key item | stall the agent or make it present one identity and sign with another (SA-3, SA-5); loosen the rules beyond the local settings (SA-6). It has the key anyway |
| Other local user | see the socket path | connect (directory 0700, socket 0600, peer UID check, SA-10) |
| Malware running as the user | connect, list identities, forge `session-bind`, change `SSH_ASKPASS` or the CLI's systemd unit | sign without confirmation where the desktop app confirms (with the CLI, askpass does not protect against it: documented); read keys (only signatures leave the process; ptrace disabled, SA-21). Limit: under X11 it can drive dialogs |
| Compromised intermediate host (`ssh -A`) | send forwarded requests | sign while forwarding is not allowed for the key (default); use the confirmation cache (SA-18) |
| Hostile client on the socket | send any bytes, open many connections | crash the agent, exhaust memory, add keys (SA-9, SA-11) |

## 2. Keys in the vault (AP 2.11a)

- SA-1 (own agent): keys are never loaded into another agent (`ssh-agent`, Pageant, the Windows service). The agent
  signs inside the Symbolon process; private keys and decrypted key material never leave it.
- SA-2 (key types): generated keys are Ed25519 (default), ECDSA P-256 or RSA 4096. Imported keys may also be ECDSA
  P-384 and P-521 and RSA of 2048 to 8192 bits (the CLI warns below 3072). DSA, FIDO keys (`*-sk`) and certificates
  as identities are not supported.
- SA-3 (hostile key data): a writer of the vault controls every byte of an ssh-key item. Before a key is used:
  the key text is at most 16 KiB (checked before decoding); the bcrypt KDF of a protected OpenSSH key has at most
  1024 rounds (checked before decryption; OpenSSH uses 16); the public key embedded in the clear header of an OpenSSH
  key is of an allowed type and size (checked before decryption, so an oversized RSA key costs no bcrypt run); RSA
  has 2048 to 8192 bits; ECDSA uses P-256, P-384 or P-521. The public key is always derived from the private key; an
  Ed25519 key is rebuilt from its seed and rejected if the stored public half differs. Violations are
  `crypto.ErrSSHKeyLimit` (limits) or `crypto.ErrSSHKey` (format, type, inconsistency).
- SA-4 (formats): import accepts the OpenSSH format (unencrypted, or bcrypt with the ciphers of `x/crypto/ssh`) and
  unencrypted PEM (PKCS#1, PKCS#8, SEC1). **Legacy encrypted PEM** (`Proc-Type`/`DEK-Info`, MD5-based KDF) is
  refused (decision beyond the plan: smaller parser surface; `ssh-keygen -p -f key` converts such a key to the
  OpenSSH format). The key text is stored as imported in the `ssh-private-key` field, the passphrase (if any) in the
  `passphrase` field, the authorized_keys line in `ssh-public-key`. PuTTY PPK files (versions 2 and 3) and KeeAgent keys of KeePass
  databases are imported by `symbolon import` and converted to the OpenSSH format (11 IE-14).
  Export writes the OpenSSH format (with the item's passphrase, if any), the authorized_keys line or a `.pub` file.
- SA-5 (identity): an ssh-key item in the trash (04 TR-1) is never loaded. An ssh-key item is loadable only with
  exactly one `ssh-private-key` field and at most one
  `passphrase` and `ssh-public-key` field (`items.ErrSSHItem`). If an `ssh-public-key` field exists it must be an
  authorized_keys line (no options) of exactly the derived key, otherwise the key is not loaded
  (`items.ErrSSHPublicKey`). Its comment is the key comment (SA-16).
- SA-6 (rules in the item can only tighten, S7): an ssh-key item may carry `ssh: SSHRules` (04 §1.1):

  ```
  SSHRules    = { ?confirm: true, ?hosts: [SSHHostRule], ?namespaces: [text] }   # at least one key present
  SSHHostRule = { key: bytes, ?ca: true }   # SSH wire encoding of an allowed public key (SA-2 types)
  ```

  Limits: at most 64 hosts and 16 namespaces; a namespace is 1–64 bytes of `a-z A-Z 0-9 @ . _ -`. The effective
  policy of a loaded key is: confirmation if the device or the item asks for it; forwarding and RSA with SHA-1 only
  from the device settings (the item cannot enable them); SSHSIG namespaces = device list ∩ item list (if the item
  has one); destinations = device list ∩ item list where both have one, else the one that exists, else
  unrestricted. Every writer can sign items and the server can withhold a newer, stricter revision, so rules in the
  item are no barrier against vault members (whoever can read the item has the key, plan C2); they protect the
  members from their own mistakes and travel with a shared key.
- SA-6a (older clients, `min_version` of the item): `ssh` is an optional key of `ssh-key` only. A client older than
  this rule rejects the whole plaintext (IT-11 unknown key) and shows the item as unsupported (IT-13); it can neither
  load the key without its rules nor show it. A rule key added later (or an explicit default such as
  `confirm: false`, or an empty map) has the same effect on this version. This fail-closed behaviour is the per-item
  minimum version: no `min_version` field is needed and the account's `set-min-version` is not raised.
- SA-17 (export and revocation, S19): the CLI exports a private key only after a confirmation (or `--yes`), the desktop app
  after one and the question of 05 EX-4; neither does for a vault whose org forbids exports (13 PO-6). Every
  other path that prints or hands out the value of an `ssh-private-key` field asks the same way first: `item get
  --reveal` (the whole item or `--field`), `item diff --reveal` when a shown change is the key, `read`, `inject` and
  `run` when a resolved value is the key (one confirmation per command), `share-link create` when the link carries
  the key. The check compares values, not field names, so a label or the `value` selection of `read` cannot route
  around it. Without a terminal the question has no answer and the key is not handed out; scripts that need the key
  itself pass `--allow-private-key`, documented as dangerous (the agent never needs it). A device
  that sees a revocation or loses access to a vault drops the keys of that vault from the agent at the next sync
  (SA-19). Until the device sees the revocation (the server can withhold it, HD-9) loaded keys keep working. A
  revocation never invalidates copies: the rotation list of konzept 7.4 (`unshare`, 05 §9 step 3) names SSH keys
  with type, fingerprint and the authorized_keys line to remove, with the hint to replace the key.

## 3. Local settings (07, per device)

- SA-7: whether a key is loaded into the agent is a decision of each device; nothing in the vault loads a key. The
  device keeps one record per loaded key in the encrypted file `ssh-agent` (CS-2: `CAEAD(K_state, "client-state",
  {holder, file: "ssh-agent", counter}, content)`):

  ```
  AgentSettings = { v: 1, keys: [ KeySetting ], ?disabled: true, counter: uint }
  KeySetting    = { vault: id, item: id, fingerprint: text,   # SHA256 fingerprint the user enabled
                    ?no_confirm: true, ?forwarding: true, ?sha1: true,
                    ?namespaces: [text], ?hosts: [SSHHostRule],
                    ?lifetime: uint, ?on_demand: true }       # desktop app only (SA-23)
  ```

  `disabled` (the app's switch for its agent), `lifetime` (seconds) and `on_demand` are written by the desktop app
  only; the CLI ignores them (each device reads only its own file).

  A setting applies only while the item's key has the recorded fingerprint (decision beyond the plan: a writer who
  replaces the key in a loaded item does not get the new key loaded on other devices; the user enables it again).
- SA-8 (defaults, S8): not loaded; confirmation per use; forwarding forbidden; no SSHSIG namespace (`ssh git-setup`
  adds `git`); destinations unrestricted; no SHA-1. The agent runs only when started.
- SA-20 (local log, S13): every sign request that reaches a key is recorded locally (time, fingerprint, kind,
  namespace or destination fingerprint, program, result) in the encrypted file `ssh-log` (CS-2, file "ssh-log"),
  never sent to the server; entries older than 90 days are removed at the next write.

## 4. Agent protocol (AP 2.11b)

- SA-9 (subset, S2; draft-ietf-sshm-ssh-agent): a message is `uint32 length ‖ byte type ‖ body` with
  1 ≤ length ≤ 256 KiB, checked before the body is allocated. Handled: `SSH_AGENTC_REQUEST_IDENTITIES` (11),
  `SSH_AGENTC_SIGN_REQUEST` (13: string key blob, string data, uint32 flags) and `SSH_AGENTC_EXTENSION` (27) with
  `session-bind@openssh.com` and `query`. Every other type (add, remove, lock, smartcard, …) gets
  `SSH_AGENT_FAILURE` (5); an unknown extension gets `SSH_AGENT_EXTENSION_FAILURE` (28). A message whose body does
  not parse exactly (trailing bytes included) gets `SSH_AGENT_FAILURE`. `query` answers `SSH_AGENT_SUCCESS` with
  the extension names `query`, `session-bind@openssh.com` and `symbolon@symbolon.space` (the marker by which the
  CLI recognises a running Symbolon agent, 2.12).
- SA-11 (resources): at most 64 concurrent connections (more are closed at once); a connection waits at most 10
  minutes for the next message (idle) and at most 10 seconds for the rest of a started message and for writing an
  answer; deadlines come from the injected clock. At most one confirmation dialog runs at a time and at most 8
  requests wait for one; more are refused.
- SA-12 (session binding, S10): `session-bind@openssh.com` carries string host key, string session identifier,
  string signature, bool is_forwarding. The host key is a key of an SA-2 type or a host certificate (type host, at
  least one principal, valid at the current time, key and CA of SA-2 types, CA signature not `ssh-rsa`); the session
  identifier has 1–64 bytes; the signature over it verifies with the host key with an algorithm other than `ssh-rsa`
  (SHA-1). The state machine follows OpenSSH: at most 16 bindings per connection; a binding with is_forwarding =
  false (authentication) ends the binding phase, every later binding fails; a binding with an identifier already
  recorded succeeds only if host key and flag are the same (no new record), otherwise it fails.
- SA-13 (destinations per hop): a key is permitted on a connection if, for every binding, (a) a forwarding binding
  requires forwarding to be allowed for the key, and (b) a restricted key's destinations contain the binding's host
  key (`SSHHostRule` without `ca`) or the CA of its host certificate (with `ca`). Principals are not matched (the
  agent does not know the host name). Rules are over host keys and CAs, never `known_hosts` names. After a binding,
  `REQUEST_IDENTITIES` lists only the permitted keys; without a binding it lists every loaded key.
- SA-14 (what is signed, S16): the agent evaluates the data strictly (`crypto.ClassifySSHSignData`):
  - (a) a userauth request: session identifier (1–64 bytes), `SSH_MSG_USERAUTH_REQUEST` (50), user (≤ 256 bytes),
    service `ssh-connection`, method `publickey` or `publickey-hostbound-v00@openssh.com`, flag 1, algorithm, key
    blob, for hostbound the server host key, nothing after it. On a bound connection the session identifier equals
    that of the last binding, the last binding is not a forwarding binding, for hostbound the host key equals the
    last binding's host key, and in every case the key blob equals the signing key. Without a binding (OpenSSH <
    8.9, PuTTY, JGit, Go tools) a restricted key is refused and an unrestricted key needs a confirmation.
  - (b) an SSHSIG blob: magic `SSHSIG`, namespace (charset of SA-6), empty reserved field, hash `sha256` or `sha512`
    with a digest of the right length (never SHA-1), nothing after it. The namespace must be in the key's effective
    namespaces. On a connection with a forwarding binding, forwarding must be allowed for the key.
  - (c) anything else is refused.
- SA-15 (RSA and SHA-1, S17): flags 2 (`rsa-sha2-256`) and 4 (`rsa-sha2-512`, used if 2 is not set) select the RSA
  algorithm; flags 0 means `ssh-rsa` with SHA-1 and is refused unless the device allows SHA-1 for the key. Any other
  flag bit is refused. For other key types the flags must not contain unknown bits; 2 and 4 are ignored.
- SA-16 (comments, S18): any local process can list identities without confirmation. The comment of an identity is
  the key comment (from the `ssh-public-key` field) if it is printable ASCII of at most 128 bytes, else the SHA256
  fingerprint; never the item title.
- SA-18 (confirmation, S9): a sign request needs a confirmation if the effective policy asks for one or SA-14 (a)
  requires it. The dialog shows key comment and fingerprint, the kind (login with user and destination fingerprint,
  or signature with namespace), whether the request is forwarded or unbound, and the requesting program (best
  effort). Answers: once, for 10 minutes, deny; no answer within 30 seconds is a denial. The 10-minute cache is keyed
  by key fingerprint, kind or namespace, user name and destination host key, never by program, and is never used or
  filled for forwarded requests and for logins without a session binding: such a login has no destination the
  agent verified, and its session id and user name come from the client, so a cached answer would hold for any
  server, any user and any local program. For those requests "10 minutes" counts as "once" and is not offered. With the CLI the confirmation runs `SSH_ASKPASS` with `SSH_ASKPASS_PROMPT=confirm` (as
  `ssh-agent -c`; exit status 0 is "once"); without askpass keys that need a confirmation are not loaded.
- SA-19 (lock and lifetime, S12): locked, the agent lists no identities and refuses every sign request; decrypted
  keys are dropped. The agent locks when its lifetime ends (`--timeout`), when it stops, when the app locks (2.12)
  and when the device loses access to a vault (the keys of that vault, SA-17). The CLI agent syncs at a fixed
  interval and before a sign request once the interval has passed; the key set after a sync replaces the old one, and
  a sync that fails with a security error (rollback, fork, revocation) locks the agent. A sync that fails because the
  server is unreachable keeps the keys. "Unlock on demand" (2.12): a host with an unlock flow may *suspend*
  instead of lock: decrypted keys, signers and cached confirmations are dropped as above, but the public key,
  comment and effective policy of the keys loaded with `on_demand` stay listed. A sign request for such a key is
  first checked against the kept policy (SA-13…SA-15; a request that would be refused shows no dialog), then the
  host's unlock runs as a dialog (one at a time with the confirmations, SA-11), and the request is evaluated again
  with the keys loaded by the unlock. Without an unlock flow (the CLI) suspending is locking.
- SA-26 (certificate identities, 23 PX-16): besides the public keys of SA-2 a host may load an Ed25519 user
  certificate (`ssh-ed25519-cert-v01@openssh.com`, nothing else) as an identity: the blob must parse strictly in
  canonical encoding (`crypto.ParseSSHCertBlob`: re-marshalled it is the same bytes; a non-canonical encoding that
  OpenSSH's parser would accept is refused) and be of type user; another blob is skipped. The identity is listed with
  the certificate blob; its fingerprint (comments, SA-16; log, SA-20; confirmation cache, SA-18) is that of the
  certified key, as `ssh-add -l` shows it. A userauth request for it must name the certificate type as its
  algorithm (`ssh-ed25519-cert-v01@openssh.com`, otherwise refused with reason `key algorithm`) and the certificate
  blob as its key (SA-14 a); it is signed with `ssh-ed25519` by the certified key. The CLI and the desktop app load
  no certificates; symbolon-proxy does (23 PX-16).
- SA-21 (process hardening, S20): the agent process sets `PR_SET_DUMPABLE` to 0 (Linux: no ptrace by the same user,
  no core dump) and `RLIMIT_CORE` to 0. Unencrypted keys are parsed from the item for each signature and dropped;
  only bcrypt-protected keys stay decrypted in memory while unlocked. Go cannot reliably erase memory; short
  lifetimes are the best available, and the signing itself runs inside `crypto.Erase` (01 §14 MH-1).
  Extended 2026-12-21 to every client program: each program in `cmd/` (the CLI for every command, since most
  unlock the device, the broker, the Kubernetes provider, the egress proxy, the native-messaging host, the FIDO
  device broker, the witness and the release tools) and the desktop app harden themselves early in `main`, before
  they read any secret (`agentsock.HardenOrWarn`, `TestEveryClientHardens`); a failure does not stop the program,
  except for the agent (above) and `symbolon-tuf` (16 §10.2). The Android app relies on the platform (no ptrace by
  other apps, `FLAG_SECURE` on every window); the server's programs hold no client secrets. Children inherit
  `RLIMIT_CORE` 0 (for example the command of `symbolon run`), not the flag. A non-dumpable parent's forked child
  is not dumpable until it execs, so its uid and gid map could not be written: the import worker (11 IE-2) is
  started with the parent made dumpable for the moment of the start only (`sandbox.Start`; without that the start
  fell back to a worker without namespaces). Limit: in that window another process of the user can attach with
  `ptrace` where Yama allows it (`ptrace_scope` 0); core dumps stay off.

## 5. Transport (AP 2.11b, 2.12)

- SA-10 (sockets, S11): Linux: `$XDG_RUNTIME_DIR/symbolon/ssh-agent.sock`; without `XDG_RUNTIME_DIR` the agent stops
  with a hint (no fallback to `/tmp`). Inside Flatpak (`FLATPAK_ID` set): `$XDG_RUNTIME_DIR/app/$FLATPAK_ID/
  symbolon/ssh-agent.sock`. macOS: `~/.symbolon/s/agent.sock` (no spaces; at most 104 bytes). The directory is
  created with mode 0700 and must be a directory owned by the user with mode 0700 (not a symlink); the socket is
  created inside that directory and then set to mode 0600 (decision beyond the plan: no `umask` around `bind`,
  because the umask is process-wide and would change the mode of files other goroutines create at the same time;
  the 0700 directory keeps other users out until the `chmod`). An existing path is replaced only if it is a socket that no process
  answers (`Lstat`, then a connection attempt); a live socket stops the start. Every accepted connection is checked
  with `SO_PEERCRED` (Linux) or `getpeereid` (macOS): a peer with another UID is closed without an answer.
  Windows (2.12): named pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`, DACL for the user only, owner check.
- SA-27 (a socket for listed users, 23 PX-18): `agentsock.ListenShared(path, uids)` serves symbolon-proxy's agent to
  an agent sandbox under another user. Without uids it is SA-10. With uids the directory is created with mode 0711
  and must be a directory of the own user that neither group nor others can write (not a symlink); the socket gets
  mode 0666, and every accepted connection whose peer UID (`SO_PEERCRED`, `getpeereid`) is neither the own nor one of
  uids is closed without an answer (the file modes only let the listed users reach the socket; the peer check decides).
  Stale sockets and live agents at the path are handled as in SA-10.

## 6. Git (AP 2.11c)

- SA-22 (`symbolon ssh git-setup <item> [--global|--repo]`, S14): shows the changes and asks before overwriting an
  existing different value; sets `gpg.format=ssh`, `user.signingKey` (path of a `.pub` file it writes),
  `gpg.ssh.allowedSignersFile` (a file with the line `<user.email> namespaces="git" <key>`), and adds `git` to the
  key's local namespaces (loading the key on this device if needed). `git commit -S` and `git verify-commit` then
  work with the agent. The desktop app changes no Git setting: it adds the namespace and copies `git config` commands with
  the public key itself (`user.signingKey "key::…"`), without the comment of the key, which every writer of the item
  chooses. The namespace ends when the item gets another key.

## 7. The agent in the desktop app (AP 2.12)

- SA-23 (desktop app): the app is a device of its own (07 §2.4): its key settings and log are the files of SA-7 and
  SA-20 in its data directory under its K_state, never the CLI's. The agent runs in the app process and serves the
  socket of SA-10 (the same path as the CLI's agent). It opens the socket at the first unlock at which the agent
  is switched on and a key loads, and keeps it open while the app runs (S12), also while locked; switching the
  agent off closes it, quitting the app closes and removes it. A socket that another agent holds is reported as
  busy and taken over at a later load. Keys are loaded at every unlock and sync and after every write of an item;
  a key loads per device setting `always` (recorded, SA-7) or `once` (until the app locks, not recorded), with an
  optional lifetime (counted from the first load in an unlock, not restarted by syncs) and, for `always`, unlock on
  demand (SA-19). Every lock of the app (user, idle timer, screen lock and suspend, 07 KS-5) suspends the
  agent; a sync that fails as in SA-19 or a settings file that does not open (CS-11) locks it. Requests made while
  the app is locked are logged at the next unlock (at most 256). Confirmation (SA-18) is the app's own dialog:
  confirmations are always required in the app (no `no_confirm` setting), the dialog shows the item title, key
  comment and fingerprint, kind, user or namespace, destination fingerprint, the unbound and forwarded warnings and
  the program (best effort); "Ablehnen" has the focus, the allow buttons are enabled one second after the dialog
  appears, Escape and closing deny, "10 minutes" is not offered for forwarded requests and unbound logins (SA-18),
  no answer within 30 seconds (the app's clock) denies, and a lock denies. If the question on the screen ends without an
  answer while the next one waits, it stays, says that it is no longer open and allows nothing; only closing it leads to the
  next one (so do the dialogs of 04 HD-12, 14 BX-11 and BX-46; 23 §5 for agents). The window is raised when a dialog opens or an unlock on
  demand waits. Fetching the open dialog is not user activity (a client of the socket cannot keep the app from its
  idle lock). The app process is not dumpable (SA-21) from its start. **Limits:** the dialog is protected against
  other users and against content of the webview by the strict CSP and the IPC filter of the shell (only methods of
  the bound object pass), not against a program of the same user under X11, which can read and drive any window;
  user presence through polkit, Touch ID or Windows Hello is OI-122. The unlock on demand runs the key store's own
  prompt, which any process of the user can trigger as well (07 KS-7).
- SA-24 (one agent per socket): `symbolon ssh-agent` sends the `query` extension to an existing socket first; if
  the answer names `symbolon@symbolon.space` (SA-9), it prints the socket and exits without starting a second agent.
  Another agent at the path stops the start (SA-10).
- SA-25 (platforms): Linux as above. macOS uses the path of SA-10; the program shown is the file the
  kernel names for the peer (`proc_pidpath`). Windows has no transport yet: the app runs no agent there (named pipe, OI-120).

## 8. Tests

Harness rows (06): `TestRule_SA3_HostileWriterKey` (SA-3, SA-5), `TestRule_SA6_WithheldRules` (SA-6: the server
withholds a stricter revision; the local defaults still apply), `TestRule_SA17_WithheldRevocation` (SA-17, SA-19).
The agent package has a fuzz target for the message parser and a rapid model test of bindings, lock and lifetime,
and tests of suspending and unlocking on demand;
`core/crypto` fuzzes key parsing, sign-data classification and session binding. Interop tests with OpenSSH and Git
run in their own CI job (`scripts/interop-ssh.sh`). The desktop app's agent is tested in `internal/vaultapp`
(in-memory server, real socket, fake clock: dialog, timeout, lock triggers, lifetime, unlock on demand, busy socket,
item changes) including `ssh-add -L` against the app's socket where OpenSSH is installed; the dialog, the item view
and the agent view have UI tests with axe (`ui/src/screens/Ssh*.test.tsx`).
