# 05 Protocols

Draft 1. Message flows at the level needed for implementation and the formal models. Transport details (Connect RPCs,
error codes) come with the server work packages. Every flow names the rules it relies on.

## 1. Account creation (first device)

1. The device creates its device authority (seed, bundle, `KEK_dev`, DV-1), `AK_0`, the identity seed of epoch 0, the
   personal vault id and `TK_0` of the personal vault.
2. It appends the account log `genesis` (AL-1), signed by the identity and the device authority.
3. The user registers a passkey with the account's RP ID (02 §13: `symbolon.space` or the per-deployment RP ID the
   user chose for the account, RI-2). With PRF output the client derives the passkey
   authority (PK-1…PK-4) and appends `add-authority` (kind passkey, with `bind`, AB-1) with an `ak` envelope from the
   device. Without PRF it appends `add-credential`. The desktop app runs this step with a security key as in §1.1.
4. The client generates a recovery-code set (8 codes, A10) and appends 8× `add-authority` (kind recovery, with `bind`)
   with `ak` envelopes. The user prints the sheet (RC-K2) and must type one code back before continuing (CD-1…CD-4).
5. It appends the personal vault log `genesis` (VL-1, VL-2) and stores the identity wrap and the keyring wrap of
   `TK_0` (TK-2).
6. The server stores everything. The account is created with an invite (`CreateAccount`, §17), which also registers
   the device authority and opens the first session. After steps 3 and 4 the client registers every authority it
   listed with `RegisterAuthority` (authority id, kind, bundle), so that it can sign in later; the server cannot check
   this against the log (02 LC-1, LC-2). Later requests are authenticated by server sessions (§17): a WebAuthn
   assertion or an authority's signature certifies a fresh session key, which signs every request.

### 1.1 Account creation in the desktop app with a security key (07 KS-14)

The order guarantees that no account exists at the server before the device can open itself again (review H3 of
docs/entwurf-security-key-standard.md): the device record, its client state and every entry of §1 are written locally
before anything reaches the server.

1. The user enters server, handle, device name, RP ID (default `symbolon.space`, checked with 02 RI-8) and the
   invite. The app offers the ways of 07 KS-14g; with a key connected (27 HB-1, HB-4) "with a security key" is
   preselected, and the page states that the key becomes a key to the account: with the key **and** its PIN anyone
   can join a new device from anywhere, which then stays unconfirmed and is announced to every device (AL-11,
   AL-12). "Protect only this device" (a dedicated lock, no authority) is offered next to it as an equal choice.
2. **Pre-check without the server:** `authenticatorGetInfo` (07 KS-14c 1). For a key with `clientPin` the PIN once
   (07 KS-14e), checked with `getPINRetries` and a pinUvAuthToken; a key with built-in verification (`uv: true`)
   needs no PIN. A blocked or wrong PIN shows before anything is created.
3. **Local anchor of the key** (07 KS-14f): the app chooses the device authority id, draws the platform secret and
   creates a dedicated credential (`ctap.CreateLocal`; attestation checked locally with SK-4a, explicit confirmation
   there if it is not confirmed) with its UV output, runs the measurement of 07 KS-14c 2 and a second UV
   evaluation that unwraps the new wrap (the probe unlock: it shows that the key's UV output is stable). Four touches.
4. **A second key, now** (07 KS-14b): the app asks for it; if the user connects one, step 2 and step 3 (same
   authority id and platform secret, a new credential) run for it. Every key enrolled before step 5 counts for
   `storage`.
5. **Local account:** §1 steps 1, 2, 4 and 5 run locally with that authority id and `storage` = `"hardware"` if every
   key of steps 3 and 4 passed 07 KS-14c, else `"software"`; from the genesis on `storage` is fixed (02 DV-4). The
   recovery codes are signed at once; the sheet is shown and one code typed back (CD-1…CD-4). Then, before anything
   reaches the server, the app writes a setup journal sealed under `K_state` (the invite, the RP ID, `storage`, the
   output of §1 and of the codes, the keys' checks) and then the device record with the wraps (07 KS-9). A setup
   that ends before the code is typed back leaves nothing: no record, no account, only unused credentials on the
   keys.
6. **Server:** `CreateAccount` (§17) with the invite, then the journalled output is uploaded and the journal cleared.
   If `CreateAccount` fails for any reason (timeout, lost response, or a refusal because an earlier attempt already
   used the invite), the device signs in with its authority (SV-2): success means the account exists, and the
   upload repeats (the same entries again count as repeats, a personal vault that exists gets its genesis again); an
   unreachable server keeps the journal, and every unlock with a key resumes it. A refusal of both leaves a setup
   that never reached the server, which the user may discard (`CancelSetup`, which deletes the record, the journal
   and the local state; offered only after that refusal and while the journal exists). Implemented in
   `internal/vaultapp/keysetup.go`.
7. Unless the user chose "protect only this device": each key of steps 3 and 4 is registered as a passkey authority
   (SK-4 with 07 KS-13a, both salts; two touches; the KS-14c result of the anchor carries over because the probe of
   KS-14f finds both credentials on the same connection) and its authority entry is added to the record. Each anchor
   entry is removed after the first unlock with the authority entry of the same key (07 KS-14f). The app asks for the
   registration in a dialog right after the setup and after every unlock until it succeeds or the user keeps the key a
   lock of this device only (`RegisterKeyAuthority`, `DeclineKeyAuthority` in `internal/vaultapp/keyauthority.go`). If the server
   stored the credential but the authority entry cannot be appended (the device locked, the upload failed, the server
   reported another credential id), the app revokes the authority id at the server again (SK-4 step 5).

If step 6 or 7 fails (network, key removed, PIN blocked), the device stays usable through the anchors; pending
entries are retried (§18) and the registration of step 7 is offered until it succeeds. Pairing (§3) and recovery (§4)
on a new `security-key` device run steps 2 to 4 before they join, with the device authority id and the platform
secret drawn in memory first (implemented in `internal/vaultapp/joinkeys.go`):

- **Pairing:** the user enters server, handle, device name and the account's RP ID (default `symbolon.space`,
  checked with 02 RI-8 against the server, as for a recovery), chooses the way of KS-14g, and anchors the keys; only
  then does the app start the rendezvous of §3, with that authority id and the keys' `storage` in U. After E's
  approval the record of the `security-key` store is written as in §3 step 7. A cancelled, failed or timed-out
  pairing drops the secret and the anchors (the credentials stay unused on the keys); a rendezvous that could not
  start keeps them for another try. The anchors' RP ID is the one entered; if the handover pins another one (07
  HO-5), the anchors still unlock the device, but step 7 is not offered for them (KS-9 `rp_id`).
- **Recovery:** after the fingerprint check (§4 step 3) the user switches the recovery to keys and anchors them;
  §4 step 7 adds the device with that authority id and the keys' `storage`. A code that does not fit keeps the
  anchors for another code; any other failure drops them.
- **Sign-in (SK-7, `internal/vaultapp/signinkeys.go`):** server, handle, device name and RP ID as for a recovery, the
  way of KS-14g and the anchors; then SK-7 with a connected key that is a passkey of the account, and the device joins
  unconfirmed with that authority id and the keys' `storage`. A key that is no passkey of the account, a dismissed
  touch or an unreachable server keep the anchors; a server whose answers contradict the log (SV-3, LC-2) drops them.

The app keeps nothing of an unfinished pairing, recovery or sign-in across a restart: it begins again with new
anchors (OI-282). Without a key store the app offers all four ways with keys only (KS-14g). A paired device then runs KS-13b (the key
is already an authority) or KS-13a; a recovered or otherwise unconfirmed device keeps only its anchors until head
confirmation (§3.1, CF-5), because only a confirmed device registers passkeys (UC-2, SK-4). The CLI keeps its flow (§1,
`symbolon passkey add`, SK-4).

## 2. Unlock

- **Same device:** the key store releases `KEK_dev` after user presence → `AK` from the local cache (AK-5). No server
  needed.
- **New device with a PRF passkey:** the client asks for server and account handle, fetches the account's passkey
  authorities, performs a WebAuthn assertion with `evalByCredential` (PK-1) — this also authenticates to the server —,
  derives the authority (PK-4), checks `bind` (AB-2), opens the `ak` envelope of the newest entry that addressed that
  authority (AK-3) and checks `ak_commit` (AK-2). It creates its own device authority and appends `add-authority`
  signed by the passkey authority. The device is **unconfirmed** until §3.1 completes (AL-12, 07 §4). All other
  devices are notified (AL-11).
- **CLI (and the desktop app on Linux and macOS):** a FIDO2 security key with `hmac-secret` over CTAP2 (§2.1, salt per
  PK-2) works like a PRF passkey (and the device is unconfirmed in the same way). Without a security key the CLI is
  paired (§3). There is no browser hand-off.

### 2.1 Security keys over CTAP2 (native clients without a browser, AP 2.3)

Clients that have no platform passkey API with PRF (the CLI, the desktop app on Linux and macOS) and the Android app, which
needs no Google services for it, talk to a FIDO2 security key directly: CTAP 2.0/2.1 over USB HID (CTAPHID). The client takes the role that a browser plays for a web
page: it builds the client data, chooses the RP ID, runs user verification and evaluates `hmac-secret`. macOS
allows this without a signed app or an entitlement. Its AuthenticationServices needs both, offers the PRF of a
security key only from macOS 26.4 on and shows a system dialog for every request, which rules out the silent probe of
SK-7; it stays the way for platform passkeys (OI-230). Windows uses its platform API (`webauthn.dll`, OI-230); NFC, BLE
and hybrid transports are not supported (OI-231).

- SK-1 (RP ID and client data): the RP ID is the account's RP ID pinned in the client state (02 §13 RI-2, 07 RI-7):
  `symbolon.space` or the per-deployment RP ID chosen at account creation. It never comes from the server; the user
  gives it only where no authenticated account data exists yet (account creation, security-key unlock and recovery on
  a fresh device, 02 RI-3). Options whose `rp.id` (creation) or `rpId` (request) is present and differs are refused
  before the authenticator is touched, with an error that names both RP IDs (`ctap.ErrRPID`); the pin stays as it is.
  The client data is the JSON object
  `{"type":"webauthn.create"|"webauthn.get","challenge":base64url(challenge),"origin":"https://<RP ID>","crossOrigin":false}`
  with exactly these members in this order, no whitespace; `clientDataHash = SHA-256(clientDataJSON)`.
  **Origin of native clients:** `https://<RP ID>`, the web origin of the RP ID. A native client asserts its own
  origin, so the value carries no security weight; it is the value AuthenticationServices reports for apps with an
  associated domain, it needs no extra server configuration (the server's default origin list, 02 RI-5) and no web
  page produces it, because the RP ID's host serves no HTML (RI-6). The binding that matters is the RP ID: the
  authenticator scopes every credential to `rpIdHash = SHA-256(RP ID)`, and the server checks that hash (SV-3).
- SK-2 (transport): the client finds authenticators as HID devices whose report descriptor declares usage page
  `0xF1D0`, usage `0x01` (Linux: `/sys/class/hidraw/*/device/report_descriptor`, `/dev/hidraw*`); every descriptor,
  opened directly (CLI, desktop app) or received from the broker, passes the checks of 27 HB-3 before any CTAP
  traffic, so a uhid device or a node on another bus is refused (`ctap.ErrDevice`) in the CLI as well. On macOS the
  client reads the same descriptor from IOKit (`IOHIDDevice`, `ReportDescriptor`) and refuses a device that has no
  `IOUSBHostInterface` above it in the kernel's device tree (a software device, whatever transport it claims) or whose
  input reports are not 64 bytes; a build without cgo has no transport there (`ctap.ErrUnsupported`). On Android the app
  opens the HID interface of a USB device that the user allowed (`UsbManager`), alone and with 64-byte endpoints, and
  passes its report descriptor and reports to the same Go code (`mobile/securitykeys.go`). It allocates a
  channel with `CTAPHID_INIT` and a random 8-byte nonce (a response with another nonce is ignored), sends CTAP2
  commands with `CTAPHID_CBOR`, follows `KEEPALIVE` (status `UPNEEDED` → the UI asks for a touch), sends
  `CTAPHID_CANCEL` when the user aborts and gives up after 60 s without an answer. The authenticator is not trusted to
  be well-formed: a message is at most 7609 bytes and is reassembled only from packets of its channel in sequence;
  every response is decoded with size and nesting limits, duplicate map keys are refused, unknown keys are ignored
  (CTAP extensibility), and nothing panics (fuzz targets for the HID framing, the report descriptor, CBOR responses
  and authenticator data). The client sends only the commands of 27 HB-7; every other command is refused before it
  is framed (`ctap.ErrCommand`). The desktop Flatpak reaches keys through the broker of 27 and checks every
  descriptor it receives (27 HB-3).
- SK-3 (authenticator data): the client checks in every response it uses: `rpIdHash` equals SHA-256 of the account's
  RP ID (SK-1);
  flags UP and UV are set (SK-5; the only exceptions are the assertions without UV of 07 KS-14c 2 and KS-16, for
  which UP set and UV clear are required);
  for a registration AT is set and the attested credential id has 1…1023 bytes; the
  `hmac-secret` output is present when it was requested. A response that fails a check is discarded and the operation
  stops.
- SK-4 (registration, `symbolon passkey add`): on an active, confirmed device (UC-2), for the account's pinned RP ID,
  which the CLI shows (02 RI-4):
  1. choose the authority id (02 §3.2) and call `BeginWebAuthnRegistration(authority)`;
  2. check the options (SK-1; challenge of 16…64 bytes; user id of 1…64 bytes) and call `authenticatorMakeCredential`
     with the server's challenge in the client data, the server's user, the algorithms ES256 and EdDSA in the
     server's order (others are dropped), the server's exclusion list, `options = {rk: false}`, the extension
     `hmac-secret: true` and user verification (SK-5). Credentials are not discoverable: the server lists them at
     sign-in (SV-3), so they take no slot on the key;
  3. check the attestation locally (SK-4a), then replace it by `none` (format `"none"`, empty statement, AAGUID set
     to zero) as a browser does for `attestation: "none"`: the server does not judge authenticators and learns no
     model;
  4. PK-3: one `authenticatorGetAssertion` with `allowList = [new credential]` and `hmac-secret` with the salt of PK-2
     yields `prf_out`; an authenticator without `hmac-secret` is refused (a login-only credential gives a native
     client nothing). The desktop app adds the second salt of 07 KS-13a in the same assertion (SK-8);
  5. `FinishWebAuthnRegistration` (the server verifies the attestation, its challenge and the origin of SK-1), then
     `add-authority` of kind passkey with `bind` (AB-1), `credential_id` and `synced` = the BE flag of the
     authenticator data. If the server reports another credential id than the key created, or the device cannot
     build the entry, the client calls `RevokeAuthority` for the chosen id, which removes the credential at the server
     again (also while no authority with that id is registered); an upload that fails later is retried like every
     pending entry (§18). The server takes one credential per authority id and only before that authority is
     registered, so that no session can add a sign-in to an existing passkey.
- SK-4a (local attestation check, native clients): before step 3 of SK-4 and for every dedicated credential of 07
  KS-9, the client checks the attestation the key returned, for itself only:
  1. accepted is format `packed` with `x5c` (full attestation); every other format (`packed` without `x5c`, i.e.
     self attestation, `fido-u2f`, `tpm`, `none`, unknown) is "origin not confirmed";
  2. `sig` verifies over `authenticatorData ‖ clientDataHash` with the leaf certificate's key and the statement's
     `alg`; the leaf is an X.509v3 end-entity certificate (basic constraints `CA: false`, subject OU
     `Authenticator Attestation`); if it carries the extension `id-fido-gen-ce-aaguid` (1.3.6.1.4.1.45724.1.1.4),
     its value equals the AAGUID of the authenticator data;
  3. the chain from `x5c` ends in a root of the client's attestation root list for that AAGUID, and every
     certificate is valid at the current time. The list (`internal/ctap/attestation/roots.json`) holds, per vendor,
     the attestation roots and the AAGUID → model table that the vendor itself publishes, and nothing else: no data of
     the FIDO Metadata Service, whose terms forbid redistributing the blob and works derived from it. It is committed
     as a reviewed diff, so that builds stay reproducible and offline, and ships with every release. A vendor
     announcement of a compromised attestation key, a revoked root or a model that bypasses user verification
     removes the entry in the next release; refreshing the list between releases through TUF is OI-277. The first
     vendor is Yubico (the roots of its OpenPGP-signed bundle `yubico-ca-certs.txt` and the AAGUIDs of its published
     metadata); other vendors join the same way.
  4. robustness against hostile input: every parse or verification failure means "origin not confirmed", never a
     crash or an aborted ceremony; at most 4 certificates of at most 4 KiB each; signature algorithms only ES256,
     ES384, EdDSA and RS256 with at most 4096-bit keys; the root comes only from the list, never from `x5c`; a fuzz
     target covers the statement parser. The client never requests enterprise attestation.
  5. a model that bypasses user verification is removed from the list as well (it would defeat 07 KS-14c).
  6. supply chain: the vendor sources (Yubico: the signed root bundle with its detached signature, the signing key
     pinned by fingerprint, and the metadata file) are committed next to the list with their SHA-256 and source URL;
     a tool checks the signature, takes roots only from the signed bundle, and generates the list; CI regenerates it
     and fails on any difference, so a hand-edited list cannot make an unknown key `"hardware"`.

  A passing key is "origin confirmed" and the client shows the model name from the list. A failing key is shown as
  "origin not confirmed (software authenticator or unknown model)": it becomes a passkey authority only after the
  user confirms explicitly, between steps 3 and 5 of SK-4 (in §1.1 one confirmation per key covers its anchor and
  its authority; a fake authenticator knows the `prf_out` it returns at registration), and it cannot make
  a device `"hardware"` (07 KS-14c). Nothing of the attestation leaves the client: the server still receives `none`
  (step 3). Limits: attestation shows the model, not that this physical key is genuine and unique; a compromised
  attestation key of a vendor defeats it until the list marks it. It is not part of the confidentiality argument,
  only of the user's choice and of `storage`.
- SK-5 (user presence and verification): every ceremony that yields a signature or a PRF output runs with user
  presence (a touch) and user verification (exceptions: 07 KS-14c 2 and KS-16, which by design run without user
  verification and whose outputs never derive an authority or a persistent key).
  The client uses the authenticator's built-in verification when
  `authenticatorGetInfo` reports `uv: true` (option `uv` of the command), else a `pinUvAuthToken` obtained with the PIN
  (`clientPin: true`; subcommand `getPinUvAuthTokenUsingPinWithPermissions` with permission `mc` or `ga` and the RP ID
  when the authenticator reports `pinUvAuthToken: true`, else `getPinToken`), PIN/UV auth protocol 2 when offered,
  else 1. An authenticator with neither is refused (the user sets a PIN with the vendor's tool first). UV is also
  needed for correctness: `hmac-secret` uses another per-credential secret with UV than without (CTAP 2.1 §12.5), so
  the same credential without UV would derive another authority and stop at PK-4.
- SK-6 (PIN): the PIN is read without echo (CLI) or in the app's own dialog (desktop), normalised to NFC and must have
  at least 4 code points and at most 63 bytes (CTAP 2.1 §6.5.1). It leaves the client only as `pinHashEnc = encrypt(shared, LEFT(SHA-256(PIN), 16))` under a fresh ECDH
  key agreement with the authenticator (`getKeyAgreement` before every token); the client keeps only the 16-byte hash
  for the duration of one command (a registration needs two tokens, because a token loses its permissions after a
  ceremony with user presence) and overwrites it afterwards; the only longer retention is the one setup ceremony of 07
  KS-14e. It is never stored, logged or sent to the server. The
  client shows the remaining retries (`getPINRetries`); after `PIN_INVALID` it asks again; `PIN_BLOCKED` and
  `PIN_AUTH_BLOCKED` stop with a message. The client never sets, changes or resets a PIN or the key.
- SK-6a (reading a key): the desktop app reads which passkeys are on the one connected key, to document them in the
  logins (04 IT-16). It uses `authenticatorCredentialManagement` (or its preview 0x41, CTAP 2.1 §6.8), only the
  subcommands that list (27 HB-7), with a token of the permission `cm` that serves this one reading, and needs the PIN
  but no touch. A key that says in `getInfo` that it cannot list is refused before the PIN is used. What the key says is
  untrusted: a key that reports more than 1024 passkeys is refused and names are made safe to show. A passkey is matched
  to a login if the hash of its RP ID is that of the host or a parent domain of one of the login's URLs, and the user
  name decides between several; a match is preselected, what stays open the user decides. Nothing is written on the key,
  and nothing into an item before the user confirms the list; an item whose passkey was not found on the key is never
  ticked by the app: the passkey can belong to a website of another name. What cannot be read: credentials that are not
  discoverable (a key that is only the second factor) and one-time codes on the key (another application of it, OI-346).
- SK-7 (sign-in and unlock on a new device, `symbolon unlock --key [--rp-id RPID]`; in the desktop app the setup
  screen's way "sign in with a security key", which anchors the device's keys first as in §1.1; in the Android app
  without anchors: a phone unlocks with its key store, and `passkey add` there makes the key a passkey only, no lock of
  the phone): with an empty data
  directory and the RP ID the user gives (default `symbolon.space`, 02 RI-3), which the new device pins (07 RI-7):
  1. `ResolveAccount(handle)`; generate the session key (SV-1); `BeginWebAuthnLogin(account, session_key)` returns
     the options, the credential list (credential id → authority id) and the server nonce. A list without a credential that has an
     authority id ends the sign-in: the account has no key to sign in with. The apps ask this before the user touches a key for the
     anchors, and again with fresh options in this step;
  2. the client recomputes `challenge = H(LABEL("webauthn-login") ‖ nonce ‖ session_key)` and refuses options with
     another challenge (SV-3: the assertion must certify the client's own session key, see SK-9);
  3. candidates are the allowed credentials that the server lists with an authority id (PRF passkeys); for each
     connected key a silent probe (`getAssertion` with `up: false`, no UV, no extension, `allowList` = the
     candidates in chunks of the key's `maxCredentialCountInList`) finds the credential that key holds. The probe's
     signature is discarded and nothing of it is sent;
  4. `getAssertion` on that key with `allowList = [credential]`, user presence and verification (SK-5) and
     `hmac-secret` with the salt of PK-2 for the authority id the server listed yields the assertion and `prf_out`;
  5. the client sends the assertion as a `PublicKeyCredential` JSON (`id`, `rawId`, `type`, `response` with
     `clientDataJSON`, `authenticatorData`, `signature` and, if the key returned one, `userHandle`;
     `clientExtensionResults: {}`) to `FinishWebAuthnLogin` and gets a session;
  6. with that session it fetches the account log and the envelopes of the authority's kid, validates the log and
     requires an active passkey authority with that id whose `credential_id` is the credential used (LC-2), then
     derives the authority (PK-4), checks `bind` (AB-2), opens the AK envelope (AK-3) and joins as an unconfirmed
     device signed by the passkey authority (§2, AL-12). The CLI records `joined = "passkey"` (a security key is a PRF
     passkey); head confirmation follows (§3.1).
- SK-8 (hmac-secret): the extension input is `{1: keyAgreement, 2: saltEnc, 3: saltAuth, 4: protocol}` with
  `saltEnc = encrypt(shared, salt1 ‖ ?salt2)` (one salt of 32 bytes, PK-2, or two, 07 KS-13a) and
  `saltAuth = authenticate(shared, saltEnc)`; the output is `decrypt(shared, output)` and must be 32 bytes for one
  salt and 64 bytes (`output1 ‖ output2`) for two; any other length stops the ceremony (`ctap.ErrResponse`).
  The PIN/UV auth protocols (CTAP 2.1 §6.5.6, §6.5.7) are
  implemented in `core/crypto` (`ctap.go`): protocol 1 with `shared = SHA-256(Z)`, AES-256-CBC with a zero IV and a
  16-byte HMAC-SHA-256 tag; protocol 2 with `shared = HKDF(Z, 32 zero bytes, "CTAP2 HMAC key", 32) ‖ HKDF(Z, 32 zero
  bytes, "CTAP2 AES key", 32)`, AES-256-CBC with a random IV prepended and the full 32-byte tag. Test vectors:
  `ctap.json` (both protocols, `hmac-secret` round trip) and `prf.json` (PRF input, salt, seed, kid, `bind`).
- SK-9 (threat model):
  - **Malicious server.** It never sees `prf_out` (`clientExtensionResults` stays empty; the server refuses responses
    with PRF results anyway, SV-3). It chooses the challenge, the credential list and the authority ids: a wrong
    authority id yields another salt and another derived kid (PK-4 stops), a fake account fails `bind` (AB-2), an
    old or forked log leaves the device unconfirmed (§3.1). It cannot use a key without the device: every assertion
    and every PRF output needs the physical key, a touch and the PIN or the built-in verification.
  - **Relay.** Every Symbolon server with the default RP ID shares it (as do deployments that configure the same own
    RP ID), so a server the user is tricked into using (a mistyped or phishing URL) could pass another server's login
    challenge through. Step 2 of SK-7 makes the assertion certify
    only the client's own session key: a relayed challenge bound to the relayer's key is refused, and a session bound
    to the client's key is useless to the relayer (SV-8). The PRF output never leaves the client. Against web pages
    the RP ID binding holds as for every passkey: a page of another domain gets no assertion for the account's RP ID.
  - **Phishing resistance.** The RP ID is pinned per account in the client (02 RI-2), so no server can talk the
    client into another one, and there is no browser hand-off in which a page could request the credential. Only the
    user types it, and only on a fresh device (02 RI-3): a wrong value fails closed (SK-1, or the key holds no
    credential for it).
  - **RP ID domain.** Whoever controls the RP ID's domain could serve a page that asks for the credential (02 §13,
    00 known limits): with an own RP ID under the operator's domain that is the operator.
  - **Local processes and devices.** Another process of the same user can open the key (`/dev/hidraw*`, IOKit) as well
    and ask it; it still needs the touch and the PIN, so it is the compromised endpoint of 00. A USB device that
    pretends to be an authenticator can answer anything: a wrong PRF output stops at PK-4, malformed answers at
    SK-2/SK-3; it learns `LEFT(SHA-256(PIN), 16)` like any CTAP authenticator the user gives the PIN to.
- SK-10 (system access): on macOS the logged-in user may open FIDO devices without further rights. On Linux the user
  needs read and write access to the key's `/dev/hidraw*` node; current systemd grants it to the logged-in user for FIDO
  devices (`uaccess`), older systems need the vendor's udev rule. The client does not run with extra privileges.

## 3. Device pairing (review C2)

```
New device N                                             Existing device E (unlocked, user present)
                                                          0  user starts "add device"; E opens the account's
                                                             pairing window (PR-11)   ──server──►
 1  user enters server and account handle; N resolves the account id via the server
    authority id a = random(16), seed = random(176), bundle B_N
    p   = code (A10, 01 §10)
    K_p = HKDF(ikm = p, salt = empty, info = LABEL("pairing"),    L = 32)
    pid = HKDF(ikm = p, salt = empty, info = LABEL("pairing-id"), L = 16)
 2  U = { pairing: pid, account, authority: a, bundle: B_N, storage,
         name: CAEAD(K_p, "pairing-name", {pairing: pid}, name), created: time }
    upload U, mac_u = MAC(K_p, "pairing-upload", U)        ──server──►
    only then show p (typed by hand in phase 1, QR later)
                                                          3  user types p; E derives K_p, pid; fetches U, mac_u
                                                             PR-1 verify mac_u; U.account = own account;
                                                             BV-1…BV-5 on B_N; decrypt name;
                                                             show "Add device <name>?" and wait for confirmation
                                                          4  append add-authority(record for a) at seq s;
                                                             head = {seq: s, hash: entry_hash of that entry}
                                                             env = SC(E → B_N, ctx {op: "ak", account, entry: head.hash,
                                                                       pairing: pid}, {ak: AK_e, handover: Handover (07 §5)})
                                                             mac_c = MAC(K_p, "pairing-confirm",
                                                                 {pairing: pid, account, authority: a, bundle: kid(B_N),
                                                                  sender: kid(E), head, envelope: H(env)})
                                    ◄──server──             upload {env, mac_c, head}
 5  PR-2 verify mac_c with its own account, a and B_N and with env.sender, head and H(env) from the response
 6  PR-3 fetch the account log; validate from genesis up to ≥ s (LV, AL); require entry s to have hash head.hash,
    to be add-authority for (a, B_N) and to be signed by the authority whose kid is env.sender
 7  PR-4 open env (SC-1…SC-6, AK-3) with E's bundle from the log; check ak_commit_e; store seed, AK, client state;
    merge the handover (07 §5) right after the identity and keyring are loaded and before any vault is synced
    (07 HO-3); N is confirmed (its head came authenticated from E)
```

- PR-1: E rejects U if `mac_u` fails, `U.account` is not E's account, the bundle fails validation, or the pid was already
  used on E.
- PR-2: N rejects the response if `mac_c` fails. The two MACs use distinct labels and both cover the account id; the
  confirm MAC covers N's bundle, E's kid and the log head (requirements of the M1 proof). The server cannot produce
  `mac_u` or `mac_c` without `p`, so it can neither substitute N's bundle (AK would go to the server) nor impersonate
  E, nor give N an older or forked account head. A wrong account id from the server in step 1 makes PR-1 fail.
- PR-3: N accepts only an account log that contains exactly the authenticated `head` with its own `add-authority`.
  This fixes the account genesis for N (a fresh client learns the genuine account) and gives N a freshness lower
  bound.
- PR-4: N stores its seed under `KEK_dev` (DV-1) only after all checks passed.
- PR-5: N uploads U before it displays `p`; the server keeps one U per pid and deletes the session after N fetched the
  response (the creator's poll token is required, §17). Before E uploads its response it registers N's authority
  (`RegisterAuthority`), so that N can sign in with `B_N` (§17) to fetch the account log in step 6. N discards `p` after 10 minutes; E discards a typed code after one use. There is no number comparison:
  both directions are authenticated by `K_p`.
- PR-6: the pairing code is shown only on N's screen and travels through the user. Whoever sees the code and controls
  the server can pair a device; the UI says so ("only type codes shown on your own device").
- PR-7 (rendezvous encoding): the opaque request the server stores is `CBOR{msg: U, mac: mac_u}` (pairing) or
  `CBOR{msg: Q, mac: mac_q}` (confirmation, §3.1); the response is `CBOR{env, mac: mac_c | mac_r, head}`. E derives
  `pid` from the typed code itself (HKDF as in step 1) to fetch U. Implemented in `core/sync` (`StartPairing`,
  `Engine.ApprovePairing`, `FinishPairing` and the confirmation counterparts).
- PR-8 (transports, OI-33): N has no session during the rendezvous. It uploads U and takes the response with an
  anonymous transport (`CreatePairing`, `TakePairingResponse` are public, SV-7) — `sync.TakePairing` —, then signs in
  with its own authority (registered by E before E completed the pairing, PR-5; SV-2) and fetches the account log
  for PR-3 through that session — `sync.FinishPairingAs`. Before E's approval N's sign-in fails (the authority is not
  registered). `sync.FinishPairing` runs both steps over one transport (in-memory servers).
- PR-9 (QR code, konzept 5.2, OI-89): N may show its code also as a QR code. The payload is `SYMBOLON:PAIR:`
  followed by the code exactly as shown (28 symbols of the alphabet of 01 §10 in 7 groups of 4 joined by `-`): 48
  characters of the QR alphanumeric set. E accepts a scanned payload only in exactly this form (no lower case, no
  CD-1 mapping, no other separators or characters) and then checks the checksum (CD-3, CD-4); anything else is
  refused before any request (`account.PairingCodeFromQR`). The prefix keeps codes of the same format apart: a QR code
  of a recovery or confirmation code is never taken as a pairing code. The QR code is the same secret as the code
  (PR-6): it is shown only on N's screen (on Android with `FLAG_SECURE`), and E scans it with its own camera inside
  the app, never through another app (a third-party scanner would see the code).
- PR-10 (two steps in the apps, OI-89): an app approves a pairing in two calls. The first fetches U for the typed or
  scanned code and verifies it (PR-1, which also uses the code on E, PR-5) and shows N's name (control and
  bidirectional formatting characters made visible) and key storage; the verified request is kept in the unlocked
  session only. The second appends the `add-authority` for exactly that request, after the user confirmed it and
  only if the app names the authority id it showed; nothing is fetched again in between, so the server cannot swap
  in another device. A lock, a decline, a mismatch or a new code discards the request (`sync.Engine.ReceivePairing`,
  `CompletePairing`; `vaultapp.Bindings`, for a scanned code `vaultapp.Mobile`).
- PR-11 (pairing window, OI-39): the server accepts a pairing request (`CreatePairing`, step 2) for an account only
  while the account's pairing window is open. A device of the account opens it through its session
  (`OpenPairingWindow`, privilege `account.write`) when the user starts "add device" (step 0): CLI
  `symbolon pair --accept`, the apps' "Gerät hinzufügen". The window lasts 10 minutes and takes at most 8 requests;
  opening it again renews it and starts the count from zero (requests of the earlier window no longer count). A
  completed pairing closes it, as do disabling and deleting the account. Without an open window `CreatePairing`
  answers `PermissionDenied` and N reports `sync.ErrNoPairingWindow` ("start add device on a device of the account
  first"). Purpose: anyone who knows an account id could otherwise keep the account's 8 pairing places occupied
  from many addresses (a botnet beats the per-address limits) and so block every pairing. Access control only: the
  window grants nothing, PR-1…PR-6 stay the security argument, and a malicious server can ignore it (it can refuse
  pairings anyway). Flows without an existing device are unaffected: recovery (§4), joining with a passkey or
  security key (§2.1, 07 KS) and machine requests (§10) never use `CreatePairing`. Residual: during an open
  window an attacker who probes all the time can still use up its 8 requests; the user then starts "add device"
  again, which opens a fresh window. Rejected alternatives: proof of work on `CreatePairing` (costs weak phones
  more than a botnet, needs tuning, and only slows a determined attacker) and opening the window per pid after E
  typed the code (E would have to type the code before N uploads U, which reverses PR-5 and gives whoever sees the
  code a race against N). Machine requests (`CreateMachineRequest`) have a window of their own (§10 MA-7, OI-301).

### 3.1 Head confirmation of a device that joined without pairing (formal finding F1)

A device U that joined through a PRF passkey, a security key or a recovery code learned the account log from the
server only. A removed authority colluding with the server can show U a forked or rolled-back log in which that
authority is still active and hand U an attacker-chosen AK (M4 L1, L2). U therefore starts **unconfirmed** (07 §4) and
gets its head confirmed by a device the user holds:

```
Unconfirmed device U                                     Confirming device D (active device authority, user present)
 1  c = code (A10); K_c = HKDF(c, empty, LABEL("confirm"), 32); cid = HKDF(c, empty, LABEL("confirm-id"), 16)
    Q = { confirm: cid, account, authority: kid(U), entry: hash of U's add-authority, head: U's account HWM }
    upload Q, mac_q = MAC(K_c, "confirm-request", Q); then show c
                                                          2  user types c; D derives K_c, cid; fetches Q, mac_q
                                                             CF-1 verify mac_q; Q.account = own account
                                                             CF-2 Q.entry and Q.head are in D's validated log
                                                                  (same hashes); otherwise U sees a fork or an
                                                                  old state: D shows a fork alarm and stops
                                                             show "Confirm device <name>, added by <authority>?"
                                                          3  head_D = D's account HWM (≥ Q.head)
                                                             env = SC(D → U, ctx {op: "confirm", account, entry: Q.entry},
                                                                      {head: head_D, handover: Handover})
                                                             mac_r = MAC(K_c, "confirm-response",
                                                                 {confirm: cid, account, authority: kid(U),
                                                                  sender: kid(D), head: head_D, envelope: H(env)})
                                    ◄──server──             upload {env, mac_r}
 4  CF-3 verify mac_r; fetch the log up to head_D; it must extend U's own copy (FR-2); env.sender is an active device
    authority at head_D; open env (SC-1…SC-6); merge the handover; U becomes confirmed
```

- CF-4: the confirming device is chosen by the user by typing the code; a notification alone does not confirm,
  because in a forked view the removed authority itself may be an active device that would confirm.
- CF-5 (full-loss recovery): if the user has no other device, U shows the complete authority history of the presented
  log (every addition and removal with authority names, kinds and dates) and requires an explicit confirmation by the
  user ("I recognise this history"). This residual case is a known limit (00): the presented history may be a fork,
  after its own addition, by an authority that was removed later (formal finding F2), so the display must make every
  authority that was ever removed stand out and recommend recovery only from a device or code that the user still
  controls.
- CF-6 (optional, best effort): U MAY store the latest account head hash in the passkey's WebAuthn `largeBlob` and
  refuse logs that do not extend it.
- CF-7 (phase 4, 20 TL-10): before CF-5, U scans the transparency log from the first leaf and shows the verdict for
  the presented log (logged exactly, and with configured witnesses covered by fresh co-signatures); a transparency
  alarm blocks the confirmation.

## 4. Recovery with a code (review C1, A10)

1. The user enters server origin, account handle, the account's RP ID (from the recovery sheet; default
   `symbolon.space`, 02 RI-3) and a code on a fresh client; CD-1…CD-4 are checked locally. The device pins that RP ID
   until a confirming device's handover replaces it (step 8, 07 HO-5).
2. The server (rate limited, unauthenticated) returns the account id, the account log and the `ak` envelopes addressed
   to recovery authorities.
3. The client validates the log (LV, AL). It SHOULD show the account fingerprint and ask the user to compare it with
   the printed sheet (RC-K2).
4. For every active recovery authority it derives the seed from the code (RC-K1) and compares the kid (at most 16
   derivations). No match: "code not valid for this account".
5. AB-2: verify `bind` against the account id, the genesis entry hash and the record's `at` in the presented log.
6. Open the `ak` envelope of the newest entry that addressed this authority (AK-3); check `ak_commit_e`.
7. Create a device authority D and a session key; authenticate to the server with a sign-in signed by the recovery
   authority R that certifies D's session key (§17). Append `add-authority(D)` signed by R (envelope `R → D` naming
   that entry) and register D with `RegisterAuthority`. D is unconfirmed.
8. Head confirmation (§3.1) by another device of the user, or CF-5 if there is none.
9. **Pre-rotation sync (§6 step 1, OI-83):** D validates every org log in which the account holds rights; their
   positions are `P` for the re-anchoring (03 AN-2). A device that joined without a handover (CF-5, or the
   emergency secret, 12 EA-25) holds no org pins: it pins the orgs its account recorded in the personal vault
   (07 §2, PN-4) before it syncs any vault, so that it can also read org-owned vaults. An org log the server no
   longer serves to the account (removed from the org, RV-3) or that waits for an anchor (AN-1) is left alone;
   any other failure stops before the rotation, and a later run completes the recovery. Then append
   `remove-authority(R)` signed by D; optionally `remove-authority` for authorities the user marks as lost;
   `rotate` signed by D (reason `recovery`, AL-6), and revoke R at the server (`RevokeAuthority`, which ends R's
   sessions) right after the rotation is uploaded, before the re-anchoring (RV-5). Then continue with §6 steps 4–6. Until step 9 completes, R stays active; the UI shows "recovery in
   progress".
10. Offer a new code set if fewer than 4 codes remain, and a passkey registration. All remaining devices are notified.

A stolen code is a full authority: it can add a device and remove all others. This is stated in 00 (known limits).

## 5. Account-log fork resolution

1. A client detects a fork (FR-2) and stops writes for the account (FR-4). It shows both entries at the first
   differing seq with signer names and times.
2. The user picks the branch to keep and enters a recovery code. The client derives the recovery authority (§4 steps
   4–6 on the chosen branch; the authority must be active on it and at the fork point, AL-9).
3. If the current device is not an active device authority on that branch, the recovery authority first appends
   `add-authority` for it.
4. The client appends `resolve-fork(abandoned)` signed by the recovery authority, with `abandoned` = the abandoned
   branch's entry at the first differing seq, then `remove-authority` for every authority that signed entries of the
   abandoned branch (pre-selected, the user confirms) **and for every authority that a branch the device leaves lists
   as removed and that is active on the kept branch** (its own copy, and the abandoned branch as served to it, which
   the client fetches and validates; formal finding F3), all signed by the recovery authority, then `rotate` (reason
   `fork`), then §6 steps 4–6. Clients on the abandoned branch accept only a resolution that carries their removals
   over (FR-5). Authorities removed on the branch the device leaves stay distrusted (FR-5: no AK is sealed to them,
   entries they sign and AKs they deliver are refused). Implemented in `account.Device.ResolveFork`
   (`ResolveParams.Abandoned`). Residual: if the server withholds the abandoned branch's removal from the resolving
   device too, its rotation seals to the removed authority (00, known limits; F1/G7 class).
5. Clients on the abandoned branch never switch on sync: they stop (FR-4), show both entries, and switch only when
   their user accepts the resolution on that device and the conditions of FR-5 hold against their own copy (a
   resolution signed by an authority removed on their branch, or carrying entries of such an authority, is refused).
   Clients of other accounts that pinned the account on the abandoned branch stop its pin (FR-2) and move it only
   when their user accepts the resolution under the same conditions against their copy of the pinned branch, after
   asking the account's user out of band (03 FR-12; CLI `symbolon contact fork <name> [accept]`, desktop: view
   „Kontakte“).

Writing a resolution (OI-66, `sync.Engine.PrepareResolution`, `sync.Engine.PublishResolution`, `symbolon fork
resolve`): the kept branch is always the one the server serves, because the server appends only to its head. A
device that stopped on the abandoned branch resolves on its own copy (07 CS-13) and switches: the switch is
recorded (Switch) in the state write that moves the mark to the kept branch, after the resolution's account entries
are uploaded. A device on the served branch resolves a fork another device reported with that device's branch,
which the server never serves: the other device writes it to a file (`symbolon fork export`), and the resolving
device validates it by replay and takes the fork point from it. The client pre-selects every authority active on
the kept branch, other than itself, whose signature is on an abandoned entry, and asks for each (step 4). It refuses
a code whose recovery authority the abandoned branch removed or that an earlier switch distrusts (FR-5 would refuse
the resolution there) before it signs. The personal vault log comes from the server, validated against the kept
branch. The upload uses the journal of §18 and the server-side revocation of RV-5; then §6 step 5 follows.

Pre-rotation positions of a device that switches (03 AN-2, §6 step 1, OI-271): its marks are positions of the
abandoned branch, which AN-2 cannot use against the kept one. Before the user is asked, `PrepareResolution`
validates against the kept branch (at its head, before the resolution) every org and vault log the client state
holds a mark for, the personal vault included, and takes the last served head of each such vault's head chain
(`GetHeads`); it records these positions with the abandoned entry in the client state (`kept`, 07 CS-13a). A log
that does not validate against the kept branch (or that the server no longer serves to the account) gets no
position and stays as before (FR-6, FR-9). In the state write that records the switch the device makes them its
pre-rotation positions: the switch record carries the head marks (`heads`); after the account sync of the same
operation, each kept log position becomes the log's mark when that position holds the mark the device had (after
FR-9 dropped the device's own entries of the abandoned branch from it, reported as dropped), and the kept branch's
log validates up to the position against the account log before the resolution; otherwise the log keeps its mark
(FR-6, FR-9 as before). A head chain is accepted up to a head mark of the newest own switch against the account log
before the resolution (those heads were served before the rotation was, so they are pre-rotation objects of AN-2,
signed with an identity that was current then), heads after the mark as usual (AN-1); AN-2's comparison of the head
chain starts at the mark. The chain is accepted as a whole: when a head after the mark waits for an anchor, the
device keeps its accepted head and blobs, the part up to the mark is not accepted either. The resolution's rotation
then anchors them on this device's next steps (§6 step 5: empty head in the personal vault, org anchors, vault
rotations and empty heads), and the device writes at once. Heads or entries signed with the kept branch's identity
that appear after the recorded positions are not anchored (AN-2: possible forgeries by a removed authority,
`logs.ErrStaleIdentity` or `logs.ErrAnchorPending`); the resolution still completes and the re-anchoring shows
them (§6 step 5), and a later write of the account at a position after the rotation (a device that stayed on the
kept branch) anchors them as for any rotation. Until then the device keeps its accepted head and can read it.

Crash between upload and state write (RB-4, OI-271): a process that dies after the resolution's account entries
reached the server and before the state write that records the switch leaves a journal (§18) whose saved device
state holds the new AK, a client state on the abandoned branch, and no envelope for the resolving device (AL-6).
On the next open the client looks for a journalled `resolve-fork` before it compares the served log with its mark
(`devicelayer.ResolutionLog`): if the client state still holds the kept positions recorded for exactly that
resolution's abandoned entry (07 CS-13a: this device prepared it on the abandoned branch and has not recorded its
switch) and the served log (validated from genesis) holds every journalled account entry at its seq, it restores
the journal's device state against the served log (not against the copy), records the switch with the kept
positions exactly as `PublishResolution` does (`sync.Engine.RecoverResolution`; the switch consumes them, so it is
never recorded twice), uploads what the journal holds and the server does not (envelopes, wraps, personal-vault
entries) and re-anchors (§6 step 5). The resolving device never runs `fork accept` for its own resolution. A
journal whose resolution the served log does not hold is kept (RB-4); the device then stays stopped on the fork.

### 5.1 Vault- and org-log fork resolution (03 FR-6…FR-11, OI-16)

1. A member's client detects a fork of a vault or org log (FR-6) and stops using the log. `symbolon vault fork
   <vault>` (`symbolon org fork <org>`) shows the first differing seq `f`, both entries with their signer accounts
   and the heads of both branches (for an out-of-band comparison with other members, FR-11).
2. An admin of the vault (an owner or admin of the org) whose device stopped on the abandoned branch A resolves on
   that device: `symbolon vault fork resolve` (`org fork resolve`). Only the branch B the server serves can be kept
   (FR-7). The client fetches B from genesis and validates it, takes A from its copy (07 CS-16) and checks that its
   account holds the rights on both branches (FR-8 (ii), (iii): the resolving role after `f − 1` and at B's head, and
   not reduced by A; `LogFork.CanResolve`) **before** it shows anything to confirm: an account that may not sign the
   resolution is refused without being asked (OI-218). It shows every entry of A from `f` on, the accounts whose
   rights A reduced and A's other restrictions (ended break-glass setups; a raised threshold, tightened policy keys,
   members and managers removed from groups), what B lacks of them (the carry-over), the heads that count again on B
   (FR-10) and the objects of B that a superseded identity of the own account signed (03 AN-2), and asks the user to
   confirm. It may ask more than once: again when B or its heads show something new (04 HD-12).
3. The client appends to B `resolve-fork(abandoned = A's entry at f)` signed by the own identity (org: in the quorum
   format; when B's or A's threshold is above 1 it becomes a relay proposal, QU-5, and the carry-over follows as
   separate changes by B's admins after the approvals), then the carry-over (FR-7: `revoke` or `set-role`,
   `end-breakglass`; `remove-member` or `set-role`, `set-group`, `set-policy`), then in a vault log a `rotate` to a
   new epoch with envelopes for B's principals (VL-5) and the keyring wrap. Then it accepts its own resolution
   (FR-8, step 4) on this device.
4. Members on A run `symbolon vault fork accept` (`org fork accept`): the client shows both entries at `f`, their
   signers, every entry of A from `f` on, the reductions and other restrictions of A and the accounts that held
   rights only on A (and B's quorum entries below a threshold A raised), the heads that count again and the objects of a
   superseded own identity as in step 2, asks, and switches only under FR-8. The
   vault's head state is dropped (FR-10), the keys of B are loaded and the vault is synced again. A member never
   switches on sync.
5. Members on B see the `resolve-fork` as an ordinary entry; nothing changes for them.

After an account-log switch (§5 step 5), the switching device drops its own entries of the abandoned branch from
its vault- and org-log copies under FR-9 when it syncs those logs (typically the re-anchorings of §6 step 5 that A's
rotation appended) and re-validates them from the position before. A log whose abandoned suffix FR-9 does not cover stays
stopped; the device's user resolves it as in steps 2–4 if the account is an admin there, otherwise an admin does.

## 6. Removing an authority and compromise rotation

1. **Pre-rotation sync:** validate the account log and every org log, vault log and head chain in which the account
   holds rights; record these positions `P` (needed for AN-2). A client that stays open syncs again right before the
   rotation: what another own device wrote since its last sync would otherwise count as written after `P`.
2. Append one or more `remove-authority` entries (AL-4).
3. Generate `AK_{e+1}`, the identity seed of epoch `e+1` and the next personal TK and store the `ak-prev` wrap, the
   identity wrap and the keyring wrap of the new personal TK: before the entries, because the other devices need them as
   soon as the rotate is in the log. Wraps of a rotation that never arrives stay unused (RB-3). Append `rotate` (AL-6),
   signed by the acting device authority and the new identity, then store the `ak` envelopes (naming the rotate entry)
   for all remaining authorities except the acting device.
4. Append the personal vault `rotate` (empty envelopes, VL-2) signed by the new identity. Then revoke every removed
   authority at the server (`RevokeAuthority`: it ends the authority's sessions and removes its passkey credentials),
   before step 5 (RV-5).
5. **Re-anchor (AN-2):** first, in every org log where the account is owner or admin, append `anchor` (the entries
   of org-owned vaults reference org-log positions, VL-7, which wait for that anchor, AN-1); then, in every vault
   where it is admin, append a vault `rotate` (new epoch and envelopes; a rotation by the new identity is also the
   anchor); in every vault where it has write but not admin, and in the personal vault (whose log step 4 anchored),
   write an empty head (HD-8). Before each, compare with `P`; on a difference signed by the old identity that no
   other own device has anchored since, stop for that log and show it (`logs.ErrStaleIdentity`). In the personal vault the device then writes no empty head,
   shows it and goes on with the other logs; those heads wait until the device that signed them, or one that accepted
   them before it learned of the rotation, has adopted the rotation and anchors them on its next sync (AN-1, RV-2a, 07
   CS-13b). `P` is the device's persisted high-water mark per vault log and head chain (for a head chain
   the head mark of the device's own switch when that is later, §5): a sync never moves it past objects that wait
   for an anchor (AN-1), so it is the position validated before the rotation also when a re-anchoring is resumed
   after a restart (OI-37; the CLI checks vault-log entries with `logs.StaleSince` and heads by the epoch of their
   author position).
6. Old keyring wraps stay readable through the `ak-prev` chain and are re-wrapped lazily.
7. **Other devices** of the account see the `rotate` when they sync the account log and refuse writes until they hold
   the new AK (`account.ErrAKOutdated`): they open the envelope of the newest entry that delivers an AK to them (AK-3:
   the rotate's signer, naming that rotate, `ak_commit` of the new epoch; `Device.AdoptRotation`), store the new AK
   cache (AK-5) and load the new identity from its wrap (ID-K1). A device that holds only the newest AK (paired or
   joined after a rotation) walks the `ak-prev` chain back (AK-4, `Device.LoadAKChain`) to open older keyring
   wraps (`Device.OpenKeyring` tries every AK epoch it holds). The sync engine does both on its own (OI-31): an
   account sync that leaves a device without the AK of the log's current epoch fetches the device's envelopes,
   tries each of them against the newest delivery (the server's log position of an envelope is not trusted),
   loads the new identity and, in a full sync, the new personal keyring; `LoadKeyring` walks the `ak-prev` chain
   before it opens keyring wraps. A withheld or altered envelope fails the sync (`logs.ErrEnvelope`) and adopts
   nothing.

Uploads and failures of steps 2–4 follow §18 (pending entries, lost races, a lost personal-vault rotate).

Admins of shared vaults in which the account is a member see the rotation (reason `removal`, `recovery` or `fork`)
when they validate the member's account log; their clients SHOULD rotate those vaults, because the removed authority
held the member's TKs. Grants and rotations always use the member's current identity.

## 7. Further account operations

- **Add a PRF passkey:** as §1 step 3, signed by any active authority.
- **New recovery-code set:** append 8× `add-authority` (new `set`), then `remove-authority` for the old codes and
  `rotate` (reason `scheduled` is acceptable because the old codes were not used; the rotation is still required by
  AL-4). The new set always replaces every active code (at most two sets are ever derived against, RC-K2); an account
  without an active code only adds the set, without a rotation. Old and new codes are active together until the
  removals, so the client refuses before signing anything when the active authorities plus 8 would exceed 64 (AL-2),
  and while a recovery is in progress (step 9 first). As at account creation, the user prints the sheet with the
  account's RP ID (RC-K2) and types one code back before anything is uploaded (CD-1…CD-4); the removed codes are
  revoked at the server after the upload (RV-5). Implemented in `account.Device.ReplaceRecoveryCodes`
  (`account.ErrAuthorityLimit`) and `symbolon recovery-codes new`. A client that shows the codes before it signs
  (the desktop app, whose dialog may stay open while other calls run) generates an unsigned `account.RecoverySet`,
  checks first that it could be signed now (`CheckRecoveryCodes`), and signs it with `ReplaceRecoveryCodesWith` only
  after a code was typed back; the codes leave the client's core once, three wrong codes, a cancel or the lock wipe
  the set, and nothing reaches the disk before the signing.
- **Remove a login-only credential:** `remove-credential`, no rotation (AL-8); after the upload the client removes
  the credential at the server (`RevokeCredential`, RV-6).
- **Raise the minimum format version:** `set-min-version` after a forced migration (R6).

## 8. Sharing

- **To a person:** the sharer obtains the recipient's `AccountRef` from a pin, from an org log (OL-4) or by handle
  lookup (then pinned `tofu`; the UI asks for a safety-number comparison). It validates the recipient's account log
  from the genesis kid and takes the current identity. It appends `grant` (VL-3) with an envelope carrying all epochs.
  The recipient validates the vault log, the signer's admin role and opens the envelope (VL-6).
- **A single item:** the client creates a shared vault, moves the item into it (tombstone in the source vault) and
  grants as above.
- **To a group:** the client expands the group from the org log (OL-3) and appends one `grant` per member with `via`.
  Pins per OL-4 are required.
- **External people:** share links (§12).

### 8.1 Phase-2 details (AP 2.5, implemented in `core/sync`, `server`, `cmd/symbolon`)

- SH-1 (server access mirror): the server cannot verify signatures. It keeps a mirror of vault and org membership
  that the clients set from the entries they append (`SetVaultMember`, `SetOrgMember`, `SharingService`); the mirror
  decides only who may read and write which opaque bytes. Clients trust nothing but their validated logs. Org roles
  in the mirror: `owner` and `admin` (append to the org log, change the mirror, create
  invitations), `manager` (a member that manages a group in the org log: may append, OI-43), `member`, and
  `invited` (redeemed an invitation, not admitted yet). The client that appends an org entry sets the mirror role
  that the validated log implies for every account whose role the entry changes (`add-member` → `member`,
  `set-role` → the new role, `set-group` → `manager` or `member` for managers added or dropped, `remove-member` →
  removed); these are follow-ups (SH-9). A manager may append any bytes (the server cannot tell a `set-group` from
  other types); a wrong entry stops the org log for everyone (FR-6), the same trust admins already have.
- SH-2 (linking, consent): another account's log is readable only for co-members of a vault, for accounts both
  admitted to an org (mirror role other than `invited`), for the owners and admins of an org to which the account is
  invited (they compare its safety number before they admit it), and for the authors of entries and heads in the
  caller's vaults and orgs (a removed member's objects stay verifiable). Org membership in the mirror starts only
  with a redeemed invitation; a vault admin may add an account to the mirror only if both are admitted members of a
  common org whose IdP gate admits the admin's session (24 IP-14; or the account is a member of that vault already). An account therefore cannot be linked to a
  stranger without the stranger's consent; an emergency setup links only accounts that are connected already (12 EA-33). An invited account reads only the org log's genesis and the owner's
  account log (the genesis author); it is not linked to the admitted members and cannot be added to a vault, so a
  leaked or redeemed-but-refused invitation reveals neither the member list nor the members' account logs (OI-44).
  Between admitted members the reads stay: any admitted member may share a vault with any other, and sharing needs
  the recipient's account log (SH-5), so narrowing them would not hide the logs but only cost round trips.
- SH-2a (former co-members, OI-59): two accounts *share* while both are mirror members of one vault (any role) or both
  admitted members of one org (role other than `invited`). When they stop sharing (the last such membership of either
  ends: a vault membership is removed, an admitted org membership is removed or turned into `invited`), each keeps
  reading the other's account log, but only its **prefix up to the cut-off**: the entries whose seq is below the number
  of entries the log had at that moment. Nothing written later (devices, rotations, recovery changes) reaches a former
  co-member; no new information flows, and the consent was given when they shared. The vault and org logs of their
  common vaults and orgs keep naming the other account (a `grant` or `add-member`, VL-3 resolves the grantee's log even
  after a revoke), so without the prefix a fresh device of a remaining member could not validate them (fail closed).
  Exact moment (race-free): the server records the cut-off in the transaction that removes the membership, after it has
  serialised (a) every other end-of-sharing check (one lock), so that of two concurrent removals that end the sharing
  only together the later one sees the earlier and records it, and (b) the appends to both account logs (a lock per
  account log), so that an append in flight is either counted or waits until the sharing has ended and no entry a
  co-member could read while they shared lies beyond the cut-off. A cut-off only grows: accounts that share again read
  each other's whole log under SH-2 (normal rules), and when they stop again the cut-off moves to the new length. Where
  SH-2 gives the whole log for another reason (an author in one of the caller's vaults or orgs, an account invited to an
  org the caller administers), that wins. A deleted account is governed by AD-5 alone (its cut-offs are dropped).
  Memberships that ended before the server recorded cut-offs have none. `GetPeerAccountLog` marks a
  prefix as `truncated`; the flag does not say whether the account's log continued, and clients validate what they
  receive without relying on it (03 VL-3a). A malicious server can serve more than the prefix (a privacy breach of data
  it holds anyway; the client validates it as usual) or less (fail closed). An account that never shared with a former
  member (it joined a vault after the grantee had left it) reads the prefix of SH-2b instead.
- SH-2b (vault history, OI-80): when an account's mirror membership of a vault ends (any role) while other members
  remain, the server records the **vault cut-off** of (vault, account): the number of entries of the account's log at
  that moment. Every current mirror member of that vault (any role, also one that joined later and never shared with
  the account) reads the account's log up to its vault cut-off. The vault log names the account anyway (its `grant`
  and `revoke`; VL-3 resolves the granted bundle, which the account's log held before the membership ended, so it lies
  below the cut-off), and the account consented to the vault's members, present and future, by being one of them;
  who joins later is decided by the vault's admins under SH-2's consent between them and the joiner. Exact moment
  (race-free, as SH-2a): the server records the vault cut-off in the transaction that removes the membership, after it
  has taken SH-2a's end-of-sharing lock and then the lock of the account's log (the same locks, in the same order), so
  an append in flight is either counted or waits until the membership has ended, and no entry a member of the vault
  could read while the account was a member lies beyond the cut-off. A vault cut-off only grows: an account that
  becomes a member again is read in full under SH-2, and when it leaves again the cut-off moves to the new length. A
  reader that leaves the vault loses that vault's cut-offs (it keeps any SH-2a prefix of its own); the cut-offs go
  with the vault. Org logs need no such rule: `add-member` carries the member's `AccountRef` and is validated without
  the member's log, and a member that signed org entries stays readable as an author (SH-2).
  **Readable prefix.** For a caller C and another account A that SH-2 does not let C read in full (no co-member, no
  author, no invited account of an org C administers, not deleted under AD-5), C reads the entries of A's log whose seq
  is below U = the maximum of C's SH-2a cut-off for A and A's SH-2b cut-offs in every vault of which C is currently a
  mirror member; without any of them A is invisible to C (`NotFound`, like an unknown account). Each cut-off is a
  length of the same log, so the prefixes are nested and the maximum is their union. `GetPeerAccountLog` marks such a
  prefix as `truncated`; full reads under SH-2 or AD-5 win and are not marked. Deleted accounts: AD-5 alone decides
  (the vault cut-offs of a deleted account are dropped with its SH-2a cut-offs); its readers are the members of every
  vault and org the account was ever a member of, a superset of SH-2b's readers, so the rules agree on who reads and
  AD-5 lifts the limit (as for SH-2a). Memberships that ended before the server recorded them have no vault cut-off and are not
  backfilled: the server kept no log lengths at removal, and the timestamps it kept (`created_at` of log entries, the
  audit trail) are transaction start times that do not order an append against a concurrent removal, so a derived
  cut-off could include an entry written after the end or omit one a member read before it. A later member of such a
  vault cannot validate its log on a fresh device (fail closed, as before OI-80) until the vault log is compacted
  (OI-3). A malicious server can serve more than the prefix (a privacy breach of data it holds anyway, validated as
  usual, 03 VL-3a), less (fail closed: `logs.ErrMalformed` under VL-3 on a fresh device, `sync.ErrRollback` below the
  high-water mark) or put an account into a vault's mirror to make it a reader (it can serve the log to anyone
  anyway); none of it gives it a security effect.
- SH-3 (invitations): an org admin creates a 16-byte random secret; the server stores
  `H(LABEL("org-invite") ‖ secret)` (at most 32 open per org, valid 7 days, redeemable once). The invitation the admin
  hands over out of band is the text `symbolon-org:` ‖ lowercase unpadded base32(org id ‖ genesis entry hash ‖
  secret). The invitee pins the `OrgRef` from the invitation (PN-4: a server-made org or another genesis is
  refused), redeems the secret (it becomes a mirror member and can read the org log) and pins the owner named by the
  genesis (`tofu`); its mirror role is `invited` (SH-2). Redeeming again is refused, but a client whose first answer was
  lost joins when the server lists it as invited. An admin lists the accounts that redeemed and are `invited` (a hint), compares
  their safety numbers and appends `add-member` (role member), then moves the mirror role to `member` (a follow-up,
  SH-9). Admins are made with `set-role` in the quorum format (OL-6, SH-10).
  **Joining again.** A device that knows the org's log from an earlier membership gets less than its high-water mark until
  the admission. If the server serves exactly the pinned genesis and lists the own account as `invited`, the client reports
  that it waits for the admission (`sync.ErrInvited`) instead of a rollback, on every run. The claim is not trusted: the
  org and its vaults stay unusable, copy and mark stay as they are, a higher position that another own device reports
  becomes the mark (07 XC-2), and a log served later must contain the mark (03 FR-2). A server that claims it for good
  gains what it gets by refusing the log. Every other short log is a rollback.
- SH-4 (pins, PN-1): an account whose log a client validates only because it signed or authored something is pinned
  as `seen` (kept for key-change detection). An explicit contact, a grant to the account and the owner of a joined
  org become `tofu`; a compared safety number `verified`. OL-4 counts only `tofu` and `verified` pins (and the own
  account): a membership established by an account the user never accepted gives no key material.
- SH-5 (grant): within one operation the client loads the vault's keys (all epochs, ErrNoKey if one is missing),
  validates the recipient's log from the pin (a different genesis kid is `crypto.ErrKeyChanged`: sharing stops until
  the user compared the new safety number and re-pinned), builds `grant` with the recipient's current identity and the
  envelope `SC(identity → bundle, ctx tk, {first: 0, tks})`, validates the entries on a scratch copy of the vault log,
  then sets the mirror membership, appends the entries and stores each envelope addressed to the recipient account
  (`PutVaultEnvelope`, with the seq of its entry as a hint). For org-owned vaults `org_ref` is the org log's head.
- SH-6 (keys of a shared vault): a client loads every TK of a vault it can open: keyring wraps of the own account
  (TK-2: vaults it created and epochs it rotated as admin; the keyring wrap of a new epoch is stored **before** the
  entry that commits to it, so that no failure can lose a TK) and the envelopes addressed to the own account that a
  `grant` or `rotate` of the validated log references by hash (an envelope served under another entry is ignored).
  Envelopes sealed before the own account rotated open with the identity of their epoch, whose seed the client
  reads from its identity wrap with the AK of that epoch (AK-4). An envelope that matches its reference but does not
  open (`logs.ErrEnvelope`) or whose TK fails `tk_commit` (`logs.ErrTKCommit`, H4) stops the operation.
- SH-7 (key change inside a vault): a vault log names the genesis kid of every principal (VL-3). While the server
  serves another genesis for a principal, not even a `revoke` of it can be validated: the vault is unusable until the
  key change is resolved. This is intended (PN-3: a changed genesis for the same account id is an attack or a
  re-created account).
- SH-8 (names): logs carry no names. Org, group and contact names are records in the personal vault of each user;
  the name of a shared vault is a note inside that vault (members read it).
- SH-8a (names of own devices and security keys): the account log keeps the name an authority was added with, encrypted and
  signed (AL-2); no entry changes it. A name the user gives later is a note in the personal vault with the tag
  `symbolon:authority-name` and the field `authority-id`; its title is the name, trimmed, NFC, at most as long as one in the log.
  Every confirmed device can write it, a stolen one too, so it is display data only: lists show the name of the log beside it
  ("added as"), a removal names both before the user confirms, and warnings about an authority name only the one of the log. A key
  that only unlocks a device has its name in the sealed copy of 07 KS-9.
- SH-9 (follow-ups, OI-45): the server-side effects that must follow an appended org- or vault-log entry but are
  not part of it (the TK envelopes a `grant` or `rotate` references, the mirror changes of the accounts an entry adds,
  removes or promotes) are follow-ups. The client persists them in its state (07 §2 `outbox`) before it uploads the
  entries, performs them in order after the upload and removes each one done, also when the log then waits for the
  anchor of another account (03 AN-1): the entries are stored (04 SY-9), and a removed member would otherwise keep its
  server-side role until that anchor. An envelope is kept as sealed: the
  entry references its hash, and HPKE is randomised, so a re-sealed envelope would not match. `Resume` completes
  the follow-ups an interrupted operation left: for each, the log it follows is synced and validated, and the
  validated copy alone decides: the entry is in the copy → perform it; another entry holds its position → the entry
  never landed (a lost race or a failed upload), drop it; the copy ends before the position → keep it. A mirror change
  whose role is not the one its account holds at the end of the copy is dropped as well: a later entry changed the
  role and brought its own mirror change, which the old one would undo. So is an envelope whose recipient a later entry
  removed: the server refuses it, a new grant brings its own, and it must not hold back the envelopes of the others. A log that
  fails to sync or a follow-up the server refuses keeps its follow-ups (in order) while the others complete. The envelopes
  of a vault and the roles in its mirror do not hold each other back: a refused envelope must not keep the access of a
  removed account. The server takes an envelope only for an account with a role. If it refuses one, the client sets the
  recipient's role to the one after the last entry of the validated log and sends the envelope once more: another admin may
  have settled the mirror for the same position, or this client did so while the server showed an older log. A vault log
  that waits for the anchor of another account (03 AN-1) and otherwise passes the checks of a re-anchoring (AN-2) gives
  away the envelopes of the own entries it holds, but only to a recipient that is a principal both in the usable state
  before the waiting entry and after the last entry: that recipient may need the envelope before it can write the
  anchor. Its other follow-ups except those of the vault mirror (below) wait with it.
  The client sends the entries and their follow-ups in one request if it can (04 SY-12): the server then does both or
  neither. Repeating a follow-up is harmless (recipients find envelopes by the hash in the entry; mirror changes are
  idempotent). A grant whose envelope upload failed therefore no longer needs a revoke and a new grant, and a
  rotation whose envelopes failed no longer needs a second rotation. The vault-mirror membership of a new grantee
  is set before its entry (it lets the grantee read the vault and its envelope). Every change of
  the vault mirror names the log position its role comes from (RV-9): the grant the last entry before its own, a
  follow-up after the upload its entry, `Resume` the end of the copy that decided it. If the server refuses a follow-up
  because another admin set the role from a later position, the operation ends with `sync.ErrMirror`: its entries are
  stored, it is not run again, and `Resume` settles the mirror by the log. The follow-ups of the vault mirror
  (`vault-mirror`, RV-9) are neither dropped when their entry never landed nor kept back while the log waits for an anchor.
  They set the role after the last entry of the valid log, waiting entries included: the anchor may be the one of an
  account that an operation lowered in the mirror, and the server takes it only from an admin. The CLI
  resumes on every run. Implemented in `core/sync` (`Engine.Resume`, `Followup`).
- SH-10 (org roles, OI-43): an owner or admin makes a member admin or owner, or demotes it, with `set-role`, and
  removes an owner or admin with `remove-member`, both in the quorum format at threshold 1 (OL-6, `Engine.SetOrgRole`,
  `Engine.RemoveMember`); it names group managers in `set-group`, and a manager changes the members of its group
  with managers unchanged (`Engine.SetGroup`, OL-3). CLI: `org role <org> <member> owner|admin|member`,
  `group set <org> <group> <member>… [--managers <member>,…]` (without `--managers` an existing group keeps its
  managers).
- SH-11 (consent to a vault, OI-325): being granted a vault does not make a client use it. A device uses a vault only
  if its owner is accepted: the own account, an account pinned `tofu` or `verified` (PN-1; `seen` does not count), or
  a pinned org (PN-4). There is no second list: the acceptance is the pin of the owner and covers all of that owner's
  vaults, now and later. The owner of a vault never changes (it is named in the genesis, VL-1).
  - **Before the acceptance** the client reads only the served vault log, to learn the owner. It loads no key, accepts
    no head and keeps nothing (`sync.ErrNotAccepted`; the state stays as it was, 07 CS-22). The vault is in no list,
    search, autofill, export, health check, SSH agent, agent secret or notification of items, and other vaults
    sync as always. The gossip of another own device about it is skipped (07 XC-2).
  - **The question.** The client lists such vaults separately and says so where the user looks for vaults, not on
    every run (any server could cause that). It shows the owner's account id and safety number and the own role, from
    the validated log (`Engine.VaultOffer`), and no name from inside the vault. For the vault of an org that is not
    pinned nothing can be validated: it is shown as a claim of the server, and the way in is an invitation (SH-3).
    An acceptance counts only for the genesis that was shown (else `crypto.ErrKeyChanged`); it writes the contact
    record first and the pin second, so that one that breaks off in between still reaches every device.
  - **Declining** needs no record: the vault keeps waiting. The owner or the server can list any number of vaults, so
    a client describes them in pages and offers the next one; a vault whose log does not grant the account a role is
    not counted, so that empty ones cannot push a real one out of sight.
  - **Other devices.** The contact record in the personal vault (04 IT-15) names the account and its genesis. Every own
    device pins the recorded accounts as `tofu` after it synced the personal vault and before it syncs a shared one
    (`Engine.AcceptRecorded`), so one acceptance is enough, also after a recovery without a handover. A pin of the
    device wins over a record: a record with another genesis changes nothing (PN-3), and a record without a genesis is
    only a name. A key change that the user accepts on one device (PN-3) also corrects the
    record, or a device without a pin would accept the old key. The state `verified` is not carried: each device compares for itself. Who can write the personal vault
    can accept for all devices; that is an own device, and it could share or read everything anyway.
  - A pairing or confirmation handover carries the pins of the giver, which are merged before its vaults are compared
    (07 HO-2).
  - Only actions of the user raise a pin to `tofu`. The automatic release of a break-glass request (15 BG-5) does not
    make the responder a contact.
  - **No way around it.** `core/sync` applies the rule in every engine; a caller cannot switch it off. A machine asks nobody: its engine
    runs on the account log of its trust anchor, so the vaults of its owner count as own ones, and any other vault is
    refused (`machine.ErrTrust`, 07 MS-1).

## 9. Removal from a vault and epochs

1. The admin appends `revoke` (VL-4) and, in the same operation, `rotate` (VL-5) with envelopes for all remaining
   principals; both name the end of the head chain (03 §5.1), in the order of RV-9. An operation that breaks off in between is completed (RV-7).
2. New revisions use the new epoch and fresh IKs (IK-1, IT-6). Old revisions stay readable for remaining members
   through their copy of old TKs.
3. The UI lists items the removed principal could read ("should be changed"). G7 covers only new data. An SSH key
   (09 SA-17) is listed with key type, SHA256 fingerprint and its authorized_keys line, with the hint to replace the
   key and remove that line on every host that accepts it: the line is derived from the private key (also for an
   item in the trash); when the passphrase is not stored it is taken from the public key field and marked as not
   checked.

Phase-2 details:

- RV-1: the rotation's envelopes go to every principal active after the revokes except the own account: accounts
  at their current identity, machines at the bundle of their grant (`PutMachineEnvelope`). Before signing, the client
  replays the served vault log, checks it against its high-water mark and applies AN-2 (no entry or head signed with
  a superseded identity of the own account after the positions validated before, unless another own device anchored it;
  `logs.ErrStaleIdentity`). Order of
  upload: keyring wrap of the new TK, entries, envelopes, then the mirror memberships of removed accounts are
  dropped (the last two as follow-ups, SH-9). The list "should be changed" is every item of the accepted head.
- RV-2 (re-anchoring, §6 step 5): in every org log where it is owner or admin the rotating client appends `anchor`
  (with the same AN-2 check against the org log's high-water mark); then in every vault the account administers a
  vault `rotate` (the same operation without revokes; it anchors the log and moves the TK away from the removed
  authority), then an empty head (HD-8); in vaults where it only writes, the empty head. The org logs come first
  because org-owned vaults validate only against an org log that does not wait for the anchor (03 AN-1, VL-7).
- RV-2a (resumed re-anchoring): a re-anchoring that a failure interrupted is completed by later runs, in the order of
  RV-2: org logs that hold an entry signed by a superseded identity of the own account with no entry by the current
  identity after it get their `anchor` (`AnchorOrg` repeats the AN-2 check) before any secrets or shared vault is
  synced, then secrets and shared vaults whose log waits for an anchor are re-anchored when they are synced (`refresh` of
  the CLI and the apps, `devicelayer.RefreshShared`; a shared vault that cannot be synced before its own anchor is no exception, OI-297). A vault whose log
  already holds a `rotate` signed by the current identity is not rotated again: its empty head completes the
  re-anchoring. The personal vault gets the empty head it still lacks after every sync that finds its last own head
  signed by a superseded identity (`devicelayer.ResumePersonalAnchor`): the rotating device itself syncs without an
  error, but its other devices cannot sync that vault before (AN-1). In the same way a secrets or shared vault is
  re-anchored after a sync that finds the last own head, or for an admin the last own log entry, signed by a superseded
  identity (`devicelayer.AnchorOwed`; an admin without an own log entry: whose latest grant names a superseded
  identity): the rotation cannot reach a vault whose log the server did not serve, and the other members would wait. A
  vault whose sync had just failed is tried in the re-anchoring too, but its failure does not stop the others; the
  removal plan of the apps lists it, and until its key is new they show it as a vault whose key is not yet renewed. A vault whose replay stops at an entry whose org log waits for an anchor (03 AN-1) is reported as
  waiting (`logs.ErrAnchorPending`), never as a rollback, and nothing is written on it (OI-216). Logs that wait for
  another account's anchor are left alone. This needs the org pinned; a device that joined with a recovery code or the
  emergency secret pins it from the account's record before the rotation (§4 step 9, OI-83). An org log the server no
  longer serves to the account (RV-3) is skipped, also by the re-anchoring right after a rotation.
- RV-2b (release, 03 AN-4, OI-272): a rotating account that is neither owner nor admin of an org (it set its own
  role to member or removed itself before, or it manages a group) appends nothing there; the org log waits for an
  anchor it may not append. An owner or admin releases it: `Engine.Releasable` replays the served log as
  `AnchorOrg` does (pin, AN-2 check of the own superseded identities, high-water mark) and lists the objects that
  wait for an account that cannot anchor (position, type, account) together with the replayed log (`Release.Log`,
  whose usable head gives the roles while `SyncOrg` reports the pending anchor); the CLI shows them (`org release
  <org>`, also named in the hint of a command that finds the log waiting) and the desktop app's admin view lists the
  stuck org with them, and both ask; `Engine.ReleaseOrg` appends
  `anchor {release: [id]}` only on the position shown and only if nothing waits that was not shown (else
  `sync.ErrConflict`: show it again), validated on a scratch copy (RV-4). The position alone does not decide what a release
  covers: a server that withholds the rotation of an account until the list was shown adds that account to it without a
  new entry. The released account then completes its own re-anchoring of the org's vaults (RV-2a).
  Vault logs follow the same rule (03 AN-4, OI-297): a vault admin that set its own role to read or write (another
  client, a log-fork resolution) and then rotated leaves its `set-role` waiting, and a head written with a superseded
  identity of an author that holds neither write nor admin waits as well (04 HD-3: its own demotion does not anchor
  it). `Engine.ReleasableVault` replays the served vault log as `RotateVault` does (AN-2 check of the own superseded
  identities in the log and the heads, high-water mark) and lists the entries that wait for an account that is not
  admin and all heads that wait for such an author (seq, account), also accepted ones (04 HD-3); an author that holds
  write or admin is not listed, it anchors its heads itself (AN-2), unless one of its entries is listed: the release
  of the account accepts both. The CLI shows them
  (`vault release <vault>`, also by an id prefix for a shared vault that cannot be synced) and asks;
  `Engine.ReleaseVault` appends `anchor {release: [id]}` with the last served head as `head`, only on the position shown
  (the last log entry and that head) and only if no entry and no head waits that was not shown (else `sync.ErrConflict`),
  validated on a scratch copy (RV-4). The release anchors the
  waiting heads of the named accounts as well (HD-3). A client that finds a vault waiting for such accounts does not
  re-anchor it (that would change nothing) and reports it instead of failing (`devicelayer.ErrWaitsForRelease`); a
  vault in which the rotating account only reads gets no empty head (AN-2: only where it holds write). A rotation
  while such a vault waits (also a shared one the client could not sync for it) appends its vault `rotate` once,
  reports the vault and completes for every other log: its
  re-anchoring counts as done once only the release by another admin is left. The empty head, which cannot be
  written while the log waits, follows on the account's first sync after the release: a writable device writes it
  into every vault it writes whose accepted head chain ends, for the own account, with a head of a superseded
  identity (`devicelayer.Session.AnchorOwed`). The apps offer the release in the notification of the waiting
  vault, with the same lists.
- RV-4 (no invalid upload): every vault-log entry a client uploads is first validated on a scratch copy of the
  served log that holds the high-water mark (`Engine.AppendVault`, and the grant, revoke and rotate operations); an
  entry the rules reject (for example a second grant of an active principal, VL-3) never reaches the server, where
  it would stop the log for every member (FR-6).
- RV-3 (org removal, OL-5): `remove-member` drops the member's org mirror membership; its vault grants stay until a
  vault admin revokes them.
- RV-5 (server-side revocation of removed authorities, OI-140): clients refuse a removed authority by the account log
  alone (AL-4, AL-10); its server sessions and passkey credentials end only with `RevokeAuthority` (05 §4 step 9,
  §6 step 4, 12 EA-21, EA-23), which only the server enforces: a server that ignores it gains nothing against
  clients (06 C1), an honest one must not miss it. The removing client therefore stages the authorities to revoke in
  its client state (07 §2 `revocations`, one state write) before it uploads the removal, revokes them right after
  the rotation is uploaded, before the re-anchoring (§6 step 5) and the other server-side steps of the operation
  (12: veto, deletion of the setup), so that a failing re-anchoring (for example `logs.ErrStaleIdentity`, a
  transport failure) cannot skip the revocation, and every later run retries what is pending (CLI `refresh`). The
  validated account log alone decides: an authority it shows removed is revoked; one it shows active or does not
  know (the removal never landed) is dropped without a request. A server answer "not found" (revoked already, an
  earlier reply was lost) completes the revocation; another refusal keeps it pending and is reported, it does not
  stop other commands.
- RV-6 (server-side removal of login-only credentials, OI-298): a login-only credential (02 §3.5) carries no key, so
  clients lose nothing to it once the account log shows it removed (AL-8, 06 C1); its sign-in and its server sessions
  end only with `RevokeCredential`, which, as in RV-5, only the server enforces and an honest server must not miss.
  The removing client calls `RevokeCredential` with the `credential_id` of its `remove-credential` entry after that
  entry is uploaded, never before, and keeps the call pending like an RV-5 revocation (staged before the upload,
  retried on every later run, "not found" completes it): the validated account log alone decides, so a credential the
  log no longer lists after a `remove-credential` is revoked, one it still lists or never listed is dropped without a
  request. The server removes only a login-only credential of the caller's account (`removed_at`): the credential of
  a passkey authority goes only with its authority (`RevokeAuthority`), and for it, as for an unknown, foreign or
  removed credential, the answer is "not found". In the same transaction it ends every session the credential signed
  in (SV-5); the removed id never signs in or registers again (it stays the row's key). Like `RegisterAuthority` and
  `RevokeAuthority` the call is a claim of an authenticated session with `account.write`: the server does not parse
  the log (02 LC-1). No client writes `remove-credential` yet (there is no command for login-only credentials);
  `core/client` offers `Session.RevokeCredential` for the first one, and RV-8 uses it.
- RV-7 (pending vault rotation, OI-309): `revoke` and `rotate` are two entries, so an operation can break off between
  them; the removed principal then still holds the current TK. The validated log alone shows it (`pending_rotation`,
  VL-4), and whichever client syncs the vault next acts on it (`devicelayer.Session.SettleVault`):
  - A client whose account is admin of the vault appends the missing `rotate` on every sync, before anything else is
    written (`Engine.CompleteVaultRotation`: the checks and the order of RV-1; it also drops the mirror memberships of
    the accounts removed since the last rotate). Until that succeeded it writes no new revision:
    `Engine.WriteHead` refuses it (`sync.ErrRotationPending`), and the command fails with the cause. This holds for
    every way into the state: a removal, an expired grant (15 TG-6), offboarding, the end of break-glass access, and
    a fork resolution (03 FR-7).
  - Two admins that complete at the same time: one `rotate` takes the position, the other client gets a conflict,
    validates the new log and finds nothing left to do. A removal that lost the race runs once more on the new log and
    appends only what is still missing; a principal that an interrupted run already removed is not revoked again.
  - A client whose account may write but is no admin cannot append a `rotate` (VL-5). It shows the state on every sync
    (`devicelayer.ErrRotationOutstanding`, VL-8) and does not refuse to write: IT-6 keeps the current epoch valid, G7
    is conditional anyway (HD-9), and a refusal would let one admin, or a server that holds back the `rotate`, stop
    every writer for good.
  - The personal vault: its rotation is demanded by the account log (RB-6).
- RV-8 (registrations the log does not list, 02 LC-2): after the sync of the account log a client fetches
  `ListAuthorities` (own account, `account.read`, pages of at most 256, `has_more`; the client reads at most 16 pages
  and reports a longer list as incomplete) and compares it with the validated log (`sync.Engine.CheckRegistrations`):
  1. an authority the log does not list, or a credential that is neither login-only in the log nor bound to an
     authority of the log or of the findings, is **unknown**: a warning. Within 10 minutes of its registration (the
     lifetime of a pairing) it is shown as an addition that may be in progress; clients append the entry before they
     register the authority, so an honest addition never stays unknown;
  2. an authority the log shows removed is **removed but still registered**: its removal at the server (RV-5) has
     not finished or was lost; not reported while this device still has it pending itself;
  3. an id the log lists with another key, or a passkey authority with another credential, is **changed**.
  The comparison changes nothing by itself. The user ends an unknown or removed registration after a confirmation
  (`RevokeAuthority`, `RevokeCredential`; CLI `devices revoke <id>`); one the log lists goes with its log entry
  (`devices rm`). The apps compare on every sync and show the findings in their notification area, with the same
  way to end one. An orphan (an addition whose entry never landed) is reported and
  may be revoked like any other.
- RV-9 (order with bound heads, 03 §5.1, 04 HD-11, HD-12, SY-10, OI-308): SY-10 lets a writer that keeps writing make an admin's entry lose the race
  again and again. A client that removes or demotes an account therefore proceeds in this order:
  1. It fetches and checks the end of the head chain (HD-12): a server that cannot store the entries must not lower anybody.
     Then it persists a follow-up (SH-9) that sets the account's role in the server's access mirror to the role in the
     validated vault log. Unlike the other mirror follow-ups it is not dropped when the entry never landed: it undoes
     step 2 then.
  2. It lowers the account to `read` in the mirror, unless it is the own account, which would lose the right to append
     its own entry.
  3. It fetches the end of the head chain again, checks it, signs and appends. A chain that does not validate is judged
     here, after step 2, so that its writer cannot move the end that the user confirms (HD-12); the operation waits for
     the answer. If the user declines, or the client is stopped while it asks, no entry was sent, and the follow-up of
     step 1 sets the role from the log at the next start or sync: the account may write again, as the log says, and the
     next attempt begins with step 1. On `ErrConflict` the
     operation starts over, at most five times: it validates log and chain anew, appends only what is still missing, and a
     `rotate` gets a new key and new envelopes, because the principals may have changed. If other writers cause the
     conflicts, the client then names their accounts (`sync.RaceError`). A release is never repeated by itself (RV-2b).
  4. It performs the follow-ups: envelopes, then the follow-up of step 1.

  The follow-up (`vault-mirror`, 07 §2) names no role: it sets the one after the last entry of the validated log, and the
  log position that every call names (below) keeps it from replacing a newer one. A grant stages it as well, since it
  raises the role before its entry. Every `rotate` and every fork resolution aligns the whole mirror with one follow-up,
  because a former admin and a device that was removed from its account (§6 step 5 rotates the vaults then) can no longer
  perform theirs: every account the log names, then the accounts that only the server names (`ListVaultMembers`, answered
  to admins alone), the own last. Those that only the server names lose their role, whatever the server says about them, at most 256 in one run; so a false list can take access
  but never give it (OI-342). If a grant of another admin was between
  its two steps, the follow-up of that grant sets the role again after its entry. A follow-up
  the server refuses is kept while the validated log shows the own account as admin, and dropped otherwise; one for an
  account that the server no longer takes as a member (it left the org or was deleted) is done, for it has no access.
  A server that shows an older log gets the roles of that log: less than it can do by itself.
  Every `SetVaultMember` names the vault-log position its role comes from: the last entry of the validated log the client
  read (OI-337, owner 2026-12-23; implemented: `sync.Transport.SetVaultMember`). The server refuses a position beyond its last stored
  entry and one older than the position of the account's last accepted change, also if that change removed the account; an
  equal position is accepted, so a repeated follow-up is harmless and step 2 can lower a role before the entry exists. A
  late call of a former admin can therefore not overwrite a role from a newer log. A refusal is `ErrConflict`: the client
  reads the log again. Not covered: an admin removes itself and another admin lowers it at the server before its client has
  aligned the others; an account it had lowered in step 2 then stays at `read` although the log grants `write`. That is less
  access, not more, and any admin repairs it by setting the role again. Also not covered, and more access: a role without an
  entry whose admin demotes itself, which no client offers, until the next `rotate` of the vault.
  A call without a position is refused.
  - A release (RV-2b) names the last head shown; if the chain moved on, the server refuses it and the client shows the
    list again. Before a removal the client shows the waiting heads of the removed account as well, since the entry
    makes them usable up to the named head, unless the account had given up `write` itself (04 HD-3, OI-340).
  - A rotation completed later (RV-7) names the end of the chain at that time; the `revoke` before it is already a
    barrier.
  - A writer whose head is refused syncs, loads the keys and seals its change again (04 SY-3). If the server refuses for
    lack of permission while the log still grants `write`, it waits shortly and tries again; if the log took the right
    away, it writes nothing and keeps the input for the user.

## 10. Machines

A machine is a read-only principal of vault logs (MK-3). It signs in to the server with its own bundle and reads only
the vaults granted to it (OI-34). Nothing it receives is trusted: it validates the owner's account log from the
pinned trust anchor, the vault log, the head chain and its TK envelope itself.

```
Machine M                                     Server                          Admin device A (owner account)
                                                                   0  symbolon machine approve --vault <v> web-01
                                                                      no request of web-01 yet: OpenMachineWindow
                                                                      (MA-7), prints the init command and waits
 1  symbolon machine init --server --account <handle|id> --trust <fp> --name web-01
    seed, bundle B_M, machine id m (MK-1); R = CBOR{v: 1, machine: m, name, bundle: B_M}
    CreateMachineRequest(account, m, R)  ──►  stores R for 10 min (public,
    prints fingerprint(B_M) and waits        only in the open window, ≤ 8
                                             per window, poll token)
                                                                   2  ListMachineRequests → R; the user types the
                                                                      fingerprint M printed (MK-2) → match
                                                                      RegisterMachine(m, B_M); pin {m, kid(B_M)}
                                                                      append grant(machine m, role read, B_M, epoch,
                                                                        envelope: H(env)) to the vault log (VL-3)
                                                                      env = SC(identity_A → B_M, ctx {op: "tk",
                                                                        vault, epoch, principal: m}, {first: 0, tks})
                                                                      GrantMachine(v, m); PutMachineEnvelope(v, m,
                                                                        seq of the grant, env)
                                                                      CompleteMachineRequest(m, CBOR{vault: v})
 3  TakeMachineResponse(m, poll) ──► response (a hint only)
    machine sign-in (§17 SV-9) → machine session
    fetch the owner's account log, pin the AccountRef whose genesis fingerprint matches --trust (MS-1); store
 4  symbolon machine accept --name <local name> [--vault <id prefix>]
    ListMachineGrants → vault ids; GetMachineEnvelopes(v) → env with log_seq; check the vault log (owner = trust
    anchor), the grant at log_seq for m with H(env), open env (SC-1…SC-6, VL-6, tk_commit); store the grant
 5  every read: sign in, validate account log, vault log, heads and blobs, decrypt locally; cache (07 §6)
    an item under a newer vault key: GetMachineEnvelopes(v) once, check each as in step 4 (07 MS-7)
```

- MA-1 (fingerprint): the admin's client never registers or grants a machine bundle whose fingerprint the user did
  not type (MK-2). It records the comparison as a machine pin in its client state (07 §2 `machines`: machine id,
  kid, time); a later grant of the same machine to another vault uses the pin and the bundle the server lists for
  the machine (`ListMachines`), and refuses a bundle whose kid differs from the pin (key change: a new machine).
- MA-2 (request and response are hints): the server can drop, delay or substitute the request and the response.
  A substituted bundle fails MA-1; a substituted response only names a vault id, which the machine checks against
  the vault log when it accepts a grant. Vault names are local to the machine (`accept --name`); the admin's client
  prints the vault id prefix to pass.
- MA-3 (machine sign-in, SV-9): `BeginMachineSignIn(account, machine)` returns a challenge without revealing whether
  the machine exists; the machine signs `Sign(B_M, "server-signin", SignIn{v: 1, server, account, authority:
  machine id, challenge, session_key})`; the server verifies it with the bundle registered for (account, machine)
  and creates a session bound to the session key (SV-1, SV-5, SV-6) with the privileges of SV-9. A
  revoked machine (`RevokeMachine`) cannot sign in and its sessions end.
- MA-4 (machine sessions): a machine session reads the owner's account log, and the log, heads, blobs and its own
  TK envelopes of the vaults granted to it (`ListMachineGrants`, `GetMachineEnvelopes`, and the reads of devices
  `GetAccountLog`, `GetVaultLog`, `GetHeads`, `GetItemBlobs`, which carry the option `machines`). It writes nothing and
  reads nothing else: the server refuses every other method, and the database enforces the same with an RLS identity of
  its own (`app.machine_id`, no account identity). Fetches of blobs
  and envelopes are audited with the machine id.
- MA-5 (grants): `GrantMachine` and `PutMachineEnvelope` need vault admin rights for the vault and a machine
  registered for the caller's account. A run of step 2 that broke off after the grant's entry is completed while the machine
  still waits: its envelope is lost with the run, so the client revokes the grant (`revoke` + `rotate`) and grants anew
  (`devicelayer.Session.GrantVault`). The vault-log grant is what the machine checks; the server-side grant is
  access control only, and it counts only while the machine's account is itself a member of the vault (server-side
  mirror, any role): an account that another admin removes from a vault it had created loses its machines' access at
  the same moment, in sessions that exist too (`app.machine_vault`). Every `rotate` of the vault gives
  the machine an envelope with the new key (03 VL-5; `PutMachineEnvelope` with the seq of the `rotate`), whatever the
  reason: a removed authority (§6 step 5), another machine revoked, a completed interrupted rotation (RV-7). Removal is
  `revoke` + `rotate` in the vault log (§9) and `RevokeMachine` at the server.
- MA-6 (decided, OI-42): a machine reads only its owner's account log, never other accounts' or org logs, so it uses
  only vaults owned by its trust anchor in which no other account is or ever was a principal: a verifier of a vault
  log needs the account log of every principal (VL-3 checks each grantee's genesis kid) and of every signer and
  writer (SR-2, SR-5). The admin's client enforces it on both sides: it grants a machine only a vault owned by its own
  account whose only account principal ever was that account (`machine.Approve`, `machine.ErrShared`), and it
  refuses to grant an account a vault that an active machine reads (`sync.ErrMachines`; revoke the machine first).
  A machine never accepts a vault of another owner (`machine.ErrTrust`), and one whose log names another account
  fails its validation (that account's log is not served to it). Reads of co-members' logs by machine sessions were
  rejected: a machine credential is a long-lived secret on a server, more exposed than a device, and would reveal
  the account logs of other people; a machine that needs a shared secret gets a secrets vault of its own owner.

- MA-7 (machine window, OI-301): the server accepts a machine request (`CreateMachineRequest`, step 1) for an
  account only while the account's machine window is open. A device of the account opens it through its session
  (`OpenMachineWindow`, privilege `account.write`, as for the pairing window, PR-11: the same privilege answers the
  request and registers the machine) when the user starts the approval (step 0): `symbolon machine approve` and
  `symbolon agent register` open it when no matching request is open and no pinned machine is named, print the
  `machine init` command (server, account, the account fingerprint as trust anchor) and wait up to 10 minutes for
  the request. The window lasts 10 minutes and takes at most 8 requests; opening it again renews it and starts the
  count from zero. An answered request (`CompleteMachineRequest`) closes it, as do disabling and deleting the
  account. The machine window and the pairing window are separate: neither admits the other kind. Without an open
  window `CreateMachineRequest` answers `PermissionDenied` and `machine init` says to start the approval first.
  `ListMachineRequests` returns the newest 8 open requests, newest first, so the requests of the current window are
  always listed even when bots filled an earlier one. Purpose, limits and residual as in PR-11: anyone who knows an
  account id could otherwise keep the account's 8 machine-request places occupied from many addresses and block
  every new machine; the window is access control only (MA-1, MA-2 stay the security argument, a malicious server
  can ignore it); bots probing during an open window can use up its 8 places, and the user starts the approval
  again. A machine approved before and named by its id prefix (a pin, MA-1) needs no request and opens no window.

Implemented in `core/machine` (`Prepare`, `Init`, `AcceptFrom`, `Secrets`), `core/client` (`MachineSession`,
machine RPCs), the server (`MachineService`) and `cmd/symbolon`
(`machine init|approve|accept`).
A machine inside a Kubernetes cluster that serves the External Secrets Operator is specified in 21.
The broker, a machine that exchanges OIDC ID tokens of CI jobs for short-lived credentials, is specified in 22.

## 11. Quorum operations, policies and offboarding (phase 3, AP 3.5)

A quorum type (03 §6) is created as a `Proposal` (03 §8) by one owner or admin; at threshold 1 it is appended at once,
above 1 the server stores it outside the log, further owners or admins sign it in their apps and one of them appends
it once the threshold is reached. Clients show the decoded proposal, refuse expired ones, and verify QU-1…QU-5. The
relay (QR-1…QR-9), org policies (PO-1…PO-9), admin views (AV-1…AV-7) and offboarding (OB-1…OB-3) are specified in
[13-team.md](13-team.md).

## 12. External share links (phase 2, review A13)

Specified in full in [08-share-links.md](08-share-links.md) (rules SL-1…SL-20, formal model M6). Summary:

```
id = random(16), K_link = random(32), mode = 0x01 | 0x02 (password)
URL = <origin>/share/#base64url(mode ‖ id ‖ K_link)              # the whole link secret, id included, in the fragment
P   = PBKDF2-HMAC-SHA-256(NFC(password), LABEL("share-password") ‖ id, 600 000, 32)     # only with a password
K ‖ A = HKDF(K_link [‖ P], salt = id, info = LABEL("share-key") ‖ mode, 64)
meta  = { v: 1, id, password, created, expires, max_views }
blob  = CAEAD-GCM.Seal(K, "share", meta, CBOR(content))
server stores: meta, blob, V = H(LABEL("share-access") ‖ A), expiry and view limit taken from the parsed meta
recipient: OpenShareLink(id, A) → (meta, blob); checks meta against the link, opens with meta as AD
```

- SL-1…SL-4 keep their meaning: page without third-party code (SL-1), parameters fixed by the format (SL-2),
  confidentiality and integrity rest on `K_link` and the password while expiry, view count and revocation are
  server-enforced only (SL-3), optional email confirmation (modes 0x03, 0x04, a separate mailer; 18 §10, SL-4).
- Draft-1 changes: the id moved into the fragment; the server releases the ciphertext only against `A` and locks a
  share after 10 wrong values (online instead of offline password guessing for link holders); files are not part
  of v1 (`share-chunk` reserved, OI-50); the page is served by the API server under `/share/` when
  `SYMBOLON_SHARE_DIR` is set (08 §7).

## 13. Request links (phase 3, review M3, AP 3.9)

Specified in full in [18-request-links.md](18-request-links.md) (rules RL-1…RL-21, formal model M7). Summary:

```
id = random(16), K_link = random(32), mode = 0x01 | 0x02 (password), (sk, pk) = X25519 (suite 1, RL-20)
terms = { v: 1, id, password, created, expires, max_submissions }                         # clear, AD
form  = { v: 1, kem: 1, pk, purpose, fields: [ { name, concealed } ], pad }                # sealed
pin   = H(LABEL("request-pin") ‖ H(terms) ‖ H(form))
URL   = <origin>/request/#base64url(mode ‖ id ‖ K_link ‖ pin)
K_form ‖ A = HKDF(K_link [‖ PBKDF2(NFC(password), LABEL("request-password") ‖ id, 600 000, 32)], id,
                  LABEL("request-key") ‖ mode, 64)
blob  = CAEAD-GCM.Seal(K_form, "request-meta", terms, CBOR(form))
state = Wrap(AK_e, "request-sk", {account, ak_epoch: e, request: id}, CBOR{v, sk, vault, terms, form})
server stores: terms (parsed: expiry, limit), blob, V = H(LABEL("request-access") ‖ A), state
submitter: OpenRequestLink(id, A) → (terms, blob); checks id, mode, opens, compares pin;
           SubmitRequestLink(id, A, HPKE(pk, info = LABEL("request") ‖ id, aad = pin, CBOR(payload)))
```

- RL-1: the page refuses on a pin mismatch; the server, even with the link, can neither substitute `pk` nor change
  purpose, fields, expiry or limit. RL-2: the target vault exists only in the requester's wrap. RL-3 (explicit R11
  exception): submissions carry no sender signature; anyone with the link can submit, the server alone cannot
  (it knows neither `pk` nor the pin); the client shows submissions as unconfirmed and imports them only on
  confirmation. RL-4: the server deletes the state 30 days after the request ended.
- Draft-1 changes: `pk` moved from a server column into the sealed form; the whole link secret including the id is
  in the fragment (as SL-5); access secret and password as for share links; X25519 instead of the hybrid KEM on the page
  (RL-20, OI-11); limits, server rules and the page in 18 §7, §8.

## 14. Emergency access (phase 3)

Specified in [12-emergency-access.md](12-emergency-access.md) (AP 3.6, OI-18 decided, model M9): Shamir k-of-n
(k ≥ 2) over the secret of an emergency authority in the owner's account log, shares by SC to verified trustees
(`shamir-share`), activation requests signed by a trustee, a waiting period counted by each trustee's own clock,
releases by SC to the requester (`shamir-release`), combination only in the requester's client, the owner's veto as
removal plus rotation, activation as recovery (§4) with the emergency authority. Server: `EmergencyService`
(12 §8). Recovery delegates of draft 0 are removed (review H3).

## 15. Account deletion, data export and server audit (phase 2, AP 2.9, GDPR)

Everything in this section is enforced by the server only. A malicious server can keep data it was asked to delete,
withhold or forge exports and audit records, and delete an account nobody asked it to delete (availability). None of
it gives the server key material or lets it forge content: clients never treat a server's "deleted", an export or an
audit record as a reason to accept anything (AD-9, AU-6).

### 15.1 Account deletion

```
DeleteAccount = { v: 1, server: text,            # the server's public origin (as in SignIn, §17)
                  account: id, authority: id,     # the signing authority
                  challenge: bytes(32),           # from BeginAccountDeletion, single use, at most 5 minutes
                  handle: text }                  # the account's handle, typed by the user
signature = Sign(authority, "account-delete", DeleteAccount)
```

- AD-1 (fresh confirmation, not just a session): on an authenticated session with `account.write` the client calls
  `BeginAccountDeletion` naming one of the account's active **device or passkey** authorities. The server answers
  with the blockers (AD-4) and, only if there are none, a random 32-byte challenge bound to (account, authority),
  usable once within 5 minutes. The user types the account handle; the client compares it with its own record and
  signs `DeleteAccount` with that authority. `DeleteAccount` (same session) verifies the signature with the bundle
  registered for the authority (`RegisterAuthority`, SV-2) over the stored handle and the server's own origin, and
  deletes in one transaction. The signature alone does not prove a device of the owner, because a session can register
  an authority of its own (02 LC-1). The authority must therefore have been registered **at least 7 days ago, or with
  the account** (its founding device). `app.delete_own_account(authority)` decides this in the transaction that
  deletes, under a lock on the account and the authority, by the database's own time of the registration, which the
  server's runtime role cannot write; `BeginAccountDeletion` tells a younger authority beforehand,
  with `PERMISSION_DENIED` and the detail `DeletionNotYet { allowed_from }`. A stolen session (token and session key)
  thus cannot delete the account at once: for 7 days every client of the account warns about the foreign authority
  and can revoke it (RV-8). An honest device added within the last 7 days gets a message of its own with the time; the
  owner uses an older device or passkey, waits, or asks the operator (AD-7). **Recovery and emergency authorities** are
  refused whatever their age: a code holder or the trustees can already take the account over (00, 12), and someone
  who lost every device recovers first and deletes from the new device 7 days later.
- AD-2 (irreversible, no grace period): deletion is immediate and final. A grace period would add a pending state
  that the server keeps or drops at will, a cancel path and a scheduler, and would protect only against a mistake
  that AD-1 already guards against (typed handle, fresh signature of a device the user holds). Backups of the server
  keep the deleted data until their own retention ends (operator documentation).
- AD-3 (deleted): the handle (replaced by a random placeholder `deleted.<hex>`, so it is no longer stored and a later
  account may take it, with a new id and genesis that existing pins never match, PN-3), authorities, WebAuthn credentials, sessions (all end), open challenges and rendezvous, recovery
  fetch counters, gossip records, the envelopes and wraps of the account (AK envelopes, identity, keyring, AK chain),
  its machines with their grants, envelopes and sessions, its share links with their ciphertext, the open org
  invitations it created and the invitations it redeemed, its vault and org memberships, the TK envelopes addressed
  to it, every vault of which it is the only member (logs, heads, item revisions, envelopes, attachments) and every
  org of which it is the only admitted member (log, invitations, invited accounts), and its access records (AU) of
  everything deleted with it. The log positions of its role changes in every vault (RV-9) go as well, also in vaults it
  had left before; those of the other accounts go with their vault.
- AD-4 (handover first): the server refuses (`FAILED_PRECONDITION`, blockers listed) while the account is the only
  admin of a vault with other members or the only owner of an org with other admitted members. The user hands the
  vault or org over first (`share --role admin`, `org role … owner`) or removes the others. Leaving them without an
  admin would freeze the vault log or org log for everyone (no one could grant, revoke or rotate). The check runs
  under the same locks as the membership mirror (SH-1).
- AD-5 (retained): a tombstone of the account (its id and the time of deletion, no handle), so that foreign keys of
  retained objects stay valid; in every retained vault and org the log entries, heads and item revisions it authored
  and the TK envelopes it sent (remaining members validate and open their data with them); its account log if a
  retained log can name the account or a retained object is its own, because verifiers need it to check the
  signatures and bindings of those objects (SR-2, SR-5) and every grant and add-member that names it (VL-3 resolves
  the grantee's log even after a revoke); otherwise the account log is deleted too. The server cannot parse logs, so
  it keeps a history of memberships (every vault and org the account was ever a member of, `app.past_members`) and
  keeps the account log while one of those vaults or orgs exists. The members of those vaults and orgs keep read
  access to the deleted account's log (SH-2 is extended by this history for deleted accounts; live former
  co-members and the members of their former vaults read a prefix, SH-2a, SH-2b). Access records of its fetches in retained vaults stay until the retention ends (AU-4):
  they are the vault's accountability record and name only the (now handle-less) account id. Rows of the operator's
  audit trail (row keys, never values) stay until its retention ends (AU-7).
- AD-6 (remaining members): a deleted account stays a principal of retained vault logs until an admin revokes it and
  rotates (§9); the account's devices delete their keys (the CLI removes its data directory after the deletion), so
  envelopes sealed to its last identity are not opened by an honest client. Showing "account deleted" next to a
  principal needs a status call that is not part of AP 2.9 (OI-55); until then admins see it in `vault audit` and by
  the account log that no longer grows.
- AD-7 (operator deletion): `symbolon-admin delete-account <handle>` applies AD-3…AD-5 with the same database
  function, without a user signature (the operator acts on a request received out of band, or against abuse). Without
  `--yes` it only prints the blockers and what would be deleted; blockers refuse it as well.
- AD-8 (local data): before deleting, the CLI offers the client export (§15.2); after the server confirmed the
  deletion it removes its data directory (device keys, client state). Other devices of the account fail to sign in
  from then on and keep their local state until their user removes it.
- AD-9 (malicious server): the request is bound to the origin, account, authority and a single-use challenge, so it
  cannot be replayed at another server or later. A server that ignores the deletion keeps what it always had
  (ciphertext and metadata). A server that pretends an account is deleted, or deletes it unasked, can only withhold
  its account log: validation of objects it signed then fails closed (`logs.ErrUnauthorised` with the transport
  failure reported as `sync.ErrPeerLog`), never accepts a substitute (SR-5, PN-3).

### 15.2 Data export

- EX-1 (server metadata, GDPR Art. 15 and 20): `ExportAccountData` (`account.read`) returns one JSON document
  `{format: "symbolon-server-export", version: 1, generated_at, account, authorities, credentials, sessions,
  machines, vault_memberships, org_memberships, org_invites, share_links, gossip, request_links, emergency,
  org_proposals, org_approvals, access_requests, push_subscriptions, authored, access, audit}`: the
  account (id, handle, creation time), its authorities (id, kind, kid, times; no bundle), WebAuthn credentials (id,
  authority, times), sessions (method, authority or machine, times; never a token hash or key), machines (id, kid,
  times), memberships (vault or org id, role, time), invitations it created (org, times, whether redeemed; not by
  whom), share links (8-hex log reference, times, views, state), gossip slots (authority, time), request links
  (8-hex log reference, times, limit, submissions, pending submissions, failed attempts, state; 18 §7), emergency
  access (its setups with k, waiting period and trustees, the shares it holds as a trustee by owner and index, the
  requests it made or that were made against its setups, the releases it gave; never an envelope or a signed
  request; 12 §8), org proposals and approvals it stored (org, ids, times; 13 QR-2), its access requests (vault, id,
  times; 15 §4), push subscriptions (authority, times; never endpoint or keys, 17 NT-18), counts of what it
  authored (log entries per kind, heads, item revisions, envelopes), its newest 10 000 access records (AU-1: its own
  fetches and the fetches of its envelopes, including recovery fetches) and its newest 10 000 events of the
  operator's audit trail (time, table, operation), each with a `truncated` flag. No ciphertext, no secret, no
  identifier of another account that the account cannot already see. The export is a server claim; the client
  embeds it as received after checking that it is JSON of at most 16 MiB.
- EX-2 (client export): `symbolon account export` writes everything the device can decrypt: per vault (personal,
  shared, secrets; org vaults only as 13 PO-6 allows) its id, kind and name (if the client knows one) and every item
  that is not a tombstone, live or in the trash (with its `trashed` time), as JSON, plus the server export (EX-1).
  Per item: the accepted revision, its history and the content of its attachments. The history is up to 100
  previous revisions (the window of HI-3), newest first, each verified through the chain (HI-2); a history that
  ends before the first revision names why in `history_end`: `window` (older revisions exist), `withheld` (the
  server did not serve one, HI-4) or `no-key` (an epoch the device holds no TK for, HI-5). An attachment is listed
  with `{id, name, media_type, length}` (never its key) in every revision that references it; its content `data`
  appears once per item, at its newest occurrence (the accepted revision first, then the history newest first). A
  revision, history entry or attachment that fails its checks (HI-2, AT-10) stops the export. A vault that the device
  cannot use now (it contradicts its log, 04 HD-11, is damaged, HD-12, or waits for an anchor, 03 AN-1) does not: the
  export leaves it out, names it and ends with exit code 4, so that a script notices the partial file. Format:
  `{format: "symbolon-export", version: 2, created, server, account: {id, handle, fingerprint}, vaults: [{id, kind,
  name, items: [item]}], server_data: <EX-1 document>}` with `item = {id, ...revision, ?history: [revision],
  ?history_end}` and `revision = {rev, type, ?title, ?urls, ?fields: [{kind, ?label, value}], ?notes, ?totp:
  {secret, ?algorithm, ?digits, ?period, ?issuer, ?account}, ?passkey: {credential_id, rp_id, user_handle,
  ?user_name, private_key, ?counter}, ?tags, ?attachments: [{id, name, media_type, length, ?data}], ?ssh: {?confirm,
  ?hosts: [{key, ?ca}], ?namespaces}, ?agent: {id, kid, ?expires, secrets: [{handle, item, ?field, hosts, ?plain,
  ?window}]}, ?trashed, ?pw_changed}` (the keys of `Plain` but `unchecked`, 04 §1.1; a plaintext outside the schema has `type:
  "unsupported"` and only `rev`, IT-13). Ids are lowercase hex; byte strings (passkey values, SSH host keys, agent
  `kid`, attachment `data`) unpadded base64url; TOTP secrets base32 without padding. `format` is the first key, so
  that the importer recognises the file (11 IE-2). Version 2 readers reject other versions and unknown keys at every
  level. Version 1 (no attachment contents, no history, sealed in one piece) was never released and is not read.
- EX-3 (encrypted by default): the file is a sequence of frames `len32be ‖ bytes`. The first frame is the header
  `CBOR {v: 2, kind: "symbolon-export", created: uint}` (at most 1 KiB); every further frame is one chunk of the JSON
  document: chunk `i` (from 0) is bytes `[i · 2^20, (i + 1) · 2^20)`, so every chunk but the last carries exactly
  1 MiB and the last 0…1 MiB, sealed as `CAEAD.Seal(K, "export", {v: 2, created, i, last}, chunk)` with `last` true
  only for the final chunk and `K = HKDF(ikm = code, salt = empty, info = LABEL("export-key"), L = 32)`. The reader
  takes `last` from whether another frame follows: a dropped final chunk, an appended, reordered or swapped chunk, a
  chunk of another export and a changed header all fail authentication; a frame larger than 1 MiB plus the CAEAD
  overhead, a header that is not this schema and a non-final chunk of another size are refused. Chunks keep the
  memory of writer and reader constant for exports of any size (attachments reach gigabytes, AT-8) and every
  plaintext within CAEAD's limit of 16 MiB. A code that does not open chunk 0 is reported as the wrong code (it
  cannot be told apart from a damaged first chunk); a later chunk that does not open as a damaged or truncated file.
  `code` is a fresh export code in the format of 01 §10 (130 random bits), shown once and never stored. A random
  code instead of a passphrase needs no password hashing: its entropy makes offline guessing hopeless, while a
  user-chosen passphrase would need a memory-hard KDF that the approved primitives do not include; the file
  therefore carries no KDF parameters. `symbolon account export --open FILE` asks for the code and writes the JSON;
  a file that fails part-way leaves no output. Implementation `core/importer` (`ExportWriter`, `OpenExport`,
  `SymWriter`); vectors `spec/test-vectors/export.json`. `symbolon import` reads both forms (11 IE-23).
- EX-4 (plaintext only on request): `--plaintext` writes the JSON directly, only after the user typed `plaintext`
  at a warning that the file contains every secret in clear; files are created with mode 0600 and never
  overwritten. An app asks again for what opens the device before every export (the key store's prompt; without a copy
  there, one of the device's security keys with verification, 07 KS-10), says that a file is in clear, and names the
  vaults that are not in it; the Android app writes only the encrypted export.

### 15.3 Audit per fetch

- AU-1 (recording): every fetch of an item revision, attachment chunk, account envelope (including recovery
  fetches), vault TK envelope and machine TK envelope through the audited fetch functions writes one access record:
  time, the fetching account (empty for recovery and machine fetches), the session's authority or the machine, the
  vault (if any), the kind of object, its id and revision or chunk index, and the account the record belongs to (the
  fetcher, the owner of the fetched envelope or the machine's owner). Never ciphertext, IP addresses or client
  details. Fetches answered from a client's local cache are not seen (konzept 8.5).
- AU-2 (storage): records live in an append-only table: updates and truncation are refused even for the owner role;
  a record is deleted only after the retention (AU-3) or with the account it belongs to for objects deleted with it
  (AD-3). Every audited fetch row of the operator's audit trail is diverted into this table by a trigger, so later
  fetch functions are covered without change.
- AU-3 (retention): 90 days by default; the operator sets 1 to 3650 days (`symbolon-admin audit-retention access`). The
  runtime role cannot change it. The server deletes expired records every hour in bounded batches.
- AU-4 (visibility): the admins of a vault (server mirror role `admin`, which follows a vault-log grant with role
  admin that every member can see: the visible setting of konzept 7.6) read the records of their vault with
  `GetVaultAudit` (newest first, paged). Org admins who are not admins of the vault see nothing; members see their own
  records through EX-1. Records of removed or deleted members stay visible until the retention ends.
- AU-5 (no chaining): records are not hash-chained. The server is their only writer and there is no external anchor,
  so it could recompute any chain; retention purges would break it.
- AU-6 (malicious server): audit records are server assertions. A malicious server can omit, invent or alter them;
  clients do not verify them and the harness relies on none of them.
- AU-7 (the operator's audit trail): `app.audit_log` records every change of the server's tables (table, operation, row
  keys, names of the changed columns, the acting account; never values). It keeps its rows for one year by default; the
  operator sets 1 to 3650 days (`symbolon-admin audit-retention trail`), and the change of the retention is itself
  recorded. Updates, truncation and deletions within the retention are refused even for the owner role. Every
  deletion, also one by hand, leaves a row `PURGE` with the number of rows, the last id and the last time that went,
  so a shortened trail says so (as far as AU-6 allows: who controls the database can switch the triggers off). The server
  deletes whole days, in the hourly run of AU-3. Of the long expired sessions that go in the same run (SV-5) the trail
  records the number, not each.

## 16. Formal models and gates

| Model | Protocol | Must show | Gate |
|---|---|---|---|
| M1 | Pairing (§3) | secrecy of AK; injective agreement in both directions on (account, B_N, kid_E, head, AK); substitution of B_N or E's response detected | G0 |
| M2 | Signcryption and grant (01 §9, §8, VL-6) | secrecy of TK; acceptance only from an authorised sender; no surreptitious forwarding; TK equivocation detected by `tk_commit` | G0 |
| M3 | Log authorisation incl. quorum (03, 13 §2) | an accepted grant has a chain of authorised entries; quorum needs `threshold` distinct admins; agreement on the whole proposal incl. `time`; `set-policy` only by quorum; signature-set changes do not change `entry_hash` | before AP 2.5; extended for AP 3.5 |
| M4 | Authorities, recovery, removal, AK rotation (§3.1, §4–§6) | a removed authority obtains no later AK and cannot sign entries accepted by clients that saw the rotation; a used recovery code is useless after the rotation; AK secret against the server; fresh clients: finding F1, contained by head confirmation (§3.1; model update planned) | G0 |
| M5 | Vault removal and epochs (§9) | a removed principal does not learn TKs of later epochs (G7, conditional as in HD-9) | before AP 2.5 |
| M6 | Share link with password (§12, 08) | content secret against the server without `K_link`; with password the link alone is insufficient; recipient accepts only the sender's meta and content; no offline password guessing for the server alone or for a link holder facing an honest server (done, 08 §10) | before AP 2.7 |
| M7 | Request link (§13, 18) | submission secret against the server, also with the link; pinned key and form; explicit non-property: sender authenticity (done, `formal/m7-request-link.pv`) | before request links (phase 3) |
| M8 | Verifiable history and attachment chunks (04 HI-1, HI-2, §4) | a reader accepts as history only the revisions the writer chained from its accepted revision (no swap, no reordering); attachment chunks cannot be reordered, truncated or mixed (done, `spec/formal/README.md`) | AP 2.6 |
| M9 | Emergency access (§14, 12) | the emergency secret and AK stay secret against the server and `k − 1` trustees; no activation without `k` trustees; requests and the veto are authentic; a veto a trustee saw stops its release; the waiting period cannot be shortened by the server; sanity: `k = 1`, a server-held share and a client without waiting period are attacked; documented limit: a withheld veto (done, `spec/formal/README.md`) | AP 3.6 |
| M13 | Vault- and org-log fork resolution (§5.1, 03 FR-6…FR-10) | only a resolution signed by an admin with rights on both branches is accepted; clients converge on the resolver's branch; a resolution cannot undo a removal of the abandoned branch (carry-over); the TK adopted after the switch stays secret; an account switch drops only own entries of the abandoned branch; sanity: without carry-over, without the tail check and without the A-side signer check the attacks are found (done, `spec/formal/README.md`) | OI-16, OI-65 |
| M20 | Entries that name a head (03 §5.1, 04 HD-11, HD-12, OI-308) | a verifier that holds a removal or release accepts for earlier log positions only heads its signer had seen, the same as every other verifier, and never a chain that ends before the named head; a barrier of a superseded identity counts only with its signer's anchor; documented limits: a verifier without the entry (G7), a malicious admin (done, `spec/formal/README.md`) | before OI-308 is implemented |

## 17. Server sessions (OI-9, OI-27, OI-28)

Server authentication is access control, not part of the confidentiality argument (02 §13): it decides who may read
and write which opaque bytes. Encodings are deterministic CBOR; `H`, `LABEL`, `Sign` and `SessionSign` are those of
01 §2, §6 and §6.1.

```
SignIn = { v: 1, server: text,             # the server's public origin, e.g. "https://vault.example.org"
           account: id, authority: id,      # authority: the signing authority; empty bytes for WebAuthn
           challenge: bytes, session_key: bytes(32) }

RequestProof = { v: 1, procedure: text,     # Connect procedure path, e.g. "/symbolon.v1.VaultService/PutHead"
                 token: H(LABEL("session-token") ‖ token), time: uint, nonce: bytes(16),
                 body: H(LABEL("request-body") ‖ body as sent) }
header Authorization:  "Symbolon " ‖ base64url(token)
header Symbolon-Proof: base64url(CBOR({ time, nonce, sig: SessionSign(sk, "server-request", RequestProof) }))
```

- SV-1 (session key): for every session the client generates a fresh session key (01 §6.1). Its private part never
  leaves the device and is discarded with the session.
- SV-2 (authority sign-in): the server returns a 32-byte `challenge` for (account, authority), valid for at most 5
  minutes and usable once, without revealing whether the authority exists (stateless, SV-2a). The authority signs
  `Sign(authority, "server-signin", SignIn)`; the server verifies it with the bundle registered for that authority
  (`RegisterAuthority`) and binds the session to `session_key`. A recovery or passkey authority signing in for a new
  device certifies that device's session key (§4 step 7).
- SV-2a (stateless challenges, OI-39): the begin requests of SV-2, SV-3 and SV-9 are public, so the server stores
  nothing for them. `challenge_id` is a token `v (1) ‖ key id (8) ‖ issued (8, Unix seconds) ‖ nonce (16, random) ‖
  account (16) ‖ subject (16) [‖ session_key (32)] ‖ tag (32)` with
  `tag = MAC(K, "server-challenge", kind ‖ 0x00 ‖ everything before the tag)` (01 §2), `kind` one of `authority`,
  `machine`, `webauthn-login`, `subject` the authority or machine id (zero for WebAuthn), `session_key` only for
  WebAuthn. The tag is the `challenge` of SV-2 and SV-9 and the `nonce` of SV-3. A finish request is accepted only if
  the token's tag verifies under a current server key with the expected kind, `issued` lies at most 30 s ahead of
  the server's clock and less than 5 minutes behind it, and the signature or assertion verifies; only then the server
  records the tag (`app.used_challenges`, kept until the token expires) and refuses it on every later use. A failed
  attempt does not use a challenge up. K: 32 random bytes made by the server, in `app.challenge_keys`; the first
  begin a day after the newest key adds a new one, a key is removed a day and 10 minutes after it was made (so every
  token lives out its 5 minutes), every instance reads the keys at least once a minute (docs/betrieb.md). Purpose:
  nobody can occupy an account's sign-in places from many addresses (formerly 32 stored open challenges per
  account). Access control only (02 §13): whoever has K can mint challenges, but still needs the authority's
  signature or the passkey's assertion. Challenges of signed-in sessions (WebAuthn registration, account deletion)
  stay stored, at most 32 per account.
- SV-3 (WebAuthn login): the WebAuthn challenge is `H(LABEL("webauthn-login") ‖ nonce ‖ session_key)` with the
  32-byte nonce of SV-2a, so the assertion (the deployment's RP ID, 02 RI-5; user verification required) certifies the
  session key. The server returns the nonce with the options (`BeginWebAuthnLoginResponse.nonce`), so that a client can
  recompute the challenge and refuse one that does not bind its own session key (SK-7). Clients remove PRF results
  from `clientExtensionResults` before sending; the server refuses responses that carry any.
- SV-4 (account creation): `CreateAccount` takes a single-use invite token issued by the operator. The challenge is
  `H(LABEL("invite") ‖ token)` (token as printed, UTF-8); the first device authority signs `SignIn` with its own id
  as `authority`.
- SV-5 (session token): 32 random bytes; the server stores only `H(LABEL("session-token") ‖ token)`. A session lives
  at most 7 days (default 24 hours; the server deletes its record 30 days after it expired) and ends earlier when its
  authority is revoked (`RevokeAuthority`, RV-5), its
  credential is removed (with its passkey authority by `RevokeAuthority`, a login-only one by `RevokeCredential`,
  RV-6), the account is disabled or the client signs out. Only the operator disables an account (`symbolon-admin
  account disable`, owner role; `enable` lifts it, never for a deleted account) and the erasure (AD-3); disabling ends
  every session of the account at once, its machines' included, and is recorded in the audit log, and the server
  refuses a disabled account at sign-in, `ResolveAccount`, the recovery fetch and every request. Its share and request
  links, which need no session, answer like unknown links while it is disabled and work again after an `enable` for
  the rest of their lifetime (08 SL-20, 18 RL-21). The creation of a session checks the account itself, on its locked
  row, so a sign-in that was in progress during the disable leaves no session that an `enable` would bring to life; a
  waiting response to a pairing or machine request is not handed out (PR-5, MA-3) and no push ping is sent (17 NT-15)
  while the account is disabled. There is no refresh: clients sign in again, also after an `enable`.
- SV-6 (request proof): the server accepts a proof whose `time` lies between 60 s in the past and 30 s in the future,
  whose signature verifies under the session key (SS-1, SS-2) over the procedure, token hash and body of this
  request, and whose `nonce` it has not seen. Nonces are kept in storage shared by all server instances until the
  window has passed (OI-28), so neither a restart nor a second instance accepts a replay.
- SV-7 (poll tokens): pairing and confirmation rendezvous (§3, §3.1) hand the creator a random 32-byte poll token;
  the server stores `H(LABEL("poll-token") ‖ token)` and releases the response only against the token.
- SV-9 (machine sign-in, 05 §10 MA-3): as SV-2 with `authority` = the machine id and the bundle registered with
  `RegisterMachine`; the session's only privileges are `machine.read` and `agent.request`
  (23 AG-2).
- SV-10 (IdP assertion, phase 4, 24 IP-9…IP-14): for an org whose policy requires an IdP login, a device-authority
  session presents an ID token whose `nonce` is `base64url(H(LABEL("idp-nonce") ‖ session_key))`; the server keeps
  only the expiry of the login per (account, authority, org) and treats sessions of that authority without an
  unexpired record as having no role in the org and its linked vaults. Access control only, like every rule here.
- SV-11 (clock refusal): the server verifies a proof's signature before its time. A proof that verifies but whose
  `time` lies outside the window of SV-6 is refused with `Unauthenticated` and the error detail
  `ProofTimeRejected { server_time }` (the server's clock in Unix seconds, as its `Date` header says anyway); every
  other refusal stays the generic `Unauthenticated` without detail, so a token without the session key learns
  nothing about the clock. The client does not sign in again on this refusal (a new session would fail the same
  way) and reports `client.ErrClock` with `server_time − local time` for display only: a malicious server can claim
  any time, so the value is never used to sign a proof, to judge an expiry or to set a clock. Clients tell the user
  to synchronise the device clock (NTP) and, if it is right, the operator. Both clocks must run within the window,
  so operators and users run NTP (docs/betrieb.md).
- SV-8 (properties): a stolen token is useless without the session key; a captured request is refused when replayed.
  Residual: the nonce store may be lost in a database crash (it is not durable), which reopens a replay window of at
  most 90 s for identical requests. Forging session signatures (Ed25519 only, SS-4) gives at most server-side access,
  which a malicious server has anyway.
- Test vectors: `session-sig.json`.

## 18. Local commit, acknowledgement and rebase

Every account operation (§1–§7) validates its new account-log entries on top of the device's copy and keeps them
there before the caller uploads them, so that envelopes and wraps can name the entries' hashes. Until the server
acknowledges them they are **pending**. A failed upload must never wedge the device (implemented in
`core/account`: `Device.Pending`, `Acknowledge`, `Sync`, `Discard`).

- RB-1 (acknowledgement): an entry is acknowledged when the caller reports a successful upload (`Acknowledge`) or
  when the server serves it back. Entries the device learned from the server (replay, pairing, recovery) are
  acknowledged from the start.
- RB-2 (sync with pending entries): served entries are validated against the acknowledged prefix only (FR-2 applies
  to it unchanged: a different entry there is a fork, a shorter log a rollback). Beyond it the client compares with
  its pending entries: equal entries become acknowledged; a served log that ends before them leaves them pending;
  a different entry where a pending one was to go is a **lost race** (`account.ErrUnacknowledged`), not a fork, and
  changes nothing. A served log that starts inside the pending entries counts only if its first entry equals the
  client's own entry at that seq; an empty served log or a different first entry is reported as a lost race.
- RB-3 (rebase): after a lost race the client discards its pending entries (`Discard`: back to the acknowledged
  prefix and to the AK, identity and recovery marker it held before the operation), syncs, and runs the operation
  again on top of the server state. Re-running re-derives everything that names an entry or a position: new
  entries, AK envelopes, the personal-vault rotate. Wraps that name no entry (identity, ak-prev, keyring) of a
  discarded rotation are orphaned on the server and harmless (they open under no AK in the log, AK-2).
- RB-4 (retry): if the server simply lacks the pending entries (RB-2, no lost race), the client uploads exactly
  `Pending()` again together with the envelopes and wraps of the operation's output; their entry hashes did not
  change. A partial upload acknowledged a prefix of the batch; only the rest is uploaded. A process that may die
  stores a **journal** before it uploads a rotation (the new saved device state and the operation's output,
  `internal/devicelayer`): the next run restores with the journal's state if the served account log holds the
  journalled rotation and uploads the rest. A journal that does not apply is dropped only when the served log holds
  another entry at a journalled position (the rotation can never reach that log); a log that does not reach the
  journalled entries (a rollback, a lagging replica) or holds them while the journal's state does not restore keeps
  it for a later run, since the new AK exists nowhere else.
- RB-5 (fork resolution): a discarded `resolve-fork` returns the device to the state before its first pending entry,
  which for a device without earlier pending entries is its forked state (FR-4); writes stay stopped until a
  resolution is acknowledged or a served branch switches the device (FR-5).
- RB-6 (personal vault): the personal-vault rotate of a rotation (§6 step 4) is uploaded after the account-log
  entries. If the account-log rotate was acknowledged but the vault rotate was not, the client syncs the personal
  vault log and appends a fresh vault rotate to the account's personal epoch (`CompletePersonalRotation`, new TK
  and keyring wrap). Any writable device of the account does this when it loads the keyring, also a running one that
  had validated the personal vault before the rotation, and then re-anchors (RV-2); until it succeeded nothing new is
  written into the personal vault (RV-7). The device that broke off drops the vault entry of its journal once the
  log holds another one for the epoch. A device that is unconfirmed because it lost its client state (07 CS-23)
  writes nothing into the vault and leaves this step to a confirmed device. A rotation refuses to start (`account.ErrPersonalVault`, before anything is
  signed) unless the
  personal vault log it is given is at the account's personal epoch.
- RB-8 (fetch position, OI-32): a client fetches the account log from its last **acknowledged** entry, never from
  a pending one: a server that holds only the acknowledged prefix serves nothing after a pending position, which
  RB-2 cannot tell apart from a lost race. Only acknowledged entries become the persisted high-water mark (07
  CS-10); a mark on a pending entry that a lost race discards would turn the next honest sync into an alarm. So an
  operation's output may be uploaded in several steps (for example the genesis first, the recovery codes later).
- RB-7 (security): the server can turn a fork of entries it never acknowledged into a lost race, but it gains
  nothing: the client keeps only entries signed by authorities of its validated log, and a server that showed the
  discarded entries to other devices is detected by them (FR-2, 07 §7).
- RB-9 (item writes, 04 SY-3, SY-6, OI-77): item revisions are not pending state. A writer sends its blobs and
  its head in one request, and a lost race for the head position stores neither (04 SY-12); one after the other, it leaves
  the blobs at the server as revisions no head references. The client syncs, seals the revision again on top of the new head (new `prev`, new
  IK, so a new `blob_hash`) and writes it; the server stores it next to the loser (content addressing). A writer
  never deletes or reuses the loser, and no other writer can be blocked by it. `ErrConflict` from `PutBlobs` means
  the same bytes are already stored (a repeated upload).

## 19. Notifications without content (phase 3, AP 3.8)

Devices that opted in receive a ping when an object they can read is written; the ping only triggers the normal sync and
carries nothing but the encrypted hint of an open agent request (23 AG-29). Triggers, payload, subscriptions
(`PushService`: register and unregister per device authority), delivery with coalescing, rate limits and SSRF
protection, and the analysis of what the server and the push service learn are specified in
[17-notifications.md](17-notifications.md) (NT-1…NT-24).
