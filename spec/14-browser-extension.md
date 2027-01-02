# 14 Browser extension and native messaging (phase 2, AP 2.4)

Draft 1. The browser extension (Chrome, Edge, Firefox; Safari later) is a thin surface over the desktop app
(konzept 9.2, 9.3): it holds no vault key, no item index and no account state. It asks the running desktop app for
the logins of the page the user is on and receives a secret only after the user picked one. The extension reaches the
app through a native-messaging host, `symbolon-nm`, which the browser starts and which relays to a local socket of
the app. Extension and app share a **pairing key** agreed once with a confirmation in the app; every later message is
encrypted and authenticated under a session key derived from it, so the host and anything else on the path between
extension and app see only ciphertext. Rules carry the prefix `BX-`. The German rationale is in `docs/extension.md`.

Implementation: `core/crypto/browser.go` (the constructions of §3 and §4), `core/browserext` (wire format, inner
messages, session counters, pairing state, rate limits; strict package, no I/O), `internal/agentsock`
(socket path, dial with peer check), `internal/nmhost` and `cmd/symbolon-nm` (the host), `internal/vaultapp/browser.go`
and `browserpasskey.go` (the app side), `ui/` (pairing dialog, passkey dialog, list of paired extensions), `extension/`
(the extension).

## 1. Threat model (addition to 00)

| Adversary | Can | Cannot |
|---|---|---|
| Malicious server | withhold or roll back items (as everywhere, 04, 07); a writer of a shared vault adds a login for any origin | see or change anything on the extension channel: extension, host and app never send it to the server (BX-1). Nothing new |
| Malicious web page | build any DOM: hidden and offscreen fields, forms posting to another origin, iframes, look-alike or punycode domains, overlays; read the fields of its own origin after a fill; navigate at any time | make the extension look up or fill anything on its own (no page-triggered lookup, no fill on load, no in-page UI to click-jack, BX-20), except a passkey request for itself where the user switched that on, which the user answers in the app (BX-43, BX-46); ask in the name of another origin (BX-45); get a login of another origin (exact matching in the app, BX-23); get a fill into a hidden field, a cross-origin frame or a form that posts to another origin without the user confirming that origin (BX-21, BX-22) |
| Malicious other extension | read and change the DOM of pages it has host access to (it then reads filled values like the page) | connect to the host (the host manifests allow only the Symbolon extension ids, BX-30); send messages to the Symbolon extension (it accepts messages only from its own pages and content script, BX-25) |
| Malicious local process of another user | see the socket path | connect (private directory, socket mode, peer UID check, BX-31) |
| Malicious local process of the same user, without the profile | connect to the app socket or start the host, start pairings, replay or reorder recorded traffic | pair without the user typing the code the real extension shows into the app (BX-11); talk to a pairing without its key (BX-14); replay or reorder messages (BX-15); learn more than whether the app runs and is locked |
| Hijacked host or socket (a manifest pointing at another program, a squatter on the socket path while the app is not running) | read and drop everything the extension sends; run the pairing protocol with the extension as its peer | read or forge requests and answers of a completed pairing (end-to-end between extension and app, BX-14); complete a pairing on either side without the user typing the code the other side shows (BX-11, BX-12) |
| Compromised browser profile (files of the profile read by the attacker) | take the pairing key of the extension's storage and act as the extension while the app is unlocked: candidates for origins it names, secrets of matching logins within the rate limit (BX-41), each of which shows in the app's release log (BX-42) | read the vault, get logins of origins it does not name, outlast a revocation in the app (BX-13). Code running as the user is a compromised endpoint (00); the limit is documented, not defended |

## 2. Transport

- BX-1 (local only): the extension talks only to the desktop app, through the host; neither the extension nor the
  host has any other network access. Nothing of this channel is sent to the server.
- BX-2 (native messaging, browser ↔ host): each message is `uint32 length ‖ UTF-8 JSON` with the length in the
  byte order of the host's platform (the browser's native-messaging framing). The host accepts 1 ≤ length ≤ 65 536
  bytes (`MaxFrame`) and checks the length before it reads the body; it never writes a larger message. A message that
  is not a valid outer message of §5 for its direction ends the host (exit status 1, nothing relayed).
- BX-3 (caller): the host learns the caller from its arguments: Chromium-based browsers pass the extension origin
  `chrome-extension://<32 letters a–p>/` as the first argument, Firefox passes the manifest path and the add-on id
  (1–80 bytes of `A-Z a-z 0-9 . _ @ - { }`). The caller string is that origin or that id. Other arguments or a
  caller outside these forms end the host. The caller is a claim of whoever started the host; it is bound into the
  pairing (BX-11) and compared at every session (BX-14), never trusted for access on its own.
- BX-4 (socket, host ↔ app): Linux: `$XDG_RUNTIME_DIR/symbolon-browser/browser.sock` (inside Flatpak
  `$XDG_RUNTIME_DIR/app/$FLATPAK_ID/symbolon-browser/browser.sock`), macOS: `~/.symbolon/s/browser.sock`, with the rules
  of 09 SA-10 (directory 0700 of the user, socket 0600, stale sockets replaced, a live one stops the start). On Linux the
  directory holds nothing but this socket, in particular not the SSH agent's: a sandboxed browser sees all of it (BX-32). Frames are `uint32be length ‖ UTF-8 JSON` with 1 ≤ length ≤ `MaxFrame`, checked before the
  body is read. The first frame from the host is `attach` (§5); everything after it is the relayed traffic of one
  port. The app checks the peer of every connection (SO_PEERCRED, on macOS LOCAL_PEERCRED): another UID is closed
  without an answer. The host checks before it sends anything that the socket directory is a 0700 directory of its own
  UID and that the peer of the connection has its own UID (BX-31). On Linux it tries the socket of the app's Flatpak
  (`FLATPAK_ID` = `space.symbolon.Desktop`), with the same checks, when the first one does not answer. Windows: OI-132.
- BX-5 (resources): the app serves at most 16 connections at a time (more are closed at once); a connection waits
  at most 10 minutes for its next frame and at most 10 seconds for the rest of a started frame and for writing an
  answer. While the app waits for the user (BX-11, BX-46, BX-47) the question's own deadline holds instead, and whatever
  the extension sends ends the wait, like a closed connection. The host has no timeout of its own: the browser ends it when the extension closes the port.
- BX-6 (the host relays, nothing else): the host reads one message, checks it against the outer schema of the
  extension's direction (§5) and forwards it as a frame; it reads one frame, checks it against the schema of the
  app's direction and forwards it as a message. It keeps no state besides the two streams, holds no key and makes
  the process non-dumpable (09 SA-21). If the app does not run, it answers the first message with
  `{"t":"error","code":"no-app"}` and exits.

## 3. Pairing

The extension (E) and the app (A) agree a pairing key with ephemeral X25519 keys. The user authenticates the
exchange in both directions with short codes derived from the transcript: E shows `code_e`, the user types it into
A; after a match A shows `code_a`, the user types it into E. A commitment makes the codes unguessable for a man in
the middle (SAS with commitment, Vaudenay, Crypto 2005: one try per pairing, success probability 10⁻⁸ for `code_e`).
The second code is needed because E's peer on the host and socket can always run the protocol with E itself: only
the user can tell E that the real app accepted this transcript (model M10, sanity S5).

- BX-10 (messages): `caller` is the string of BX-3; `e_pk`, `a_pk` are X25519 public keys, `n_e`, `n_a` 32 random
  bytes, `id` 16 random bytes chosen by A.

  ```
  E → A  pair-commit  commit = H(LABEL("ext-pair-commit") ‖ e_pk ‖ n_e)
  A → E  pair-keys    a_pk, n_a
  E → A  pair-reveal  e_pk, n_e                              (A checks commit; E shows the code now)
  A      dialog       the user types code_e shown by E; A shows code_a
  A → E  pair-done    id, mac = MAC(K_pair, "ext-pair-confirm", id ‖ th)    or  error "denied"
  E      popup        the user types code_a shown by A
  ```

  with

  ```
  th     = H(LABEL("ext-pair") ‖ len16(caller) ‖ caller ‖ commit ‖ a_pk ‖ n_a ‖ e_pk ‖ n_e)
  s      = HKDF(th, "", LABEL("ext-pair-sas"), 16)
  code_e = u64be(s[0:8]) mod 10⁸, 8 decimal digits with leading zeros
  code_a = u64be(s[8:16]) mod 10⁶, 6 decimal digits with leading zeros
  shared = X25519(e_sk, a_pk) = X25519(a_sk, e_pk)
  K_pair = HKDF(shared, th, LABEL("ext-pair-key"), 32)
  ```

  MAC is 01 §2. Public keys of small order (an all-zero shared secret) are rejected (`crypto.ErrKey`); both key
  pairs are fresh for each pairing and dropped after it. The byte strings above have fixed lengths except `caller`,
  which carries a len16 prefix, so the encoding is injective without CBOR (the extension has no CBOR encoder).
- BX-11 (confirmation in the app): A starts a pairing only while unlocked (else `locked`) and only one at a time
  (else `busy`). After a valid reveal it shows a dialog with the browser kind and the caller and asks for the code
  the extension shows; it never shows `code_e` itself (an unsolicited pairing cannot be confirmed by a click). The
  code typed is compared in constant time; after three wrong codes, a denial, 2 minutes without an answer or a lock
  the pairing is denied; so is it when the extension closes its port or sends anything while the dialog is open (the slot of BX-5 is free at once). After the right code the dialog shows `code_a` with the hint to type it into the
  extension. A code answered after the pairing was denied (the third wrong code, a timeout, a denial, a lock, the
  extension leaving), while the dialog is still closing, stores nothing. A commitment that does not open is a denial
  without a dialog; so is one that is not revealed within 10 seconds (on the app's clock), another message instead of
  the reveal and a connection that ends before it: the slot reserved by `pair-commit` is held for the reveal only
  that long, so a local process cannot keep the pairing `busy`. At most 3 denied pairings per 10 minutes; after that
  every `pair-commit` gets `rate` until the oldest denial is 10 minutes old.
- BX-12 (completion): after the right code A stores the pairing (BX-13) and sends `pair-done`. E shows `code_e` only
  after it received `pair-keys` and sent `pair-reveal`, with the hint to type it into the app; a popup opened again
  while the port is open shows it again (Firefox closes the popup when the user changes to the app). E completes the
  pairing only if `mac` verifies **and** the user typed `code_a` (compared in constant time, three tries); it then
  stores `id` and `K_pair` (the key as a non-extractable WebCrypto key, BX-40). Otherwise E drops the keys; a pairing
  that exists in A only is useless (nobody else has its key) and the user removes it there. E sends no request under a
  pairing it has not completed.
- BX-13 (record): A keeps its pairings in the device-local file `browser-pairings` (07 CS-14):

  ```
  BrowserPairings = { v: 1, pairings: [ Pairing ], counter: uint }
  Pairing         = { id: bytes(16), caller: text, browser: text, key: bytes(32), created: uint }
  ```

  `browser` is "chromium" or "firefox" (from the form of the caller), `created` seconds since 1970. At most 32
  pairings; a 33rd pairing is refused with `invalid`. Removing a pairing (in the app, or `unpair` from the extension)
  deletes the record and ends its open sessions at once.

## 4. Sessions

- BX-14 (session keys): every connection of a paired extension starts with `hello`:

  ```
  E → A  hello     id, n_e'                 (fresh 32 bytes)
  A → E  hello-ok  n_a'                     (fresh 32 bytes)       or error "locked" / "unpaired"
  k_e2a ‖ k_a2e = HKDF(K_pair, n_e' ‖ n_a', LABEL("ext-session") ‖ id ‖ len16(caller) ‖ caller, 64)
  ```

  A answers `unpaired` if no pairing has `id` or its caller differs from the connection's `attach` caller, and
  `locked` while locked (the pairing file is readable only unlocked). Requests and answers are

  ```
  E → A  req  c, box = CAEAD-GCM(k_e2a, "ext-request",  id ‖ u64be(c), JSON request)
  A → E  res  c, box = CAEAD-GCM(k_a2e, "ext-response", id ‖ u64be(c), JSON answer)
  ```

  (CAEAD-GCM of 01 §4, the same construction as the share links, so WebCrypto suffices.) A fresh `n_a'` from A makes
  the keys of every session new: a recorded session cannot be replayed into another.
- BX-15 (counters): the first request of a session has `c` = 1, each later one the next integer (≤ 2⁵³ − 1); A
  accepts a request only with `c` = previous + 1 and answers with the same `c`. E sends the next request only after
  the answer to the previous one and accepts an answer only with the `c` of its open request. A box that does not
  open, a counter out of order or an inner message outside §6 ends the connection without an answer (A) or the
  session (E: it reconnects with a new `hello`). Each passkey request (BX-44) has a connection and a session of its own,
  so that it neither blocks the popup nor outlives its page.
  E sends a read (`status`, `candidates`, `login`, `totp`, `unpair`) whose session broke once more in a new session;
  a write (`save`, `update`) never, because its answer may be lost after A wrote: a second `save` would duplicate the
  item. The popup then reports the error and keeps the captured login, so the user decides.
- BX-16 (lock): locking the app ends every extension connection; a new `hello` then gets `locked`. Session keys live
  only in memory.
- BX-17 (rate limits, OI-78 follow-up): per pairing, A releases at most 10 secrets (`login`, `totp`) per minute and
  60 per hour, answers at most 120 `candidates` per minute and accepts at most 20 writes (`save`, `update`) per hour;
  beyond that the answer is the error `rate` and nothing is released. A `passkey-begin` for a sign-in that A accepts
  counts as a secret; beyond the limit A does not accept it. Only `login`, `totp`, `save` and `update`
  count as user activity for the idle lock (the user picked something), and the user's answer to a passkey dialog;
  `status`, `candidates` and `passkey-begin` do not.

## 5. Outer messages (JSON)

Every message is one JSON object with the key `t` and exactly the keys listed; unknown or missing keys, duplicate
keys, other value types, non-canonical base64 and trailing data are rejected. Bytes are base64url without padding.
`v` is 1. Numbers are integers 0…2⁵³ − 1 without fraction or exponent.

| Direction | `t` | Keys |
|---|---|---|
| E → A | `pair-commit` | `v`, `commit` (32) |
| E → A | `pair-reveal` | `pk` (32), `nonce` (32) |
| E → A | `hello` | `v`, `id` (16), `nonce` (32) |
| E → A | `wake` | `v` |
| E → A | `req` | `c`, `box` (61…16 445 bytes) |
| A → E | `pair-keys` | `pk` (32), `nonce` (32) |
| A → E | `pair-done` | `id` (16), `mac` (32) |
| A → E | `hello-ok` | `nonce` (32) |
| A → E | `awake` | – |
| A → E | `res` | `c`, `box` (61…32 829 bytes) |
| A → E | `error` | `code`: `locked`, `unpaired`, `busy`, `rate`, `denied`, `invalid`, `no-app` |
| host → A | `attach` | `v`, `caller` (BX-3), `browser` (text ≤ 512 bytes, display only: the browser's program, best effort) |

The order is enforced by A: `attach`, then either a pairing (`pair-commit`, `pair-reveal`) or a session (`hello`,
then `req`*); after `pair-done` a `hello` may follow on the same connection, and so it does after `awake`, the answer to
a `wake` (BX-47). Anything else ends the connection.

## 6. Inner messages (JSON, inside `box`)

Same strictness as §5. A request names an operation `op`; an answer is `{"ok": {…}}` or `{"error": code}` with
`code` one of `locked`, `not-found`, `invalid`, `rate`, `unavailable`, `integrity`, `withheld`, `unknown`. Every
`origin` is a web target of 04 AF-1 (`scheme://host[:port]`, https or http, ASCII host); anything else is `invalid`.

| `op` | Request keys | Answer `ok` |
|---|---|---|
| `status` | – | `{}` |
| `candidates` | `origin` | `{"items": [{"id", "title", "username", "totp": bool}], "passkey": bool, "verifies": bool}`, at most 50 items, by title (04 AF-3…AF-6); BX-48 |
| `login` | `origin`, `id` | `{"username", "password"}` |
| `totp` | `origin`, `id` | `{"code", "validFor"}` (seconds) |
| `save` | `origin`, `title`, `username`, `password` | `{"id"}` |
| `update` | `origin`, `id`, `password` | `{"changed": bool}` |
| `unpair` | – | `{}` |
| `passkey-begin` | `origin`, `kind` (`create` or `get`), `request` (the page's options as JSON text) | `{"accepted": bool, "verifies": bool}` |
| `passkey-finish` | – | `{"result": "done" \| "elsewhere" \| "cancelled" \| "exists", "response": text}` (`response` is `""` without `done`) |

- BX-23 (what is released): `candidates` returns, per live login matching the origin (04 AF-3…AF-5), only its id,
  title, first user name and whether it has a TOTP seed. `login` and `totp` check the match again for the same
  origin (AF-6) and answer `not-found` otherwise; `totp` returns only the current code (never the seed).
- BX-24 (writes): `save` creates a login in the personal vault with the title (1–200 bytes, default the host),
  the user name, the password (each at most 4096 bytes) and the origin as its only URL. `update` replaces the first
  password field of a login that matches the origin (AF-6) and answers `changed: false` without writing if the
  password is the same. Both write through the app's normal write path (04 SY-3, signed revisions).
- BX-18 (sizes): a request's JSON is at most 16 384 bytes, an answer's at most 32 768 bytes. In `candidates` every
  title and user name is cut to 256 bytes (at a character boundary); an answer that would still be larger is cut to
  the items that fit. A `login` answer that would be larger (a password of many kilobytes) is the error `invalid`.

## 7. The extension

- BX-20 (explicit action only): the extension never acts on page load. A lookup happens when the user opens the
  popup (toolbar button or its keyboard shortcut); a fill, a TOTP fill and a save happen only on a click (or Enter)
  in the popup. There is no UI inside the page (no inline menu, no icon in fields), so nothing can be overlaid or
  click-jacked. The page has no channel to the extension: the content script listens to no page events except
  `submit` (BX-26) and to no `postMessage`. The one exception is a passkey request on a host that the user switched on
  (BX-43): a page can ask there, after an action of the user in the page, and gets its answer only through the app's dialog.
- BX-21 (where it fills): only the top frame (frame 0) of the active tab, and only if its document's origin is an
  https or http origin (no opaque, `file:`, `data:` or extension origins). Fields in iframes (same- or cross-origin)
  are never filled. The document's origin is `self.origin`, not the URL: a document served with `Content-Security-
  Policy: sandbox` (without `allow-same-origin`) has an opaque origin, serialised `"null"`, while `location.origin`
  and the tab's URL still name the site; the content script answers detect, fill, code and read only if
  `self.origin` is not `"null"` and equals `location.origin`, and reports no submit otherwise (detect answers
  "blocked"). A field is fillable only if it is connected, enabled, not read-only, not `type=hidden`, it and
  all its ancestors are rendered (no `display: none`, `visibility: hidden|collapse`, `opacity` below 0.1,
  `content-visibility: hidden`, `hidden` or `inert` attribute), its box is at least 4×4 CSS pixels and intersects
  the document, and the element at the centre of its box is the field itself or inside it (not covered by an
  overlay). The password field is the first fillable `input[type=password]` with `autocomplete=current-password`,
  else the first fillable one; the user-name field is the fillable `autocomplete=username` field of the same form,
  else the nearest fillable text, email or tel input before the password field in the same form (or document).
  Without a password field only an explicit user-name field (`autocomplete=username` or `email`) is filled (the first
  step of a two-step sign-in). A one-time code goes into the fillable `autocomplete=one-time-code` field, else a
  fillable text field named like a code, else the focused text field.
- BX-22 (form target): the rule covers the forms of all fields that a fill would write to: the user-name and the
  password field of a login, and the field a one-time code goes into, whether it was found or is the focused one
  (BX-21). The content script resolves the `action` of each of these forms and the `formaction`
  of every button and input whose form owner is that form, wherever it is in the tree: this includes submitters
  associated through the `form` attribute from outside the form and image buttons (which `form.elements` omits),
  and excludes elements inside the form that name another one. A target that is not https or http (`javascript:`,
  `data:`, `mailto:`, an app) is never filled. A target of another origin than the page is shown in the popup ("sendet an
  …") and filled only after the user confirms exactly that origin; when the targets name more than one other origin
  nothing is filled (the popup shows one origin, and a confirmed one must not cover another); an http target
  of an https page is never filled. The targets of a login and of a one-time code are determined, shown and confirmed
  separately; the content script determines them once more immediately before it writes. A one-time code that is not
  filled is shown in the popup with the reason, for typing.
- BX-25 (messages inside the extension): the background accepts messages only from its own extension id: from its
  popup page (no tab) and from its content scripts in frame 0 of a tab, whose origin it takes from the browser
  (`sender.origin`), never from the message. It registers no external message listener and has no
  `externally_connectable`. The content script accepts messages only from the background.
- BX-26 (fill and origin re-check): the background asks the app for candidates of the active tab's origin as
  reported by the browser, shows them in the popup, and after a pick asks the app for the secret of that item and
  that origin (BX-23). It injects the fill into frame 0 of that tab; the content script compares `location.origin`
  with the origin of the request immediately before it writes and fills nothing on a mismatch. A fill sets the
  values through the input's value setter and dispatches `input` and `change`; secrets are dropped after the fill.
- BX-27 (saving): the content script runs in a tab only after the user opened the popup there (activeTab). It then
  watches `submit` in the top frame; on a submit with a non-empty password it sends user name and password to the
  background, which keeps them in session storage (memory only, never on disk) for at most 5 minutes per tab and
  marks the toolbar button. The popup offers "Speichern" (or "Passwort aktualisieren" when a candidate has the same
  user name) for the origin of the captured page; nothing is written without that click. A captured password equal
  to the one just filled in that tab is not offered. The popup also offers to save the values currently in the form.
- BX-28 (display): the popup shows the origin in ASCII (punycode labels `xn--` as they are, with a hint "internationaler
  Domainname"), marks http pages as unencrypted, and renders every string from the app as text.
- BX-29 (permissions, manifest): `activeTab`, `scripting`, `nativeMessaging`, `storage` and nothing else: no host
  permissions at the installation (optional ones only for passkeys, one host at a time, BX-43), no `<all_urls>`, no `tabs`,
  no `clipboardWrite`, no `webRequest`. `activeTab` grants access to the
  active tab only after a user gesture on the extension (toolbar button or shortcut), which is exactly when the
  extension needs it (BX-20). Content security policy for extension pages: `default-src 'none'; script-src 'self';
  style-src 'self'; img-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'`. No remote code, no `eval`, no analytics, no network access.

## 8. Native-messaging manifests

- BX-30: the host is registered as `space.symbolon.nm` with `type: stdio` and the absolute path of `symbolon-nm`.
  Chromium-based browsers (Chrome, Chromium, Edge, Brave) list exactly the Symbolon extension origins in
  `allowed_origins`; Firefox lists exactly `symbolon@symbolon.space` in `allowed_extensions`. User-level manifests on
  Linux and macOS are written by `symbolon-nm install` with mode 0644 into the browsers' per-user directories;
  `symbolon-nm uninstall` removes them. Store ids are added with AP 2.10 (OI-131).
- BX-31 (peers): see BX-4. Both sides check that the other side runs as the same user; the content of the channel
  is protected end to end (BX-14), so a hijacked host or manifest gains nothing but the ability to drop messages.
- BX-32 (browsers from Flatpak, OI-135): such a browser cannot start a program outside its sandbox. `symbolon-nm install`
  puts a copy of the host and the manifest into the browser's own data directory (`~/.var/app/<id>`) and gives the browser
  access to the two directories of BX-4 and to nothing else (`flatpak override --user
  --filesystem=xdg-run/symbolon-browser:create` and the same below `xdg-run/app/space.symbolon.Desktop`). With `:create`
  Flatpak makes the directory (0755) when the browser starts before the app; the app sets a directory of its own user that
  nobody else may write to 0700 before it opens the socket and refuses any other. The browser could replace its copy of
  the host or the socket: that is the hijacked host of BX-31. The app has no right to run the command; it shows it, and the
  user runs it once, and again after a release that changes the host. Snap is not supported.

## 9. Storage in the extension

- BX-40: the extension stores only its pairing (`id` and `K_pair`, the key as a non-extractable HKDF key in
  IndexedDB), beside it one bit, whether the app could last verify the user (BX-48), and in session storage per-tab
  pending saves (BX-27) and, per tab and host, until when a locked app is left alone (BX-47). The hosts with passkeys are
  the browser's own list of granted permissions. No item, title, user name or password
  is stored on disk; session keys and secrets live only in memory.
- BX-41 (limits): a non-extractable key cannot be read by script of the extension, but it is stored in the profile
  on disk; an attacker with the profile files (or code as the user) can use it until the user removes the pairing in
  the app. This is the compromised-endpoint limit of 00.
- BX-42 (release log, OI-136): so that the user can notice a pairing that is used without them, A logs every
  release. Before it sends the answer of a `login` or `totp`, or of a sign-in with a passkey (BX-46), A appends a record to the device-local file
  `browser-releases` (07 CS-14):

  ```
  BrowserReleases = { v: 1, since: uint, releases: [ Release ] }
  Release         = { pairing: bytes(16), at: uint, origin: text, item: text, title: text,
                      kind: "login" | "totp" | "passkey" }
  ```

  `at` is seconds since 1970, `origin` the request's origin (AF-1), `item` and `title` the item's id of the binding
  contract and its title at the release. If the record cannot be written, the request is answered `unavailable` and
  nothing is released. A keeps the newest 100 records per pairing; removing a pairing removes its records. `since` is
  0 for a log kept from its start; a file that does not open is replaced by an empty log whose `since` is the time of
  the replacement, and the view says that the log is complete only from then. The desktop app shows the log of each
  pairing, newest first, in its extension settings (`ListBrowserReleases`). `candidates`, `save`, `update` and a new
  passkey are not logged: they release no secret, and a write is visible in the item's history (04 HI). The log is visibility, not a
  defence: code running as the user can delete the file (then `since` changes) or put back an older copy of it.

## 10. Passkeys

A page's `navigator.credentials` request can be answered with a passkey of the vault (29). The app decides and the user
confirms there; the page and the extension never see a key, and never learn why the app does not answer.

- BX-43 (site permission): the extension declares `https://*/*` as an optional host permission, holds none after the
  installation, and asks for exactly one host (`https://<host>/*`) in the user's click in the popup; the browser asks the user.
  Two scripts then run there from the start of a page, only in the top frame: the page script in the page's own world
  (`MAIN`), which stands before `navigator.credentials`, and the relay in the extension's (`ISOLATED`). They follow the
  browser's list of permissions; switching a host off also ends them in pages that are open. Only a permission for exactly
  one host counts: one for all pages, which the user can give in the browser's settings, switches no host on.
- BX-44 (the browser goes on): the page script hands a request to the browser's own function with the page's own options
  unless it is for a public key only, not for a form field (`mediation` `conditional`) or silent, and the relay takes it: an
  action of the user in the page is recent, the page has the focus and may use passkeys by its Permissions Policy (where the
  browser tells), and no other request of the page is open. So does every request that E or A
  does not take: no pairing or app, a request over 16 384 bytes, `accepted` false, no answer to `hello` or `passkey-begin`
  within 5 seconds each (a sync that runs holds the answer up), an error. If the app is locked, E sends `wake` (BX-47), unless the request names only credentials
  whose transports are known and are neither `internal` nor `hybrid`. After `accepted` the page gets:

  | End | Page |
  |---|---|
  | `done` | the credential |
  | `elsewhere` | the browser's own function |
  | `cancelled`, or the page's `timeout` (10 seconds to 2 minutes, from its request on) | `NotAllowedError` |
  | `exists` | `InvalidStateError` |
  | a lost connection, a lock or an error | for a sign-in the browser's own function; for a new passkey `NotAllowedError`, because it may have been saved |
  | the page's `signal` | its reason; one that is aborted before starts nothing |

  Each request has a port between relay and background that ends with the page, and a connection to A of its own. The end
  of the port for any reason ends the connection, and with it a wait for the unlock and the dialog (BX-46). Before the
  browser's own function runs after all, the page script waits up to 30 seconds for the page to have the focus again.
- BX-45 (origin): everything from the page's world is foreign. The background takes a request only from the relay (own
  extension id, a tab, frame 0) of an https origin with at least two labels whose host is switched on, and sends A the origin
  that the browser names (`sender.origin`). A checks the RP ID against it (29 PA-7). The page learns the outcome of its
  own request only, never why the browser goes on.
- BX-46 (confirmation in the app): `passkey-begin` is answered at once and shows nothing: `accepted` is true only if A can
  serve the request (29 PA-1, PA-2, PA-7; a sign-in has a matching passkey), no other passkey dialog is open, and the
  origin had fewer than three accepted requests within a minute, and the limit of BX-17 has room, which only a confirmed
  sign-in uses up. `passkey-finish` then shows the dialog in A's own window and is
  answered only after the user decided there; without an accepted `passkey-begin` before it, it ends the connection. The
  dialog names the host with its port. It closes with the page's connection, a lock, and after 2 minutes (`cancelled`).
  A's window gives the focus back to the browser only after an answer of the user. It never does so after another end, also not of a
  `wake`: the user may be typing a PIN, and the rest of it would go to the page. A then says that the page gave up. The request of
  another page takes the place of the one on the screen only after the user closed that (09 §7, as for BX-11). No button has the focus at first
  (only a PIN field takes it), and the one that confirms is inert for the first second. At the click A looks again: the passkey is unchanged, its item is live in a
  vault that is not stopped, the pairing still exists; an item that gets a new passkey has none yet. Other changes do not
  matter. A sign-in is logged before the answer goes out (BX-42). `exists` is sent only after the user saw that an
  excluded credential is here (29 PA-10). A failed save keeps the dialog open to try again. If the request ended meanwhile, by the
  page or the user, A says afterwards that the passkey may have been saved, or that it was, and offers to remove it (29
  PA-9); that holds up no other request.
- BX-47 (`wake`): a paired extension that got `locked` may send `wake` as the first message after `attach`, without a
  pairing id or an origin. A shows its unlock screen with the note that a browser waits and names no site, because nothing is
  checked yet. It answers `awake` once the app is unlocked and the items can be read, and the extension goes on with
  `hello` on the same connection; if nothing follows within 10 seconds, A closes it. "Nicht jetzt" and 2 minutes without an
  unlock are `denied`: E then leaves the app alone for this tab and host for 10 minutes or until the user opens the popup. Three of these within 10 minutes give `rate`, and so do five
  questions for an unlock within a minute, however they ended; another open question gives `busy`, an app without a device
  `unpaired`. A page that gives up closes the connection, which ends the wait. The unlock is no
  confirmation and no verification of the user for the request that follows (29 PA-5). If A then does
  not take the request, the prompt closes and the browser goes on.
- BX-48 (`verifies`): `candidates` and `passkey-begin` tell E whether this device can verify the user for a request (29
  PA-5), `candidates` also whether a passkey of the vault may be used on the origin. E keeps the first bit (BX-40) and tells
  a page on a switched-on host that there is a platform authenticator only if it is paired and the bit is true; else
  the browser's own answer holds. It does not ask A for that, so the answer is the same while A is open, locked or not running.
  The second bit stays in the popup.

## 11. Tests

Harness rows (06): `TestRule_BX_ServerOutOfPath` (BX-1: the browser packages import no transport), and
`TestRule_BX_LocalPeer` (BX-11, BX-14, BX-15: a local peer without the key, with a forged commitment, a replayed or
reordered request, a request of another session). `core/browserext` has golden files of every outer and inner
message (`testdata/messages.golden`, also parsed by the extension's tests) and fuzz targets for the parsers;
`core/crypto` has vectors (`spec/test-vectors/browser-ext.json`, checked by Go and by the extension's WebCrypto
code). The host has tests of framing and limits and a fuzz target; the app side is tested with the in-memory server
over a real socket (the reveal deadline and the code after a denial of BX-11: `TestBrowserPairingRevealDeadline`,
`TestBrowserPairingAnswerAfterDenial` in `internal/vaultapp`). Form detection is tested on a corpus of pages
(`extension/src/content/corpus`). Model M10 (`spec/formal/m10-browser-pairing.pv`) covers BX-10…BX-15. An
end-to-end test runs the built extension in Chromium with the host installed for a throwaway profile and the app
logic on the memserver (`make extension-e2e`, `extension/e2e`, `TestBrowserE2E` in `internal/vaultapp`): pairing
with both codes (BX-10…BX-12), a fill on the page's origin and nothing for another origin (BX-23, BX-26), nothing
while locked (BX-14, BX-16), and no answer accepted from a program on the socket without `K_pair` (BX-14, BX-31). With a
local https site that checks the answers as an independent relying party it makes a passkey, signs in with it and lets the
browser's own authenticator answer (BX-43, BX-44, BX-46); the long form, outside pull requests, adds a refusal, the page's
signal, a closed tab, the unlock, an old host and a missing one. The extension's unit tests cover BX-43 to BX-45, BX-47 and
BX-48 with the page script, the relay and the background joined (`src/passkey`).
