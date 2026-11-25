# 25 Auto-Type in desktop programs (phase 4, AP 4.3)

Draft 1. The desktop app can type the username, password or TOTP code of an item into **another program** (a native
login dialog, a terminal prompt, a remote-desktop client), where the browser extension (spec/14) cannot fill. This
is **input injection**: the app sends key events that the desktop delivers to the window with the keyboard focus.
It adds no socket, no server path and no format that leaves the device, but it creates a capability that is
dangerous in the wrong hands (typing into the wrong window, typing a command into a terminal). The design therefore
keeps that capability as small and as short-lived as the desktop allows.

Rules are numbered TY-1… (AT- is taken by the attachments of 04). Linux with a Wayland session is the only platform
of this draft; X11, macOS and Windows are open issues (§9).

## 1. Parties, goals and non-goals

| Party | Is | May |
|---|---|---|
| Symbolon server | the adversary of 00 | nothing here: Auto-Type sends nothing to it and reads nothing from it but the items it already validates |
| Vault member with write access | may be malicious (00) | choose the values of shared items (username, password, TOTP seed) |
| Webview of the desktop app | may run injected script despite CSP and the IPC filter (konzept 9.3, OI-78) | call any method of `vaultapp.Bindings`, including the Auto-Type methods |
| Compositor and `xdg-desktop-portal` | part of the user's desktop, trusted like the kernel and the key store | see every key event; ask the user for consent; deliver keys to the focused window |
| Target program | the program the user chose to type into | receive the typed values (the user's choice) |
| Other programs of the same user | not trusted with secrets | on Wayland they cannot observe input meant for other clients; on X11 they can (§1.2) |

Goals:

- **AG1** (explicit action): values are typed only after an explicit action of the user in the app, only into a
  window that is not the app's own, and only the values and keys the item's sequence names.
- **AG2** (no observers): no program other than the compositor and the focused target receives the typed keys.
  Sessions where every client can observe or forge input (X11) get no Auto-Type.
- **AG3** (no standing capability): no persistent portal permission, no restore token, no global key grab, no
  `uinput` device, no listening socket. The portal session exists only while it is used and ends with the lock.
- **AG4** (nothing remote decides): neither the server, nor an item, nor an org policy, nor a vault member can
  switch Auto-Type on, define a sequence, or make the app press a key the sequence does not name.
- **AG5** (no clipboard): Auto-Type never uses the clipboard.
- **AG6** (abort on doubt): a lock, a cancel, a portal error or a focus change the app can see stops the run at once;
  a run that is refused types nothing at all.

Non-goals: matching windows to items and typing without a choice in the app (KeePass "global Auto-Type" with window
titles), a global shortcut (OI-261), typing into the app's own window, commands, key combinations or arbitrary text
in a sequence, X11 (OI-260), macOS and Windows (OI-262), and the mobile apps and the CLI (they have no Auto-Type).

### 1.1 Threats

| Id | Threat | Mitigation |
|---|---|---|
| TY-T1 | Another program observes the typed secret: X11 snooping (XRecord, XInput2, `XQueryKeymap`), a keylogger | Wayland only (TY-20): the compositor delivers keys only to the focused client. Keyloggers with root or access to `/dev/input` are a compromised endpoint (00). Typing into an **XWayland** window exposes the keys to every X11 client of that XWayland server (L2) |
| TY-T2 | Focus stealing: a program grabs the focus right before or during typing | Wayland compositors deny focus to clients without an activation token (`xdg-activation`), so a background program cannot take the focus; the app checks its own focus before every key (TY-14) and aborts the run on cancel or lock. The app cannot see which other window has the focus (L1) |
| TY-T3 | Typing into the wrong window: Symbolon itself, a chat, a terminal the user did not mean | explicit click on the item, countdown with the app minimised so that the previous window gets the focus, refusal when the app's window has the focus (TY-13, TY-14), no retyping or repeat; values with control characters are refused (TY-6), so a value never becomes an Enter or a Tab |
| TY-T4 | Portal consent abuse: another program asks the portal for remote control and the user approves thinking it is Symbolon; another program uses Symbolon's session; a stolen restore token | the app asks for consent only directly after the user's click and explains this beforehand (TY-10); the portal binds the session to the app's D-Bus connection (other senders cannot use it); keyboard only, `persist_mode` 0, no restore token is ever requested or stored (TY-10, TY-11) |
| TY-T5 | Hostile item values from a vault member: a newline that submits a half-typed form, `rm -rf ~⏎` into a terminal, megabytes of text | values must not contain control characters or line separators (TY-6), at most 1024 characters each; Enter and Tab come only from the device-local sequence (TY-2, TY-4) |
| TY-T6 | Injected script in the webview starts runs or rewrites sequences | sequences have no literal text and no other keys (TY-4); each run counts against the reveal quota (TY-9); a run needs the portal session the user granted, which ends with the lock and 10 minutes after the last run (TY-11); the app window visibly minimises. A compromised webview inside an open portal session can still type item values with Tab and Enter into the focused window (L3) |
| TY-T7 | A synced or planted sequence | sequences and the switch are device-local, sealed under K_state (TY-1, TY-2, 07 CS-17); a same-user attacker who restores an older file is the compromised-endpoint limit of 00 |
| TY-T8 | The keyboard layout cannot produce a character | the compositor maps keysyms to keycodes with the active layout; the app cannot observe the result (L4) |

### 1.2 Why the portal and nothing else

| Mechanism | Verdict |
|---|---|
| `org.freedesktop.portal.RemoteDesktop`, `NotifyKeyboardKeysym` over D-Bus | **chosen**: the compositor's own consent dialog, scoped to keyboard, per session, bound to the caller's connection; works unprivileged and inside Flatpak; plain D-Bus calls with `godbus/dbus/v5`, which the desktop module already uses |
| `RemoteDesktop.ConnectToEIS` (libei) | not used: hands the app an EIS socket with a full binary protocol (more parser surface, a C library or a new Go implementation) for nothing the keysym call does not give |
| `uinput` (`/dev/uinput`) | rejected: needs root or a udev rule that lets **every** program of the user create input devices, i.e. a standing system-wide capability (AG3); the events reach every window, also the lock screen |
| X11 XTest / `XSendEvent` | rejected for now (OI-260): works only on X11, where every client can observe and forge input anyway; the focus check would be possible there (`_NET_ACTIVE_WINDOW`), but the typed secret is visible to all X clients |
| wlroots `virtual-keyboard-unstable-v1` | rejected: a Wayland protocol client of its own, wlroots compositors only, no consent dialog |

## 2. Switch and storage

- TY-1 (per device, off by default): Auto-Type is off on every device until the user switches it on in the app's
  settings. The switch is device-local (07 CS-17); the server, items, org policies and other devices cannot switch
  it on. Switching it off closes the portal session (TY-11). The mobile apps and the CLI have no Auto-Type.
- TY-2 (sequences are device-local): an item's sequence is chosen on the device and stored with the switch
  (CS-17), never in the item, never synced, never part of a handover. An item without its own sequence uses the
  default `{USERNAME}{TAB}{PASSWORD}{ENTER}`. Sequences of items that no longer exist on the device are dropped at
  the next write.
- TY-3 (file): the file `autotype` holds `{v: 1, enabled: bool, sequences: [ {vault: id, item: id, seq: text} ]}`
  (deterministic CBOR, sorted by vault then item, unique, at most 4096 entries, every `seq` valid by TY-4), sealed as
  in CS-2 with `file` = `"autotype"` and counter 0, at most 1 MiB. A file that does not open, decode or validate is
  `ErrState`: the session refuses to open, as for the settings file (it was not written by this device).

## 3. Sequences

- TY-4 (grammar): a sequence is 1…32 tokens and at most 256 bytes, without spaces or text between tokens:

  ```
  sequence = 1*32token
  token    = "{" name "}" / "{DELAY:" ms "}"
  name     = "USERNAME" / "PASSWORD" / "TOTP" / "TAB" / "ENTER"
  ms       = %x31-39 *3DIGIT          ; 1…5000, no leading zero
  ```

  Names are upper case and exact. At least one of `USERNAME`, `PASSWORD`, `TOTP` must occur. The delays of a
  sequence add up to at most 10 000 ms. Everything else is rejected: literal text, other names (KeePass's `{CMD}`,
  `{VKEY}`, `{APPACTIVATE}`, `{CLEARFIELD}`, key combinations with `+ ^ %`), lower case, nested or unbalanced
  braces, a delay of 0 or with a leading zero. Every accepted sequence has exactly one spelling, so the stored text
  is the parsed text. The parser has a fuzz target.
- TY-5 (values): `USERNAME` is the value of the item's first field of kind `username`, `PASSWORD` the value of its
  first field of kind `password` (the same choice as autofill, 04 AF-6), `TOTP` the current code (RFC 6238,
  computed when the run starts; the seed never leaves Go). Only live, supported items. A token whose value is
  missing or empty refuses the run (`not-found`).
- TY-6 (typed characters): every value is checked before anything is typed. It is refused (`invalid`) if it has
  more than 1024 code points or contains a control character (Unicode category Cc: C0, DEL, C1) or U+2028 / U+2029.
  Such a value would press Enter, Tab or Escape where the sequence names none; it is not partially typed.
- TY-7 (keys): a code point `r` is the keysym `r` for U+0020…U+007E and U+00A0…U+00FF and `0x01000000 + r`
  otherwise (the X11 Unicode keysyms the compositors understand); `TAB` is `XK_Tab` (0xff09), `ENTER` is
  `XK_Return` (0xff0d). Each key is a press followed by a release. Between two keys the app waits at least 8 ms;
  `{DELAY:ms}` waits `ms` more.

## 4. A run

- TY-8 (trigger): a run starts only from the button „Auto-Type" in the item view of the desktop app, one item per
  click. No global shortcut (OI-261), no automatic trigger, no trigger from the browser extension, the server or
  another device.
- TY-9 (preconditions): the app is unlocked, the switch is on, the platform offers typing (TY-20), no other run is
  in progress, and the reveal quota of the app (60 per minute, 600 per hour, shared with reveal and copy) admits one
  more value. Otherwise the run is refused with `locked`, `unavailable` (switch off or platform without typing),
  `invalid` (a run in progress) or `quota`.
- TY-10 (consent): without an open portal session the app creates one: `CreateSession`, `SelectDevices` with
  `types` = 1 (keyboard only) and `persist_mode` = 0, without `restore_token`, then `Start` with an empty parent
  window. The portal shows its own dialog. A cancelled or failed request (response ≠ 0), a missing answer after 120
  s, or a result whose `devices` lack the keyboard bit refuses the run (`cancelled`, `unavailable`) and closes the
  session. Before the first consent the UI explains that the system will ask "to control the keyboard" right now and
  that a request at any other time does not come from Symbolon.
- TY-11 (session lifetime): the portal session ends (`Session.Close`) when the app locks, when Auto-Type is switched
  off, when the app quits, and 10 minutes after the end of the last run; a `Closed` signal of the portal drops it.
  A restore token is never requested, so nothing survives the session.
- TY-12 (resolve first): the sequence is parsed and every value resolved and checked (TY-5, TY-6) before the window
  hides. A refused run types nothing.
- TY-13 (hide and countdown): the app minimises its window, so that the compositor gives the focus back to the
  previously focused window, and waits 3 s. During the countdown the user can focus another window, or cancel by
  returning to the app (TY-14) or with „Abbrechen".
- TY-14 (focus): before the first key and before every following key the app checks that its own window does not
  have the keyboard focus; if it does, the run aborts (reason `focus`). The app never types into its own window.
- TY-15 (abort): a lock, „Abbrechen", the focus check, an error of `NotifyKeyboardKeysym` or a closed portal session
  stop the run before the next key. A key that was pressed is still released. The run does not retry and does not
  type the rest later.
- TY-16 (result): a refusal is an error code of the binding surface (TY-9, TY-10, TY-12); a run that started
  returns `{outcome: "typed" | "aborted", reason, tokens}` with the abort reason (`focus`, `cancelled`, `locked`,
  `keyboard`, `closed`) and the number of tokens completed. The UI never learns a value. Nothing is logged. The window is not restored.

## 5. Platform

- TY-20 (Wayland only): typing is offered only if `XDG_SESSION_TYPE` is `wayland` and `WAYLAND_DISPLAY` is set, and
  the portal `org.freedesktop.portal.Desktop` on the session bus implements `org.freedesktop.portal.RemoteDesktop`
  with the keyboard bit in `AvailableDeviceTypes`. On X11, without the portal or without keyboard support the app
  reports Auto-Type as unavailable with the reason (`x11`, `not-wayland`, `no-portal`).
- TY-21 (portal identity): the app uses a session-bus connection of its own. Every request carries a fresh random
  `handle_token` (128 bits, hex); the app subscribes to `Response` on the request path it predicts
  (`/org/freedesktop/portal/desktop/request/SENDER/TOKEN`, SENDER = its unique name without `:` and with `.` → `_`)
  before the call, accepts the signal only from the unique name that owned `org.freedesktop.portal.Desktop` when the
  session was created and only on the predicted path (or the path the call returned), and treats anything else as
  absent. `Closed` is accepted on the session path from that name only.
- TY-22 (no other channels): no `uinput`, no `/dev/input`, no `ConnectToEIS`, no X11 connection, no cgo for typing.
  The only native code is the focus flag of the app's own GTK window.
- TY-23 (Flatpak): the portal is reachable from the sandbox without extra permissions; the manifest grants none.

## 6. Known limits

- **L1 (no target identity on Wayland):** Wayland gives clients no way to learn which window has the focus (that
  isolation is what protects the typed secret). The app therefore cannot show the target's title or app id before
  typing or detect a focus change between two other windows; it relies on the user's choice, the countdown, its own
  focus check and the compositor's focus-stealing prevention. A program the user starts during the countdown, or a
  window the user clicks, receives the keys.
- **L2 (XWayland):** keys typed into an XWayland window pass through the XWayland server, where every X11 client of
  the session can observe them.
- **L3 (compromised webview):** while a portal session is open (at most until the lock, or 10 minutes after the last
  run), injected script can start runs and set sequences; it can type item values, Tab and Enter into the focused
  window, at the quota's pace and with the window visibly minimising. It cannot type arbitrary text unless it also
  writes an item whose value is that text.
- **L4 (layouts):** a character the active keyboard layout cannot produce may be dropped or replaced by the
  compositor; the app cannot tell. Held modifier keys of the user combine with the typed keys.
- **L5 (portals differ):** GNOME (`xdg-desktop-portal-gnome`) and KDE (`xdg-desktop-portal-kde`) implement
  `RemoteDesktop`; wlroots compositors (`xdg-desktop-portal-wlr`) do not. Dialog texts and whether keyboard-only
  sessions are accepted are up to the portal (OI-263).

## 7. Client state

The file of TY-3 is 07 CS-17.

## 8. Tests

- Parser: table tests for every rule of TY-4 (accepted and rejected), a property that every accepted sequence
  re-encodes to its input, and `FuzzParse` (never panics; accepted input is canonical).
- Keys and values: TY-6 and TY-7 for ASCII, Latin-1, other planes, every rejected class.
- Runs: a fake keyboard and window (`internal/autotype`): consent first, hiding before the countdown, the focus check
  before every key, abort on lock, cancel, focus, keyboard error and closed session, release after a press, nothing
  typed on refusal.
- App: switch off by default, file sealed and strict, sequences device-local, quota, lock closes the session
  (`internal/vaultapp`).
- Portal client: against a fake portal on a private `dbus-daemon` (`desktop/internal/portal`): the request flow,
  options (keyboard only, `persist_mode` 0, no restore token), denial, a missing keyboard bit, signals from a
  foreign sender or path ignored, `Closed`, close on demand.
- Not automated (needs a real desktop session, docs/desktop.md): the GNOME and KDE consent dialogs, delivery of
  keys to the previously focused window, layouts.

## 9. Open issues

OI-260 (X11), OI-261 (global shortcut over the GlobalShortcuts portal), OI-262 (macOS and Windows), OI-263 (portal
differences, wlroots), OI-264 (target identity on Wayland per compositor).
