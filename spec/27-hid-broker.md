# 27 FIDO device broker for the desktop Flatpak

Draft 1 addition (2026-12-18). Rationale, alternatives and the review of the design are in
[docs/entwurf-security-key-standard.md](../docs/entwurf-security-key-standard.md); where they disagree, this file
wins. Related: 05 §2.1 (SK-1…SK-10), 07 §2.4 (KS-9…KS-16), OI-233.

## 1. Purpose and scope

The desktop app runs in a Flatpak sandbox that grants no device but `dri` (07 §2.4). Security keys are reached over
`/dev/hidraw*` (05 SK-2), which the sandbox does not expose; `--device=all` would expose every device (camera,
microphone, every USB and HID device) to the process that also runs the network code and the webview (26). The
**FIDO device broker** gives the app access to FIDO security keys only: it opens the hidraw nodes of FIDO devices and
passes their file descriptors over the session bus. Everything CTAP (05 SK-1…SK-9), the PIN and every
`hmac-secret` output stay inside the app. Nothing secret crosses the bus, which any process of the user can monitor.

The broker serves the desktop Flatpak only. The CLI and a desktop app outside Flatpak open `/dev/hidraw*` themselves
(SK-10). A FIDO2 portal of xdg-desktop-portal that passes `hmac-secret` / PRF with user verification and keeps SK-1
would replace the broker (OI-275).

The broker never passes a TPM descriptor (`/dev/tpmrm0`): it would give the sandboxed app the whole TPM of the user. For
the TPM2 key store it relays single commands from an allow-list instead (HB-11, 07 KS-25).

## 2. Interface

- HB-1 (name and methods): the broker owns the well-known name `space.symbolon.Desktop.Hid` on the session bus
  (a sub-name of the app id, which no other Flatpak owns without an explicit `--own-name`) with object path
  `/space/symbolon/Desktop/Hid` and interface `space.symbolon.Desktop.Hid1`:
  - `ListFIDODevices() → a(ss)`: per device an opaque id (16 random bytes in hex, valid for the broker's lifetime)
    and the product name (`HIDIOCGRAWNAME`, NFC, at most 128 bytes) as a hint only; the app shows the name it reads
    itself from the received descriptor; at most 8 entries;
  - `OpenFIDODevice(s id) → h`: one file descriptor of that device.
  
  At the same path it has the interface `space.symbolon.Desktop.Tpm1` with one method (HB-11). It has no other method, property or signal (besides the standard `org.freedesktop.DBus.Peer` and
  `Introspectable` answers of the D-Bus library). Errors carry only the names
  `space.symbolon.Desktop.Hid1.Error.UnknownDevice` (unknown id, device gone or unplugged since the scan),
  `space.symbolon.Desktop.Hid1.Error.Refused` (HB-2 3 failed, or it already holds 64 descriptors for replies) and
  `org.freedesktop.DBus.Error.NoServer` (it is ending), never a reason. It reads
  no file but sysfs, `/proc/devices` (the check of HB-3 1, which it shares with the app), `/dev/hidraw*` and `/dev/tpmrm0`, writes
  none, opens no socket but the bus and those of HB-11 and keeps no state but the id map and the relays. It keeps a descriptor it handed over for at
  most 5 s (the reply that carries it is sent after the method returns). It exits 60 s after the last call: it gives
  up the name first, so that a later call activates a new instance, waits for running calls and for the replies of
  the descriptors it handed over and for the TPM relays, then closes them. It is started on demand by D-Bus activation.
- HB-2 (device selection): a device qualifies only if all hold, checked in this order on every call:
  1. its report descriptor (`/sys/class/hidraw/<n>/device/report_descriptor`) declares usage page `0xF1D0`,
     usage `0x01` (`ctap.IsFIDO`, SK-2);
  2. its resolved sysfs path (`/sys/class/hidraw/<n>` → `/sys/devices/…`) does not lie under `/sys/devices/virtual/`
     (uhid devices: user space can create those where `/dev/uhid` is granted to the user, for example by
     `steam-devices`);
  3. after `open(O_RDWR|O_CLOEXEC|O_NONBLOCK)`, on the open descriptor: `HIDIOCGRAWINFO` reports bus type `BUS_USB`
     (3), `HIDIOCGRDESC` yields a descriptor that passes 1, and `fstat` with `/sys/dev/char/<major>:<minor>` gives a
     path that passes 2 (the node may have been renumbered, or replaced by a uhid device, between the sysfs check
     and the open).
  
  A device that fails is closed and skipped; the reason goes to the broker's log (journal), never to the caller.
- HB-3 (check in the app): the app trusts no descriptor it receives, whoever owns the bus name. Before any CTAP
  traffic it checks, on the descriptor:
  1. `fstat`: a character device whose major number is the one `/proc/devices` lists as `hidraw`;
  2. `/sys/dev/char/<major>:<minor>` resolves to a path that does not lie under `/devices/virtual/`;
  3. `HIDIOCGRAWINFO`: bus type `BUS_USB`;
  4. `HIDIOCGRDESC`: the FIDO usage of HB-2;
  5. it sets `O_NONBLOCK` (`fcntl`): a descriptor received over D-Bus arrives blocking even if the sender opened it
     non-blocking, and SK-2 needs the 60 s limit and `CTAPHID_CANCEL`.
  
  A descriptor that fails any check is closed (`ctap.ErrDevice`, shown as "security key refused" with the reason).
  Sysfs and `/proc/devices` are visible inside the Flatpak sandbox (checked on Fedora 45, `org.gnome.Platform` 50).
  Consequence: whoever owns the name can only hand over real USB hidraw nodes with the FIDO usage that the user may
  open anyway. A programmable USB device that claims to be an authenticator passes; that is the case of SK-9 and of
  the attestation check (05 SK-4a).
- HB-4 (when): the app calls the broker only on a user action that needs a key (setup, unlock, adding or removing a
  key) and closes every descriptor when the ceremony ends, fails or is cancelled. It calls `OpenFIDODevice` once per
  device it uses.
- HB-5 (path order): the app's opener (`ctap.Opener`) first tries `/dev/hidraw*` directly (this works when the user
  has granted `--device=all` with `flatpak override`, the documented emergency path) and then the broker. Its errors
  distinguish "broker unavailable" (no owner and no activatable service, or no answer), "no security key" (the broker
  lists none, or sysfs shows no FIDO node at all, whether the broker is reachable or not) and "security key refused"
  (HB-3, with the reason; or the broker's `Refused` / `UnknownDevice`).
- HB-6 (no silent downgrade): at setup without a reachable broker the app shows the installation hint and offers the
  other ways of 07 KS-14g explicitly; it never chooses a weaker key store on its own. At unlock of a device whose key
  store is `security-key` (KS-14) it names the emergency path of HB-5 and never offers to move the platform secret to
  the Secret Service (02 DV-4).

## 3. CTAP surface

- HB-7 (command allow-list): over any connection (broker, direct hidraw, CLI) the client sends only the CTAPHID
  commands `INIT`, `CBOR`, `CANCEL` and, inside `CBOR`, only `authenticatorGetInfo`, `authenticatorMakeCredential`,
  `authenticatorGetAssertion` and the `authenticatorClientPIN` subcommands `getPINRetries`, `getKeyAgreement`,
  `getPinToken` and `getPinUvAuthTokenUsingPinWithPermissions` (built-in verification runs through the `uv` option
  of the command, 05 SK-5), and of `authenticatorCredentialManagement` (0x0a, preview 0x41) the subcommands that list: 2 to 5
  (05 SK-6a). `CTAPHID_KEEPALIVE` and `CTAPHID_ERROR` are only received. Every other command
  (`authenticatorReset`, `setPIN`, `changePIN`, changing or deleting a credential, bio enrollment, authenticator config, large
  blobs, vendor commands, `CTAPHID_WINK`, `LOCK`, `MSG`) is refused in `internal/ctap` before it is framed
  (`ctap.ErrCommand`). This is 05 SK-6 ("the client never sets, changes or resets a PIN or the key"), now enforced.
- HB-8 (limits, known): a descriptor gives the holder the whole CTAP surface of that key, not only `hmac-secret`.
  HB-7 binds an honest app; an app that is compromised (for example through its webview, 26) can ask the user for a
  touch that resets the key or burn the PIN retries. A user who uses the same key for the system login (pam_u2f) or
  disk unlock (LUKS FIDO2) then loses those as well. Every unsandboxed process of the user can open the same hidraw
  node, read the responses, send commands on an observed channel (denial of service) and steal reports; it cannot
  inject input reports through hidraw (only through uhid, HB-2 2). PIN hash and `hmac-secret` stay protected by the
  CTAP key agreement against a passive reader; an active local attacker is the compromised endpoint of 00 (SK-9).
  The broker adds nothing to either.

## 4. Packaging

- HB-9 (Flatpak, normative default): the broker is a Flatpak of its own, `space.symbolon.Desktop.Hid`, from the same
  remote and with the same signing key as the app (OI-161), updated with it by Flatpak; the release carries its
  bundle like the app's (16 §7). Its permissions are exactly
  `--device=all`, `--unshare=network`, `--unshare=ipc`, no filesystem, `--own-name=space.symbolon.Desktop.Hid` and
  no other bus access; Flatpak exports its D-Bus service file, so it is activated on demand. No code runs outside a
  sandbox. The app talks to the name without `--talk-name`: a Flatpak may call names below its own app id (checked).
  The broker cannot identify its caller (it does not see the caller's PID namespace); access follows the Flatpak bus
  policy: the app by its app id, another Flatpak only with a visible `--talk-name=space.symbolon.Desktop.Hid` (no
  more than it could get with `--device=all` itself), unsandboxed processes always (they can open hidraw anyway).
  HB-3 is the boundary in every case. The program refuses to run unless `FLATPAK_ID` is
  `space.symbolon.Desktop.Hid`: the caller check of HB-10 is not implemented, so it must not run as a host program.
- HB-10 (host binary, optional): distribution packages MAY ship the broker as a host program
  (`/usr/libexec/symbolon/symbolon-hid` with a D-Bus service file). Such a broker MUST check its caller before
  `ListFIDODevices` and `OpenFIDODevice`:
  1. `GetConnectionCredentials` of the sender yields `UnixUserID` equal to its own and `ProcessFD`; without
     `ProcessFD` it refuses (dbus-broker and `dbus-daemon` 1.16 provide it, checked);
  2. it opens `/proc/<pid>` from the `ProcessID`, then checks that the pidfd still refers to a live process
     (`pidfd_send_signal` with signal 0), then reads `.flatpak-info` with `openat(…, "root/.flatpak-info",
     O_NOFOLLOW)` relative to that directory;
  3. `[Application] name` MUST be `space.symbolon.Desktop`. The PID is the one of the app's `xdg-dbus-proxy`, which
     Flatpak starts with the app's `.flatpak-info` (checked); everything else is refused.
  
  An unsandboxed process can present a forged `.flatpak-info` through an unprivileged user namespace; it gains
  nothing, because it can open hidraw itself (06). A host broker is updated by the system package manager only; the
  app's updater (16) does not touch it (OI-278).

## 5. TPM relay

- HB-11 (07 KS-25, `internal/hidbroker/tpm.go`): `OpenTPM() → h` of `space.symbolon.Desktop.Tpm1` opens `/dev/tpmrm0` for
  this one connection and returns one end of a `SOCK_SEQPACKET` socket pair; the broker keeps the TPM's descriptor and
  relays the commands of 07 KS-25c, one packet each. Errors are
  `space.symbolon.Desktop.Tpm1.Error.NoDevice` (no node), `space.symbolon.Desktop.Tpm1.Error.NoAccess` (the user is not in the
  group of the node) and `Refused` (16 relays run already, or HB-1's limit of descriptors). A relay ends with the
  app's end of the socket, after 2 minutes, or with a command that is not on the list. Anyone who may call the broker (HB-9) may
  open one: with it they can use up PIN attempts, no more.

## 6. Threats (summary)

| Threat | Rule | Outcome |
|---|---|---|
| Another Flatpak owns or answers on the broker name | HB-1, HB-3, HB-6 | Only with an explicit `--own-name`; it can hand over nothing but real USB FIDO hidraw nodes, or report "no key" (denial of service; no silent downgrade) |
| Another Flatpak calls the broker | HB-9, HB-10 | Only with a visible `--talk-name` (A) or not at all (B) |
| A descriptor of a file, pipe, socket, `/dev/null`, a non-FIDO or non-USB HID device, a uhid device | HB-2, HB-3 | Refused before any CTAP traffic |
| A fake authenticator (uhid where granted, programmable USB device) | HB-2, HB-3, 05 SK-4a | uhid refused; a USB device fails the attestation check and cannot make a device `"hardware"` or become an authority without explicit confirmation |
| The compromised app resets the key or burns PIN retries | HB-7, HB-8 | Known limit; only an honest app is bound |
| A bus monitor reads the traffic | §1 | Only descriptors cross the bus |
| The compromised app attacks the TPM | HB-11, 07 KS-25 | Only the commands of the key store, on objects of its own connection; it can use up PIN attempts |
| Broker missing, broken or squatted | HB-5, HB-6 | Emergency path; never a silent move to a weaker store |
