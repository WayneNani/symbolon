// Package ctap is the CTAP2 client of the native clients (spec/05 §2.1, SK-1…SK-10): it talks to a FIDO2 security key
// over USB HID (CTAPHID), registers credentials and gets assertions with the hmac-secret extension and user
// verification, and builds the WebAuthn client data and responses for the server. Every ceremony runs for the
// account's pinned RP ID (RP, spec/02 §13, 07 RI-2: rpid.Default or a per-deployment one) with the origin
// https://<RP ID>; options that name another RP ID are refused (SK-1).
//
// Why pure Go instead of libfido2 (docs/entscheidungen.md, 2026-11-25): Symbolon needs four commands
// (authenticatorGetInfo, MakeCredential, GetAssertion, ClientPIN), the PIN/UV auth protocols 1 and 2 and
// hmac-secret. libfido2 would bring C code with libcbor, OpenSSL and libudev into the CLI through cgo, a dynamic
// binary and a build container. This package is small, needs no new dependency (the CBOR codec is the approved
// fxamacker/cbor, the cryptography is in core/crypto, ctap.go), parses everything a key sends with limits and is
// fuzzed (the HID framing, report descriptors, CBOR responses and authenticator data).
//
// Layers:
//   - hid.go: CTAPHID framing over a Conn (64-byte reports), channel allocation, keepalive and cancel (SK-2);
//   - reportdesc.go: the FIDO usage in HID report descriptors; the subpackage hidraw opens the keys under
//     /dev/hidraw* on Linux (SK-2, SK-10), the only platform code;
//   - commands.go, authdata.go: the CTAP2 commands and the authenticator data (SK-3);
//   - session.go: user verification with built-in UV or a pinUvAuthToken from the PIN (SK-5, SK-6), registration
//     and assertion with hmac-secret (SK-4, SK-7, SK-8);
//   - webauthn.go: the server's options, the client data and the PublicKeyCredential JSON (SK-1, SK-4, SK-7).
//
// The authenticator is not trusted to be well-formed: every response is decoded with size and nesting limits,
// duplicate map keys are refused, unknown keys are ignored, nothing panics. The PIN never leaves this package except
// as pinHashEnc to the authenticator; only its 16-byte hash is kept for one Session and wiped by Close.
//
// The software authenticator of the tests is in internal/ctap/ctaptest.
package ctap
