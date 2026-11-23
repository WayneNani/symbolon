// Package tuf verifies the update metadata of Symbolon's TUF repository (spec/16): the roles root, timestamp,
// snapshot and targets of The Update Framework 1.0 without delegations, signed with SSHSIG (ssh-keygen -Y sign)
// by Ed25519 keys, offline keys on FIDO2 security keys (sk-ssh-ed25519@openssh.com with user presence and user
// verification), plus the role release, whose key signs SHA256SUMS of a release (the existing offline release
// signature, spec/16 UP-12).
//
// The package does no I/O: Client.Refresh runs the client workflow of spec/16 §5 (UP-5…UP-11) over a Remote
// (any mirror, untrusted) and a Store (the trusted metadata of this installation), and Repo answers which release
// is the newest and checks downloaded files. Signatures are verified over the canonical JSON of the decoded
// metadata (UP-3), so what is verified is exactly what is used; unknown fields are rejected.
//
// SSHSIG itself (decoding, FIDO2 flags, signature verification) is in core/crypto (crypto.VerifySSHSIG).
//
// It is a strict package (docs/engineering.md): 100 % statement and condition coverage, single-condition
// decisions.
package tuf
