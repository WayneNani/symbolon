// Package client is the Connect client of a Symbolon server: it implements sync.Transport over the API in
// api/symbolon/v1 (Session for devices, MachineSession for machines) and signs in (spec/05 §17).
//
// Sign-in certifies a fresh Ed25519 session key per session: CreateAccount (invite, signed by the first device
// authority, SV-4) and SignIn (challenge, signed by a registered authority, SV-2; a recovery or passkey authority
// certifies a new device's key). Every request of a session then carries the session token and a proof signed with
// the session key over the procedure, the token hash, the time, a fresh nonce and the body hash (SV-6). A session
// signs in again with its authority when the server ends it, and repeats the refused request once.
//
// The client treats the server as an adversary like the rest of core: it returns opaque bytes for core/sync to
// validate, checks identifier sizes and the progress of pages, and bounds every response (Config.MaxResponse) and
// every list operation (Config.MaxTotal). It talks TLS only (http:// needs Config.AllowInsecureHTTP, for tests),
// follows no redirects, accepts no compressed responses and logs nothing.
//
// Server refusals are the transport errors of core/sync (ErrConflict, ErrSequence, ErrNotFound, ErrForbidden,
// ErrRateLimited, ErrTooLarge, ErrInvalid); the errors of this package are ErrConfig, ErrInsecure,
// ErrUnauthenticated, ErrUnimplemented (phase 2: other accounts' logs, org logs), ErrProtocol, ErrLimit, ErrServer
// and ErrUnavailable (the server cannot be reached).
//
// Machines (spec/05 §10): a machine sends its request and takes the answer over the anonymous transport
// (CreateMachineRequest, TakeMachineResponse), signs in with its own bundle (SignInMachine, SV-9) and reads through a
// MachineSession only the owner's account log and the logs, heads, blobs and TK envelopes of its granted vaults;
// every write fails locally with sync.ErrForbidden. The admin device opens the machine window (OpenMachineWindow,
// MA-7: the server takes machine requests only while it is open), registers, lists, grants and answers through its
// Session (RegisterMachine, ListMachineRequests, GrantMachine, PutMachineEnvelope, CompleteMachineRequest,
// ListMachines, RevokeMachine).
//
// Uploading an add-authority entry to the account log also registers the authority with the server
// (RegisterAuthority), as spec/05 §1 step 6, §3 PR-5 and §4 step 7 require. Removing an authority is not mirrored
// automatically: the caller revokes it (RevokeAuthority) once the removal is published, because revoking the
// authority that signed the current session in ends that session. A removed login-only credential is revoked the
// same way (RevokeCredential, spec/05 RV-6).
package client
