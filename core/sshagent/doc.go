// Package sshagent is Symbolon's read-only SSH agent (spec/09-ssh-agent.md, rules SA-9, SA-11…SA-16, SA-18, SA-19):
// the message framing and parser of the agent protocol, the per-connection state machine of session bindings, the
// policy of every request (destinations per hop, SSHSIG namespaces, RSA algorithms, confirmation and its cache),
// lock and lifetime, and the local signature log. It contains no operating-system code: connections, the clock, the
// keys, the confirmation dialog, the unlock and the log are supplied by the caller (internal/agentsock,
// cmd/symbolon and internal/vaultapp).
//
// Keys are never added over the protocol; they come from the vault through Agent.Load. Only signatures leave the
// agent. Agent.Lock drops them; Agent.Suspend (the desktop app's lock, S12) drops them as well but keeps the public
// keys of keys loaded with OnDemand listed, and a sign request for one of them asks the Config.Unlocker before it is
// evaluated again. QueryRequest and IsSymbolon let a client recognise a Symbolon agent at a socket (2.12).
//
// Every message is bounded (256 KiB) before it is read, every connection has an idle and a read deadline from the
// injected clock, and at most 64 connections and one confirmation dialog (plus 8 waiting requests) are
// served at a time.
//
// # Errors
//
// Serve returns ErrMessage for a frame outside the limits (the connection is closed without an answer),
// ErrTooManyConnections when the connection limit is reached, and the error of the connection otherwise (nil at the
// end of input). Requests that are refused are answered with SSH_AGENT_FAILURE and recorded in the log with a
// Reason; they are not errors of Serve.
package sshagent
