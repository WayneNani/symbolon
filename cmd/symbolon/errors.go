package main

import (
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// hints explain the errors that mean an attack or a decision for the user. They are checked in order; the
// original error text follows the hint.
var hints = []struct {
	err  error
	hint string
}{
	{sync.ErrRollback, "SECURITY: the server presented an older state than this device already saw (rollback)"},
	{sync.ErrFork, "SECURITY: the server presented a state that diverges from what this device saw (fork)"},
	{sync.ErrMissing, "the server withholds data that the accepted state requires"},
	{sync.ErrPeerLog, "the server does not deliver the account log of another account (deleted, or withheld); " +
		"nothing it signed was accepted"},
	{crypto.ErrKeyChanged, "SECURITY: a pinned account presents a different key"},
	{logs.ErrUnconfirmed, "this device is unconfirmed"},
	{machine.ErrExpired, "the server is unreachable and the cached secrets have expired (fail closed)"},
	{machine.ErrNoCache, "the server is unreachable and there are no cached secrets (fail closed)"},
	{machine.ErrTrust, "SECURITY: the data does not belong to the trusted owner"},
	{account.ErrPairing, "pairing failed: wrong code, or the server tampered with the messages"},
	{account.ErrConfirm, "confirmation failed: wrong code, or the server tampered with the messages"},
	{account.ErrCode, "the recovery code is not valid for this account"},
	{sync.ErrDeclined, "cancelled"},
	{account.ErrUnacknowledged, "another device changed the account at the same time; run the command again"},
}

// describe returns the message for an error: a hint for known errors, followed by the error itself.
func describe(err error) string {
	for _, h := range hints {
		if errors.Is(err, h.err) {
			return h.hint + " (" + err.Error() + ")"
		}
	}
	return err.Error()
}
