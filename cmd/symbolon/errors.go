package main

import (
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/update"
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
	{logs.ErrUnsupportedVersion, "update needed: the account's data uses a format version this client does not " +
		"implement; nothing after it was used ('symbolon update check'). If this client is the newest release, the " +
		"server or a member serves data no client knows: treat it as an integrity failure (03 EV-2)"},
	{machine.ErrExpired, "the server is unreachable and the cached secrets have expired (fail closed)"},
	{machine.ErrNoCache, "the server is unreachable and there are no cached secrets (fail closed)"},
	{machine.ErrTrust, "SECURITY: the data does not belong to the trusted owner"},
	{account.ErrPairing, "pairing failed: wrong code, or the server tampered with the messages"},
	{account.ErrConfirm, "confirmation failed: wrong code, or the server tampered with the messages"},
	{account.ErrCode, "the recovery code is not valid for this account"},
	{keystore.ErrCancelled, "the keyring's prompt was dismissed; nothing was changed"},
	{keystore.ErrUnavailable, "no Secret Service on the session bus (a device created with --key-store file keeps " +
		"its key in a file instead)"},
	{keystore.ErrNotFound, "the device key is missing from the Secret Service (its collection or item was " +
		"deleted): this device cannot be opened any more; pair or recover it again"},
	{account.ErrAuthorityLimit, "the account has too many active authorities for a new set of recovery codes; " +
		"remove unused devices or passkeys first ('symbolon devices rm')"},
	{sync.ErrDeclined, "cancelled"},
	{logs.ErrAnchorPending, "entries wait for the anchor of an account that replaced its identity (it anchors on its " +
		"next run); in an org where that account is no longer owner or admin, an owner or admin accepts them with " +
		"'symbolon org release <org>'"},
	{sync.ErrIdPLogin, "the org requires a recent login at its IdP: run 'symbolon org idp login <org>'"},
	{account.ErrUnacknowledged, "another device changed the account at the same time; run the command again"},
	{sync.ErrSequence, "lost a race: another device changed the same data at the same time (for an item: changed or " +
		"purged it); nothing was written, run the command again"},
	{tuf.ErrRollback, "SECURITY: the update mirror serves metadata older than this installation already trusts"},
	{tuf.ErrExpired, "the update metadata has expired: the mirror is stale or withholds updates (freeze), or the clock is wrong"},
	{tuf.ErrSignature, "SECURITY: update metadata without the required signatures"},
	{tuf.ErrMismatch, "SECURITY: the update mirror serves files that do not match the signed metadata"},
	{tuf.ErrTarget, "SECURITY: a downloaded release file does not match the signed metadata"},
	{tuf.ErrRelease, "SECURITY: the release signature (SHA256SUMS.sig) does not verify"},
	{client.ErrClock, "this device's clock and the server's differ by more than the server accepts (requests are " +
		"valid from 60 s in the past to 30 s ahead): turn on time sync (NTP) here; if this clock is right, the " +
		"server's is wrong and its operator must fix it"},
	{update.ErrNotConfigured, "updates work in release builds that carry the trusted root (docs/release.md)"},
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
