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
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/tpmstore"
	"github.com/WayneNani/symbolon/internal/update"
)

// hints explain the errors that mean an attack or a decision for the user. They are checked in order; the
// original error text follows the hint.
var hints = []struct {
	err  error
	hint string
}{
	{devicelayer.ErrWriteLost, "NOT SAVED: your access to the vault was lowered or taken away, or that is happening right now. What " +
		"you entered is not kept anywhere: enter it again in a vault that you can write to"},
	{devicelayer.ErrKeyPending, "NOT SAVED: the client of whoever changed the key delivers it to you on its next run; what you " +
		"entered is not kept anywhere: run the command again later"},
	{devicelayer.ErrNotSaved, "NOT SAVED: run the command again"},
	{sync.ErrNotStored, "NOT SAVED: the server confirmed the change, but does not show it, so it is not in effect. If you " +
		"removed someone or a device, they may still have access. Check the current state and run the command again; if " +
		"this happens again, do not trust this server"},
	{sync.ErrOldServer, "the server is too old for this: it cannot store removals, new vault keys, releases and fork " +
		"resolutions safely. Ask its operator to update the server, then run the command again"},
	{sync.ErrBrokenHeads, "SECURITY: the item changes that the server serves for this vault do not validate, so this " +
		"device signs nothing that builds on them. Whoever you wanted to remove can no longer write at the server, but is " +
		"still a member and can read"},
	{sync.ErrHeadsLost, "the server does not hold the item changes that this entry of the vault log relies on, so it was " +
		"not uploaded. If the server was restored from a backup, an admin whose device stops at the vault settles it with " +
		"'symbolon vault fork resolve <vault>'"},
	{sync.ErrRollback, "SECURITY: the server presented an older state than this device already saw (rollback); if " +
		"its operator announced a restore from a backup, 'symbolon reupload' uploads this device's newer entries again"},
	{sync.ErrFork, "SECURITY: the server presented a state that diverges from what this device saw (fork)"},
	{sync.ErrInvited, "the server says that you are only invited to this org again, so this device does not use it and keeps " +
		"what it knows of it until an admin admits you ('symbolon org admit'). If an admin already did and this stays, the " +
		"server withholds the org's log: do not trust it"},
	{sync.ErrLocked, "another symbolon command works on this data directory and does not finish; nothing was changed, " +
		"run the command again later"},
	{sync.ErrStateChanged, "another symbolon command changed the data of this device while this one waited; run the " +
		"command again"},
	{sync.ErrStateMissing, "the file sync/state of this device is missing: it holds what this device has seen and " +
		"verified, so that no server can show it an older or another state. Nothing was changed. Restore the file from " +
		"a backup of the data directory; without one, 'symbolon status --new-state' starts over with what the server " +
		"serves, as an unconfirmed device"},
	{sync.ErrMissing, "the server withholds data that the accepted state requires"},
	{sync.ErrStateTooLarge, "there is no room for this in the local state of this device (docs/cli.md); nothing was " +
		"recorded, and everything else stays usable"},
	{sync.ErrGap, "this device no longer holds the entries between the server's state and its own; a device with a " +
		"longer copy (or an admin of the org or vault) can re-upload them"},
	{sync.ErrPeerLog, "the server does not deliver the account log of another account (deleted, or withheld); " +
		"nothing it signed was accepted"},
	{crypto.ErrKeyChanged, "SECURITY: a pinned account presents a different key"},
	{sync.ErrNotAccepted, "the owner of this vault is not accepted on this device: 'symbolon vault list' shows the " +
		"owner and the safety number, 'symbolon vault accept <vault id>' asks"},
	{logs.ErrUnconfirmed, "this device is unconfirmed"},
	{logs.ErrUnsupportedVersion, "update needed: the account's data uses a format version this client does not " +
		"implement; nothing after it was used ('symbolon update check'). If this client is the newest release, the " +
		"server or a member serves data no client knows: treat it as an integrity failure (03 EV-2)"},
	{machine.ErrExpired, "the server is unreachable and the cached secrets have expired (fail closed)"},
	{machine.ErrNoCache, "the server is unreachable and there are no cached secrets (fail closed)"},
	{machine.ErrRevoked, "no access: this machine's access to the vault was revoked; the owner can approve it again " +
		"('symbolon machine approve')"},
	{machine.ErrNoEnvelope, "the vault got a new key, and the server did not deliver it to this machine: run any " +
		"command that syncs ('symbolon status') on the owner's device that changed the vault last, which sends what is " +
		"missing, then try again; if it stays, the server withholds the key"},
	{machine.ErrState, "the data of this machine does not open, and nothing was changed: platform-secret does not " +
		"belong to it, a file is damaged, or version 0.1 wrote it, whose format later versions do not read (then set " +
		"up the machine again in a new directory)"},
	{account.ErrSaved, "the data of this device does not open, and nothing was changed: platform-secret does not " +
		"belong to it, a file is damaged, or version 0.1 wrote it, whose format later versions do not read (then " +
		"create the account again, in a new directory)"},
	{machine.ErrTrust, "SECURITY: the data does not belong to the trusted owner"},
	{account.ErrPairing, "pairing failed: wrong code, or the server tampered with the messages"},
	{account.ErrConfirm, "confirmation failed: wrong code, or the server tampered with the messages"},
	{account.ErrCode, "the recovery code is not valid for this account"},
	{client.ErrStorageFull, "the server's storage quota is reached and nothing was stored: purge items you no longer " +
		"need ('symbolon trash purge'), or ask the operator to raise the limit"},
	{keystore.ErrCancelled, "the keyring's prompt was dismissed; nothing was changed"},
	{keystore.ErrUnavailable, "no Secret Service on the session bus (a device created with --key-store file keeps " +
		"its key in a file instead)"},
	{keystore.ErrNotFound, "the device key is missing from its key store (the Secret Service's collection or item, " +
		"or the sealed TPM object tpm-<id> in the data directory, was deleted): this device cannot be opened any " +
		"more; pair or recover it again"},
	{tpmstore.ErrNoTPM, "this machine has no TPM 2.0 device (/dev/tpmrm0); choose --key-store secret-service or file"},
	{tpmstore.ErrTPMAccess, "the TPM device /dev/tpmrm0 belongs to the group tss: add your user to it " +
		"('sudo usermod -aG tss $USER', then log in again; docs/cli.md)"},
	{tpmstore.ErrWrongPIN, "wrong TPM PIN: the TPM counts every wrong PIN and locks out after a few"},
	{tpmstore.ErrLockout, "the TPM locks out PIN attempts after too many wrong PINs: it forgets one failure per " +
		"lockout interval; the owner of the TPM's lockout authorization can reset it at once (docs/cli.md)"},
	{tpmstore.ErrTPMChanged, "the TPM was cleared (for example in the firmware setup) or this is another machine: " +
		"the device key is lost; recover this device with the recovery sheet into a new data directory"},
	{tpmstore.ErrNoDA, "the TPM would not limit PIN guesses (its lockout interval is 0): set its " +
		"dictionary-attack parameters or choose another key store (docs/cli.md)"},
	{tpmstore.ErrOwnerPassword, "the TPM's owner hierarchy has a password, which the CLI does not ask for: choose " +
		"another key store (docs/cli.md)"},
	{account.ErrAuthorityLimit, "the account has too many active authorities for a new set of recovery codes; " +
		"remove unused devices or passkeys first ('symbolon devices rm')"},
	{sync.ErrDeclined, "cancelled"},
	{logs.ErrAnchorPending, "entries wait for the anchor of an account that replaced its identity (it anchors on its " +
		"next run); in an org where that account is no longer owner or admin, an owner or admin accepts them with " +
		"'symbolon org release <org>', in a vault where it is no longer admin (or can no longer write), a vault " +
		"admin with 'symbolon vault release <vault>'"},
	{sync.ErrIdPLogin, "the org requires a recent login at its IdP: run 'symbolon org idp login <org>'"},
	{account.ErrUnacknowledged, "another device changed the account at the same time; run the command again"},
	{sync.ErrMirror, "the change itself is stored; this device settles the access at the server on its next run"},
	{sync.ErrConflict, "other devices changed the same data again and again at the same time, so this did not come to an " +
		"end; run the command again. An account that you wanted to remove from a vault can no longer write at the server, " +
		"but it is still a member"},
	{sync.ErrSequence, "lost a race: another device changed the same data at the same time (for an item: changed or " +
		"purged it); nothing was written, run the command again"},
	{tuf.ErrRollback, "SECURITY: the update mirror serves metadata older than this installation already trusts"},
	{tuf.ErrExpired, "the update metadata has expired: the mirror is stale or withholds updates (freeze), or the clock is wrong"},
	{tuf.ErrSignature, "SECURITY: update metadata without the required signatures"},
	{tuf.ErrMismatch, "SECURITY: the update mirror serves files that do not match the signed metadata"},
	{tuf.ErrFormat, "SECURITY: the update mirror serves something else than update metadata (or the network answers in its place)"},
	{update.ErrTooLarge, "SECURITY: the update mirror serves more data than update metadata can have"},
	{tuf.ErrTarget, "SECURITY: a downloaded release file does not match the signed metadata"},
	{tuf.ErrRelease, "SECURITY: the release signature (SHA256SUMS.sig) does not verify"},
	{client.ErrClock, "this device's clock and the server's differ by more than the server accepts (requests are " +
		"valid from 60 s in the past to 30 s ahead): turn on time sync (NTP) here; if this clock is right, the " +
		"server's is wrong and its operator must fix it"},
	{update.ErrNotConfigured, "updates work in release builds that carry the trusted root (docs/release.md)"},
}

// savedUnread begins the message of a change that the server took, but that could not be read back (devicelayer.ErrSavedUnread).
const savedUnread = "SAVED, but not read back yet: the server took this change, so do not enter it again. Later steps " +
	"of the command may be missing. Run 'symbolon status' and look for the change; if it is not there, do not trust this " +
	"server. Why it could not be read back: "

// describe returns the message for an error: a hint for known errors, followed by the error itself.
func describe(err error) string {
	var sent *sync.SentError
	if errors.Is(err, devicelayer.ErrSavedUnread) && errors.As(err, &sent) {
		return savedUnread + describe(sent.Err)
	}
	if h := describeBarrier(err); h != "" && !errors.Is(err, sync.ErrBrokenHeads) {
		return h + " (" + err.Error() + ")"
	}
	for _, h := range hints {
		if errors.Is(err, h.err) {
			return h.hint + " (" + err.Error() + ")"
		}
	}
	return err.Error()
}
