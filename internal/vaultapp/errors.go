package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/autotype"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Code is an error code of the binding surface (BackendErrorCode in ui/src/backend/types.ts). It is the only
// thing about an error that leaves Go: the message of an error of the core is never passed to the webview (it is
// not shown anyway, and it must not carry anything a compromised webview could use).
type Code string

// The codes of the contract.
const (
	CodeLocked       Code = "locked"
	CodeNotFound     Code = "not-found"
	CodeIntegrity    Code = "integrity"
	CodeInvalid      Code = "invalid"
	CodeUnavailable  Code = "unavailable"
	CodeCancelled    Code = "cancelled"
	CodeUnlockFailed Code = "unlock-failed"
	CodeWithheld     Code = "withheld"
	CodeQuota        Code = "quota"
	// CodeRPMismatch: the server uses another RP ID than the one given for the account (02 RI-8).
	CodeRPMismatch Code = "rp-mismatch"
	// CodeUpdate: a log entry uses a format version this build does not know (03 EV-2, LV-1): only an update reads
	// it; nothing of it was accepted (OI-154).
	CodeUpdate Code = "update"
	// CodeChanged: the agent request listed under the id is not the one shown (spec/23 AG-10, sync.ErrAgentChanged);
	// nothing was decided. Only the mobile surface returns it (Mobile.DecideAgent): its screen shows the request
	// anew, while the desktop dialog simply shows what the next poll finds (CodeIntegrity there).
	CodeChanged Code = "changed"
	// CodeNoPairingWindow: the server refused the new device's pairing request because no device of the account
	// opened a pairing window (05 PR-11): start "add device" on an existing device first.
	CodeNoPairingWindow Code = "no-pairing-window"
	// CodeStateMissing: the client state of this device is gone (07 CS-23, sync.ErrStateMissing). Nothing was opened or
	// written; the user restores the file or starts a new state (App.StartNewState).
	CodeStateMissing Code = "state-missing"
	// CodeStateChanged: another process changed the client state (07 CS-4a, sync.ErrStateChanged). The app opened it
	// again; the user repeats what they did.
	CodeStateChanged Code = "state-changed"
	// CodeStorageFull: the server stores nothing more for this account (05 QR-2, client.ErrStorageFull).
	CodeStorageFull Code = "storage-full"
	// CodeNotStored: the server acknowledged a change and then did not serve it (04 SY-9, sync.ErrNotStored). The change
	// is not in effect: whoever was to lose access may still have it.
	CodeNotStored Code = "not-stored"
	CodeUnknown   Code = "unknown"
)

func (c Code) Error() string { return string(c) }

// codeOf maps an error to its code. The order matters: specific causes before general ones.
func codeOf(err error) Code {
	var c Code
	if errors.As(err, &c) {
		return c
	}
	for _, m := range codeMap {
		if errors.Is(err, m.err) {
			return m.code
		}
	}
	for _, m := range securityKeyCodes {
		if errors.Is(err, m.err) {
			return m.code
		}
	}
	return CodeUnknown
}

var codeMap = []struct {
	err  error
	code Code
}{
	{errNoDevice, CodeNotFound},
	{sync.ErrNotStored, CodeNotStored},
	{logs.ErrUnsupportedVersion, CodeUpdate},
	{autotype.ErrSyntax, CodeInvalid},
	{autotype.ErrMissing, CodeNotFound},
	{autotype.ErrValue, CodeInvalid},
	{autotype.ErrDenied, CodeCancelled},
	{autotype.ErrUnavailable, CodeUnavailable},
	{keystore.ErrCancelled, CodeCancelled},
	{context.Canceled, CodeCancelled},
	{keystore.ErrUnavailable, CodeUnavailable},
	{keystore.ErrNotFound, CodeUnlockFailed},
	{keystore.ErrCorrupt, CodeUnlockFailed},
	{account.ErrSaved, CodeUnlockFailed},
	{client.ErrUnavailable, CodeUnavailable},
	{client.ErrUnauthenticated, CodeUnlockFailed},
	{client.ErrStorageFull, CodeStorageFull}, // before ErrRateLimited, which it matches
	{sync.ErrRateLimited, CodeQuota},
	{sync.ErrNoPairingWindow, CodeNoPairingWindow}, // before ErrForbidden, which it matches
	{sync.ErrStale, CodeInvalid},
	{sync.ErrExpired, CodeInvalid},
	{logs.ErrUnsupportedPolicy, CodeInvalid},
	{logs.ErrPolicy, CodeInvalid},
	{sync.ErrForbidden, CodeInvalid},
	{sync.ErrMissing, CodeWithheld},
	{sync.ErrNotFound, CodeNotFound},
	{sync.ErrRollback, CodeIntegrity},
	{sync.ErrFork, CodeIntegrity},
	{crypto.ErrKeyChanged, CodeIntegrity},
	{sync.ErrNotAccepted, CodeNotFound}, // 05 SH-11: the app lists the vault apart
	{logs.ErrFork, CodeIntegrity},
	{logs.ErrRollback, CodeIntegrity},
	{logs.ErrMalformed, CodeIntegrity},
	{logs.ErrChain, CodeIntegrity},
	{logs.ErrSignature, CodeIntegrity},
	{logs.ErrBinding, CodeIntegrity},
	{sync.ErrMalformed, CodeIntegrity},
	{items.ErrIntegrity, CodeIntegrity},
	{items.ErrMissing, CodeWithheld},
	{logs.ErrUnconfirmed, CodeInvalid},
	{logs.ErrUnauthorised, CodeInvalid},
	{items.ErrInvalid, CodeInvalid},
	{account.ErrPairing, CodeInvalid},
	{account.ErrAuthorityLimit, CodeInvalid},
	{account.ErrCode, CodeInvalid},
	{account.ErrConfirm, CodeInvalid},
	{crypto.ErrCodeFormat, CodeInvalid},
	{crypto.ErrCodeChecksum, CodeInvalid},
	{rpid.ErrMismatch, CodeRPMismatch},
	{rpid.ErrInvalid, CodeInvalid},
	{sync.ErrDeclined, CodeCancelled},
	{account.ErrState, CodeInvalid},
	{account.ErrAKOutdated, CodeInvalid},
	{account.ErrPersonalVault, CodeInvalid},
	{logs.ErrPendingRotation, CodeInvalid},
	{sync.ErrStateTooLarge, CodeUnavailable},
	{sync.ErrStateMissing, CodeStateMissing},
	{sync.ErrStateChanged, CodeStateChanged},
	{sync.ErrLocked, CodeUnavailable},          // another process keeps writing the state
	{sync.ErrRotationPending, CodeUnavailable}, // the cause in the chain comes first where it has a code
	{devicelayer.ErrProposalChanged, CodeIntegrity},
	{devicelayer.ErrOffline, CodeUnavailable},
	{devicelayer.ErrOfflineCopy, CodeIntegrity},
	{sync.ErrAgentChanged, CodeIntegrity},
	{requestlink.ErrForm, CodeInvalid},
	{requestlink.ErrTerms, CodeInvalid},
	{requestlink.ErrState, CodeIntegrity},
	{sharelink.ErrContent, CodeInvalid},
	{sharelink.ErrMeta, CodeInvalid},
}
