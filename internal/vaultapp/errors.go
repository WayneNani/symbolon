package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/autotype"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/directory"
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
	// CodeNotOffered: the server does not offer what was asked for, such as links (08 §7, 18 §7).
	CodeNotOffered Code = "not-offered"
	// CodeMailAddress: the address of a link is none that the mailer accepts (18 MC-3).
	CodeMailAddress Code = "mail-address"
	// CodeNoMail: the server mails no codes, so it takes no link with an address (18 MC-16).
	CodeNoMail Code = "no-mail"
	// The TPM's key store (07 KS-25): no chip, no access to it (group tss), a wrong PIN, locked after too many of them, cleared or
	// another chip, a chip that cannot protect a PIN, a new PIN that is too short.
	CodeTPMMissing Code = "tpm-missing"
	CodeTPMAccess  Code = "tpm-access"
	CodeTPMPIN     Code = "tpm-pin"
	// CodeTPMPINRequired: the device opens with the PIN of its TPM; the UI asks and calls again.
	CodeTPMPINRequired Code = "tpm-pin-required"
	CodeTPMLocked      Code = "tpm-locked"
	CodeTPMChanged     Code = "tpm-changed"
	CodeTPMUnfit       Code = "tpm-unfit"
	CodeTPMPINShort    Code = "tpm-pin-short"
	// CodeRPMismatch: the server uses another RP ID than the one given for the account (02 RI-8).
	CodeRPMismatch Code = "rp-mismatch"
	// CodeUpdate: a log entry uses a format version this build does not know (03 EV-2, LV-1): only an update reads
	// it; nothing of it was accepted (OI-154).
	CodeUpdate Code = "update"
	// CodeChanged: the agent request listed under the id is not the one shown (spec/23 AG-10, sync.ErrAgentChanged);
	// nothing was decided. Only the mobile surface returns it (Mobile.DecideAgent): its screen shows the request
	// anew, while the desktop dialog simply shows what the next poll finds (CodeIntegrity there).
	CodeChanged Code = "changed"
	// CodeAccountOpen: this installation has the account already (12 EA-24).
	CodeAccountOpen Code = "account-open"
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
	// CodeContested: another member's device keeps changing the vault, so that the operation never came to its end
	// (05 RV-9, sync.RaceError). Whoever was to be removed can no longer write at the server, but is still a member.
	CodeContested Code = "contested"
	// CodeBrokenHeads: the item changes that the server serves for the vault do not validate (04 HD-12,
	// sync.ErrBrokenHeads). Whoever was to be removed can no longer write at the server, but is still a member.
	CodeBrokenHeads Code = "broken-heads"
	// CodeWriteLost: a vault takes no changes of this account any more (05 RV-9, devicelayer.ErrWriteLost). This change was
	// not saved; the editor keeps the input and offers SaveToPersonal.
	CodeWriteLost Code = "write-lost"
	// CodeKeyPending: a vault has a new key that has not reached this device (05 RV-9, devicelayer.ErrKeyPending). This
	// change was not saved.
	CodeKeyPending Code = "key-pending"
	// CodeVaultBusy: others changed the vault at the same moment again and again (04 SY-3, devicelayer.ErrNotSaved). This
	// change was not saved.
	CodeVaultBusy Code = "vault-busy"
	// CodeNoCopies: the policy of the org that owns the vault forbids exports (13 PO-6), so its item is not copied into the
	// personal vault.
	CodeNoCopies Code = "no-copies"
	// CodeSavedUnread: the server took the change, but this device has not read it back yet (devicelayer.ErrSavedUnread). It is
	// saved: the editor closes, and nothing offers to save it again.
	CodeSavedUnread Code = "saved-unread"
	// CodeVaultStopped: the item is in a vault whose changes contradict its log (04 HD-11): the app shows it, but gives it to
	// nothing else (session.releasable).
	CodeVaultStopped Code = "vault-stopped"
	// CodeNameTaken: a new vault or contact cannot have this name: another one has it, or it is not allowed.
	CodeNameTaken Code = "name-taken"
	// CodeTooFewAdmins: after the change of an org fewer owners and admins were left than have to approve one, or no owner (03
	// OL-2).
	CodeTooFewAdmins Code = "too-few-admins"
	// CodeIdPLogin: the org wants a recent login at its IdP before (24 IP-14, IP-17).
	CodeIdPLogin Code = "idp-login"
	// CodeKeyChanged: the server shows another key for a contact than the one this device pinned (02 PN-3, crypto.ErrKeyChanged).
	// Nothing was done; the user compares the safety number again.
	CodeKeyChanged Code = "key-changed"
	CodeUnknown    Code = "unknown"
	// CodeGeneration: the server runs another generation of the transparency log, which the user confirms after the
	// operator announced it (20 CL-1, ConfirmGeneration).
	CodeGeneration Code = "tree-generation"
	// CodeNoCopy: this device cannot compare two versions of a log, because its copy does not reach back to where they part
	// (07 CS-16, sync.ErrNoCopy).
	CodeNoCopy Code = "no-copy"
	// CodeAgentRestore: an agent is not restored, but set up again (23 AG-5).
	CodeAgentRestore Code = "agent-restore"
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
	{devicelayer.ErrSavedUnread, CodeSavedUnread}, // before the errors that they explain
	{devicelayer.ErrReplan, CodeChanged},          // also with the error that stopped the source
	{devicelayer.ErrSourceStopped, CodeVaultStopped},
	{devicelayer.ErrWriteLost, CodeWriteLost},
	{devicelayer.ErrKeyPending, CodeKeyPending},
	{devicelayer.ErrOriginUnconfirmed, CodeKeyUnconfirmed},
	{devicelayer.ErrExportForbidden, CodeNoCopies},
	{devicelayer.ErrItemChanged, CodeChanged},
	{devicelayer.ErrAgentRestore, CodeAgentRestore},
	{devicelayer.ErrSecretAuthor, CodeInvalid},
	{devicelayer.ErrSecretShort, CodeInvalid},
	{agent.ErrSecretItem, CodeInvalid},
	{crypto.ErrPasskeyKey, CodeInvalid},
	{machine.ErrTrust, CodeInvalid},
	{machine.ErrFingerprint, CodeInvalid},
	{devicelayer.ErrNotSaved, CodeVaultBusy},
	{sync.ErrNotStored, CodeNotStored},
	{sync.ErrGeneration, CodeGeneration},
	{sync.ErrBrokenHeads, CodeBrokenHeads}, // before what is wrong with the chain, which it matches
	{logs.ErrUnsupportedVersion, CodeUpdate},
	{autotype.ErrSyntax, CodeInvalid},
	{autotype.ErrMissing, CodeNotFound},
	{autotype.ErrValue, CodeInvalid},
	{autotype.ErrDenied, CodeCancelled},
	{autotype.ErrUnavailable, CodeUnavailable},
	{keystore.ErrCancelled, CodeCancelled},
	{context.Canceled, CodeCancelled},
	{keystore.ErrUnavailable, CodeUnavailable},
	{keystore.ErrNoTPM, CodeTPMMissing},
	{keystore.ErrTPMAccess, CodeTPMAccess},
	{keystore.ErrWrongPIN, CodeTPMPIN},
	{keystore.ErrLockout, CodeTPMLocked},
	{keystore.ErrTPMChanged, CodeTPMChanged},
	{keystore.ErrNoDA, CodeTPMUnfit},
	{keystore.ErrOwnerPassword, CodeTPMUnfit},
	{keystore.ErrPIN, CodeTPMPINShort},
	{keystore.ErrNotFound, CodeUnlockFailed},
	{keystore.ErrCorrupt, CodeUnlockFailed},
	{account.ErrSaved, CodeUnlockFailed},
	{client.ErrUnavailable, CodeUnavailable},
	{client.ErrUnauthenticated, CodeUnlockFailed},
	{client.ErrUnimplemented, CodeNotOffered},
	{client.ErrStorageFull, CodeStorageFull}, // before ErrRateLimited, which it matches
	{sync.ErrRateLimited, CodeQuota},
	{sync.ErrNoPairingWindow, CodeNoPairingWindow}, // before ErrForbidden, which it matches
	{sync.ErrStale, CodeChanged},
	{sync.ErrIdPLogin, CodeIdPLogin},
	{sync.ErrMachines, CodeInvalid},
	{sync.ErrTrustee, CodeInvalid},
	{emergency.ErrShares, CodeInvalid},
	{emergency.ErrWaiting, CodeInvalid},
	{emergency.ErrRequest, CodeChanged}, // the view is out of date: it reloads
	{emergency.ErrSetup, CodeChanged},
	{emergency.ErrVetoed, CodeChanged},
	{emergency.ErrReleased, CodeChanged},
	{emergency.ErrSuperseded, CodeChanged},
	{emergency.ErrExpired, CodeChanged},
	{sync.ErrExpired, CodeInvalid},
	{logs.ErrUnsupportedPolicy, CodeInvalid},
	{devicelayer.ErrPolicyValue, CodeInvalid},
	{directory.ErrConfig, CodeInvalid},
	{directory.ErrFormat, CodeInvalid},
	{directory.ErrGroup, CodeNotFound},
	{directory.ErrHTTP, CodeUnavailable},
	{logs.ErrPolicy, CodeInvalid},
	{sync.ErrForbidden, CodeInvalid},
	{sync.ErrMissing, CodeWithheld},
	{sync.ErrNoCopy, CodeNoCopy},
	{sync.ErrNotFound, CodeNotFound},
	{sync.ErrInvited, CodeWithheld}, // the notification area says more (alertOrgInvited)
	{sync.ErrRollback, CodeIntegrity},
	{sync.ErrFork, CodeIntegrity},
	{crypto.ErrKeyChanged, CodeKeyChanged},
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
	{sync.ErrConflict, CodeContested}, // whoever calls the core starts over first; ErrMirror follows below
	{sync.ErrStateTooLarge, CodeUnavailable},
	{sync.ErrStateMissing, CodeStateMissing},
	{sync.ErrStateChanged, CodeStateChanged},
	{sync.ErrLocked, CodeUnavailable},          // another process keeps writing the state
	{sync.ErrRotationPending, CodeUnavailable}, // the cause in the chain comes first where it has a code
	{sync.ErrMirror, CodeUnavailable},          // the change is in the log; the next sync settles the server's mirror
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
