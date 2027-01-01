package mobile

import (
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// The account on the phone alone (OI-344): creating and recovering it, its recovery codes, its devices and its deletion. The
// operations are those of internal/vaultapp.

// RecoverySheet is the sheet of a new set of recovery codes (05 §1, §7), shown once: what a device that recovers with one
// needs. Replaces is the number of codes that stop working.
type RecoverySheet struct {
	// Codes has one code per line.
	Codes       string
	Server      string
	Handle      string
	Fingerprint string
	RPID        string
	Replaces    int
}

func recoverySheet(s vaultapp.RecoverySheet, err error) (*RecoverySheet, error) {
	if err != nil {
		return nil, err
	}
	return &RecoverySheet{Codes: strings.Join(s.Codes, "\n"), Server: s.Server, Handle: s.Handle,
		Fingerprint: s.Fingerprint, RPID: s.RPID, Replaces: s.Replaces}, nil
}

// StartAccount prepares a new account at server (an https origin) and returns its recovery sheet; ConfirmAccount creates it.
// rpID is the domain of its passkeys ("" is the default), invite the operator's invite.
func (x *App) StartAccount(server, handle, deviceName, rpID, invite string) (*RecoverySheet, error) {
	return recoverySheet(x.b.StartAccount(vaultapp.AccountRequest{Server: server, Handle: handle, DeviceName: deviceName,
		RPID: rpID, Invite: invite}))
}

// ConfirmAccount takes one code of the sheet typed back, creates the account and unlocks.
func (x *App) ConfirmAccount(code string) (string, error) { return asJSON(x.b.ConfirmAccount(code)) }

// StartRecovery prepares joining an account with a recovery code and returns the account fingerprint, which the user
// compares with the sheet.
func (x *App) StartRecovery(server, handle, deviceName, rpID string) (string, error) {
	c, err := x.b.StartRecovery(vaultapp.RecoveryRequest{Server: server, Handle: handle, DeviceName: deviceName, RPID: rpID})
	return c.Fingerprint, err
}

// FinishRecovery joins with a code and unlocks; the device only reads until it is confirmed.
func (x *App) FinishRecovery(code string) error { return x.b.FinishRecovery(code, nil) }

// CancelSetup drops a started account or recovery.
func (x *App) CancelSetup() error { return x.b.CancelSetup() }

// NewRecoveryCodes returns the sheet of a new set; nothing changes before ConfirmRecoveryCodes.
func (x *App) NewRecoveryCodes() (*RecoverySheet, error) {
	return recoverySheet(x.b.NewRecoveryCodes())
}

// ConfirmRecoveryCodes takes one code of the new set typed back and replaces the old codes.
func (x *App) ConfirmRecoveryCodes(code string) (string, error) {
	return asJSON(x.b.ConfirmRecoveryCodes(code))
}

// DiscardRecoveryCodes drops an unconfirmed set.
func (x *App) DiscardRecoveryCodes() error { return x.b.DiscardRecoveryCodes() }

// AccountHistory lists everything that ever had access to the account: what the user has to recognise to confirm this device
// without another one (05 CF-5). Its head and verdict go to ConfirmByHistory.
func (x *App) AccountHistory() (string, error) { return asJSON(x.b.GetAccountHistory()) }

// ConfirmByHistory confirms this device after the user recognised exactly that history.
func (x *App) ConfirmByHistory(head, own string) error { return x.b.ConfirmByHistory(head, own) }

// PreviewDeviceRemoval tells what RemoveDevice does (deviceID from the devices of SecurityReport).
func (x *App) PreviewDeviceRemoval(deviceID string) (string, error) {
	return asJSON(x.b.GetRemovalPlan(deviceID))
}

// RenameDevice names a device or security key of the account for all own devices (deviceID from the devices of SecurityReport).
func (x *App) RenameDevice(deviceID, name string) error { return x.b.RenameDevice(deviceID, name) }

// RemoveDevice takes the access of a device or passkey and rotates the keys.
func (x *App) RemoveDevice(deviceID string) error { return x.b.RemoveDevice(deviceID) }

// Account returns the account of this device.
func (x *App) Account() (string, error) { return asJSON(x.b.GetAccount()) }

// DeleteAccount deletes the account for good; handle is its name typed by the user.
func (x *App) DeleteAccount(handle string) (string, error) { return asJSON(x.b.DeleteAccount(handle)) }
