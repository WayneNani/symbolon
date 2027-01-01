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

// CodeCheck is the answer to a code typed back: Stored, or AttemptsLeft further tries (0: the set was dropped).
type CodeCheck struct {
	Stored       bool
	AttemptsLeft int
}

func codeCheck(r vaultapp.RecoveryCodesResult, err error) (*CodeCheck, error) {
	if err != nil {
		return nil, err
	}
	return &CodeCheck{Stored: r.Stored, AttemptsLeft: r.AttemptsLeft}, nil
}

// StartAccount prepares a new account at server (an https origin) and returns its recovery sheet; ConfirmAccount creates it.
// rpID is the domain of its passkeys ("" is the default), invite the operator's invite.
func (x *App) StartAccount(server, handle, deviceName, rpID, invite string) (*RecoverySheet, error) {
	return recoverySheet(x.b.StartAccount(vaultapp.AccountRequest{Server: server, Handle: handle, DeviceName: deviceName,
		RPID: rpID, Invite: invite}))
}

// ConfirmAccount takes one code of the sheet typed back, creates the account and unlocks.
func (x *App) ConfirmAccount(code string) (*CodeCheck, error) {
	return codeCheck(x.b.ConfirmAccount(code))
}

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
func (x *App) ConfirmRecoveryCodes(code string) (*CodeCheck, error) {
	return codeCheck(x.b.ConfirmRecoveryCodes(code))
}

// DiscardRecoveryCodes drops an unconfirmed set.
func (x *App) DiscardRecoveryCodes() error { return x.b.DiscardRecoveryCodes() }

// AccountHistory is everything that ever had access to the account, for the confirmation without another device (05 CF-5).
// Head and Own ("exact", "unwitnessed"; "contradicted" and "unknown" block the confirmation) go to ConfirmByHistory.
type AccountHistory struct {
	Head string
	Own  string
	v    []PastAuthority
}

// Len returns the number of entries.
func (h *AccountHistory) Len() int { return len(h.v) }

// Get returns entry i, nil if i is out of range.
func (h *AccountHistory) Get(i int) *PastAuthority { return get(h.v, i) }

// PastAuthority is a device, passkey or set of Count recovery codes that has access, or had it until RemovedAt ("" if it
// still has). Kind is "device", "passkey", "recovery" or "emergency"; AddedBy is "" for the first device.
type PastAuthority struct {
	Name      string
	Kind      string
	Count     int
	AddedAt   string
	AddedBy   string
	RemovedAt string
	Current   bool
}

// AccountHistory lists what the user has to recognise to confirm this device.
func (x *App) AccountHistory() (*AccountHistory, error) {
	h, err := x.b.GetAccountHistory()
	if err != nil {
		return nil, err
	}
	out := &AccountHistory{Head: h.Head, Own: h.Own}
	for _, a := range h.Authorities {
		out.v = append(out.v, PastAuthority{Name: a.Name, Kind: a.Kind, Count: a.Count, AddedAt: deref(a.AddedAt),
			AddedBy: a.AddedBy, RemovedAt: deref(a.RemovedAt), Current: a.Current})
	}
	return out, nil
}

// ConfirmByHistory confirms this device after the user recognised exactly that history.
func (x *App) ConfirmByHistory(head, own string) error { return x.b.ConfirmByHistory(head, own) }

// DeviceRemoval is what removing a device or passkey does: Rotated vaults get new keys, and Items is the number of items it
// could read. Registered is as in Device.
type DeviceRemoval struct {
	Rotated    *StringList
	Items      int
	Registered string
}

// PreviewDeviceRemoval tells what RemoveDevice does (deviceID from SecurityReport.Devices).
func (x *App) PreviewDeviceRemoval(deviceID string) (*DeviceRemoval, error) {
	p, err := x.b.GetRemovalPlan(deviceID)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, v := range p.Vaults {
		if v.Action == "rotate" {
			names = append(names, v.Name)
		}
	}
	return &DeviceRemoval{Rotated: stringList(names), Items: p.Items, Registered: p.Registered}, nil
}

// RenameDevice names a device or security key of the account for all own devices (deviceID from SecurityReport.Devices).
func (x *App) RenameDevice(deviceID, name string) error { return x.b.RenameDevice(deviceID, name) }

// RemoveDevice takes the access of a device or passkey and rotates the keys.
func (x *App) RemoveDevice(deviceID string) error { return x.b.RemoveDevice(deviceID) }

// Account is the account this device belongs to.
type Account struct {
	Handle string
	Server string
	Device string
}

// Account returns the account of this device.
func (x *App) Account() (*Account, error) {
	a, err := x.b.GetAccount()
	if err != nil {
		return nil, err
	}
	return &Account{Handle: a.Handle, Server: a.Server, Device: a.Device}, nil
}

// Deletion is the answer to DeleteAccount. Not Deleted: Blockers name the vaults and orgs to hand over first, AllowedFrom the
// time from which this device may delete ("" if that is not the reason). LocalRemoved is false if data stayed on the phone.
type Deletion struct {
	Deleted      bool
	Blockers     *StringList
	AllowedFrom  string
	LocalRemoved bool
}

// DeleteAccount deletes the account for good; handle is its name typed by the user.
func (x *App) DeleteAccount(handle string) (*Deletion, error) {
	r, err := x.b.DeleteAccount(handle)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(r.Blockers))
	for i, b := range r.Blockers {
		names[i] = b.Name
	}
	return &Deletion{Deleted: r.Deleted, Blockers: stringList(names), AllowedFrom: deref(r.AllowedFrom),
		LocalRemoved: r.LocalRemoved}, nil
}
