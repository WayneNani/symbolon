package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Device-local settings and the security report (OI-89), as in the desktop app (internal/vaultapp settings.go,
// report.go). The mobile app has no breach check (no client for it): the report says "off".

// Settings are the device-local settings, sealed under K_state (07 KS-8).
type Settings struct {
	// IdleLockMinutes locks the app after this many minutes without a call (1…60).
	IdleLockMinutes int
	// ClipboardSeconds clears a copied value after this many seconds (10…120).
	ClipboardSeconds int
}

// Settings returns the device-local settings.
func (x *App) Settings() (*Settings, error) {
	s, err := x.b.GetSettings()
	if err != nil {
		return nil, err
	}
	return &Settings{IdleLockMinutes: s.IdleLockMinutes, ClipboardSeconds: s.ClipboardSeconds}, nil
}

// SetSettings stores and applies the idle lock and the clipboard time; CodeInvalid out of bounds.
func (x *App) SetSettings(idleLockMinutes, clipboardSeconds int) error {
	s, err := x.b.GetSettings()
	if err != nil {
		return err
	}
	s.IdleLockMinutes, s.ClipboardSeconds = idleLockMinutes, clipboardSeconds
	return x.b.SetSettings(s)
}

// Finding is one finding of the security report.
type Finding struct {
	ItemID  string
	VaultID string
	Title   string
	// Category is "exposed", "reused", "weak", "old", "totp-available", "passkey-available", "one-way" or "weak-way".
	Category string
	// Detail is the count of the category: leaks seen, items sharing the password, estimated bits or days unchanged.
	Detail int64
}

// FindingList is a list of findings.
type FindingList struct{ v []Finding }

// Len returns the number of findings.
func (l *FindingList) Len() int { return len(l.v) }

// Get returns finding i, nil if i is out of range.
func (l *FindingList) Get(i int) *Finding { return get(l.v, i) }

// Device is an active device or passkey of the account.
type Device struct {
	ID   string
	Name string
	// Registered is the name in the account log when the user gave the device another one since, "" otherwise.
	Registered string
	// Kind is "device", "security-key" or "synced-passkey"; KeyStorage is "software", "hardware", "prf-device-bound" or
	// "prf-synced".
	Kind       string
	KeyStorage string
	// Current marks this device.
	Current bool
}

// DeviceList is a list of devices.
type DeviceList struct{ v []Device }

// Len returns the number of devices.
func (l *DeviceList) Len() int { return len(l.v) }

// Get returns device i, nil if i is out of range.
func (l *DeviceList) Get(i int) *Device { return get(l.v, i) }

// SecurityReport is the security report (spec/10): counts, findings, the devices and passkeys of the account and its
// recovery codes.
type SecurityReport struct {
	Exposed        int
	Reused         int
	Weak           int
	Old            int
	TotpCapable    int
	PasskeyCapable int
	OneWay         int
	WeakWay        int
	// BreachStatus is the state of the breach check ("off" on this app); BreachChecked of BreachTotal passwords.
	BreachStatus  string
	BreachChecked int
	BreachTotal   int
	// RecoveryRemaining of RecoveryTotal recovery codes are unused.
	RecoveryRemaining int
	RecoveryTotal     int
	Findings          *FindingList
	Devices           *DeviceList
}

// SecurityReport returns the security report.
func (x *App) SecurityReport() (*SecurityReport, error) {
	r, err := x.b.GetSecurityReport()
	if err != nil {
		return nil, err
	}
	return report(r), nil
}

func report(r vaultapp.SecurityReport) *SecurityReport {
	fs := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		fs = append(fs, Finding{ItemID: f.ItemID, VaultID: f.VaultID, Title: f.Title, Category: f.Category,
			Detail: int64(f.Detail)}) //nolint:gosec // G115: a count
	}
	ds := make([]Device, 0, len(r.Devices))
	for _, d := range r.Devices {
		ds = append(ds, Device{ID: d.ID, Name: d.Name, Registered: d.Registered, Kind: d.Kind, KeyStorage: d.KeyStorage, Current: d.Current})
	}
	return &SecurityReport{Exposed: r.Exposed, Reused: r.Reused, Weak: r.Weak, Old: r.Old, TotpCapable: r.TotpCapable,
		PasskeyCapable: r.PasskeyCapable, OneWay: r.OneWay, WeakWay: r.WeakWay, BreachStatus: r.BreachCheck.Status, BreachChecked: r.BreachCheck.Checked,
		BreachTotal: r.BreachCheck.Total, RecoveryRemaining: r.RecoveryCodes.Remaining,
		RecoveryTotal: r.RecoveryCodes.Total, Findings: &FindingList{v: fs}, Devices: &DeviceList{v: ds}}
}
