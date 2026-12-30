package vaultapp

import (
	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// securityReport is the security report of spec/10, with the breach check when the device's setting switches it on
// (settings.go), plus the account's devices and recovery codes from the validated account log.
func (s *session) securityReport() SecurityReport {
	r := s.breachReport()
	rep := SecurityReport{
		Exposed:        r.Count(func(f *health.Finding) bool { return f.Exposed > 0 }),
		Reused:         r.Count(func(f *health.Finding) bool { return f.Reused > 0 }),
		Weak:           r.Count(func(f *health.Finding) bool { return f.Weak }),
		Old:            r.Count(func(f *health.Finding) bool { return f.Old }),
		TotpCapable:    r.Count(func(f *health.Finding) bool { return f.TOTP }),
		PasskeyCapable: r.Count(func(f *health.Finding) bool { return f.Passkey }),
		OneWay:         r.Count(func(f *health.Finding) bool { return f.OneWay }),
		WeakWay:        r.Count(func(f *health.Finding) bool { return f.WeakWay }),
		BreachCheck:    BreachCheck{Status: breachStatus(s.settings, r), Checked: r.Checked, Total: r.Passwords},
		Findings:       []SecurityFinding{},
		Devices:        []DeviceView{},
		Events:         s.securityHistory(),
	}
	for _, f := range r.Findings {
		k := key{vault: logs.ID(f.Vault), item: logs.ID(f.Item)}
		for _, c := range categories(&f) {
			rep.Findings = append(rep.Findings, SecurityFinding{ItemID: itemID(k), VaultID: k.vault.String(),
				Title: f.Title, Category: c.name, Detail: c.detail})
		}
	}
	for _, a := range s.d.Log().Authorities() {
		if a.Removed {
			continue
		}
		if a.Kind == logs.AuthorityRecovery {
			rep.RecoveryCodes.Remaining++
			continue
		}
		rep.Devices = append(rep.Devices, s.deviceView(a))
	}
	rep.RecoveryCodes.Total = account.RecoverySetSize
	return rep
}

type category struct {
	name   string
	detail uint64
}

// categories lists the categories of a finding with their numbers (SecurityFinding.detail).
func categories(f *health.Finding) []category {
	var out []category
	if f.Exposed > 0 {
		out = append(out, category{"exposed", f.Exposed})
	}
	if f.Reused > 0 {
		out = append(out, category{"reused", uint64(f.Reused)})
	}
	if f.Weak {
		out = append(out, category{"weak", uint64(max(f.Bits, 0))})
	}
	if f.Old {
		out = append(out, category{"old", f.AgeDays})
	}
	if f.TOTP {
		out = append(out, category{"totp-available", 0})
	}
	if f.Passkey {
		out = append(out, category{"passkey-available", 0})
	}
	if f.OneWay {
		out = append(out, category{"one-way", 0})
	}
	if f.WeakWay {
		out = append(out, category{"weak-way", 0})
	}
	return out
}

// deviceView describes an active device or passkey authority.
func (s *session) deviceView(a *logs.Authority) DeviceView {
	name, registered := s.givenName(a)
	v := DeviceView{ID: a.ID.String(), Name: name, Registered: registered, Kind: "device", KeyStorage: "software",
		Current: a.ID == s.d.Authority(), Status: "active"}
	if a.Kind == logs.AuthorityPasskey {
		v.Kind, v.KeyStorage = "security-key", "prf-device-bound"
		if a.Synced != nil {
			if *a.Synced {
				v.Kind, v.KeyStorage = "synced-passkey", "prf-synced"
			}
		}
		return v
	}
	if a.Storage == logs.StorageHardware {
		v.KeyStorage = "hardware"
	}
	return v
}

// authorityName decrypts the name of an own authority.
func (s *session) authorityName(au *logs.Authority) string { return s.nameIn(s.d.Log(), au) }

// givenName is the name the user gave an own authority since it was added, and the name in the log if that is another one
// (05 SH-8a). Only lists of the own devices use it: warnings show the name in the log, which no device can change.
func (s *session) givenName(au *logs.Authority) (name, registered string) {
	registered = s.authorityName(au)
	name, ok := devicelayer.NameOf(s.records(devicelayer.TagAuthority), devicelayer.LabelAuthority, au.ID)
	name = text.Display(name)
	if !ok || name == registered {
		return registered, ""
	}
	return name, registered
}

// nameIn decrypts the name of an authority of a version l of the account log under the AK epoch it was added in, safe to show: a
// device that was removed may have chosen it.
func (s *session) nameIn(l *logs.AccountLog, au *logs.Authority) string {
	epoch := uint64(0)
	for _, ep := range l.Epochs() {
		if ep.Since <= au.Added {
			epoch = ep.Epoch
		}
	}
	ak, held := s.d.AKOf(epoch)
	if !held {
		return au.ID.String()[:8]
	}
	n, err := account.DecryptName(ak, l.Account(), au, epoch)
	if err != nil {
		return au.ID.String()[:8]
	}
	return text.Display(n)
}

// breachStatus is the state of the breach check: "off" when the device's setting is off, else the report's.
func breachStatus(st Settings, r *health.Report) string {
	if !st.BreachCheck {
		return string(health.LeakOff)
	}
	return string(r.Leak)
}
