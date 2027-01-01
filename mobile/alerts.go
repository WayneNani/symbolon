package mobile

import "strings"

// Security alerts and the transparency log (OI-75, OI-203): the notification area and the transparency status of the
// desktop app (internal/vaultapp alerts.go, transparency.go). Conditions (a transparency alarm, stale witnesses,
// unseen devices, open requests) end only with their cause; an account change or a follow-up of this device is
// acknowledged explicitly; the transparency alarm only after the app showed its evidence (20 TL-7).

// Alerts returns the notification area, alarms first.
func (x *App) Alerts() (string, error) { return asJSON(x.b.GetAlerts()) }

// ResolveAlert applies the user's decision to an alert as Alerts returned it.
func (x *App) ResolveAlert(id, decision string) error { return x.b.ResolveAlert(id, decision) }

// Transparency scans the transparency log and returns its status (spec 20 §5).
func (x *App) Transparency() (string, error) { return asJSON(x.b.GetTransparency()) }

// SetWitnesses sets the witnesses this device requires (20 TL-5): their verifier keys separated by white space, and the
// number of witnesses required (0 with no key switches witnesses off).
func (x *App) SetWitnesses(keys string, threshold int) error {
	return x.b.SetWitnesses(strings.Fields(keys), threshold)
}

// ConfirmGeneration takes a new generation of the tree that the operator announced on another channel (20 CL-1).
func (x *App) ConfirmGeneration(n int) error { return x.b.ConfirmGeneration(n) }
