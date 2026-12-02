package mobile

import (
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Security alerts and the transparency log (OI-75, OI-203): the notification area and the transparency status of the
// desktop app (internal/vaultapp alerts.go, transparency.go). Conditions (a transparency alarm, stale witnesses,
// unseen devices, open requests) end only with their cause; an account change or a follow-up of this device is
// acknowledged explicitly; the transparency alarm only after the app showed its evidence (20 TL-7).

// Alert is an entry of the notification area.
type Alert struct {
	ID string
	// Kind is "transparency-alarm", "transparency-conflicts", "witness-stale", "own-unwitnessed", "account-change",
	// "device-unseen", "breakglass-request", "access-request", "access-check-failed", "breakglass-released" or
	// "grant-expired".
	Kind string
	// Severity is "alarm", "warning" or "info".
	Severity string
	// Name names the devices, the account, the witness or the account an alarm concerns.
	Name string
	// Vault names the vault of an access alert, "" otherwise.
	Vault string
	// Detail is the alarm kind, the number of conflicts, a request's reason or an error code.
	Detail string
	// Changes are the entry types of an account change, in log order.
	Changes *StringList
	// At and Until are RFC 3339 times, "" when unknown.
	At    string
	Until string
	// Decision resolves the alert ("accept" or "acknowledge"); "" for a condition that ends with its cause.
	Decision string
}

// AlertList is a list of alerts.
type AlertList struct{ v []Alert }

// Len returns the number of alerts.
func (l *AlertList) Len() int { return len(l.v) }

// Get returns alert i, nil if i is out of range.
func (l *AlertList) Get(i int) *Alert { return get(l.v, i) }

// Alerts returns the notification area, alarms first.
func (x *App) Alerts() (*AlertList, error) {
	as, err := x.b.GetAlerts()
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(as))
	for _, a := range as {
		types := make([]string, 0, len(a.Changes))
		for _, c := range a.Changes {
			types = append(types, c.Type)
		}
		out = append(out, Alert{ID: a.ID, Kind: a.Kind, Severity: a.Severity, Name: a.Name, Vault: deref(a.Vault),
			Detail: a.Detail, Changes: stringList(types), At: deref(a.At), Until: deref(a.Until),
			Decision: deref(a.Decision)})
	}
	return &AlertList{v: out}, nil
}

// ResolveAlert applies the user's decision to an alert as Alerts returned it.
func (x *App) ResolveAlert(id, decision string) error { return x.b.ResolveAlert(id, decision) }

// Transparency is the status of the transparency log (spec 20 §5).
type Transparency struct {
	// On is false while the app reads its own copy (nothing is scanned).
	On        bool
	Size      int64
	Witnessed int64
	Threshold int
	// Witnesses are the configured witnesses' kids; Stale counts those without a co-signature for 24 hours.
	Witnesses *StringList
	Stale     int
	// Alarm is the kind of the alarm that stands, "" without one; AlarmAccount names the account it concerns.
	Alarm        string
	AlarmAccount string
	// Conflicts counts the conflicts not acknowledged yet.
	Conflicts int
	OwnStale  bool
	// Own is "exact", "unwitnessed", "contradicted" or "unknown".
	Own string
	// Problem is the code of the last scan's failure other than an alarm, "" after a clean scan.
	Problem string
}

// Transparency scans the transparency log and returns its status.
func (x *App) Transparency() (*Transparency, error) {
	v, err := x.b.GetTransparency()
	if err != nil {
		return nil, err
	}
	return transparency(v), nil
}

func transparency(v vaultapp.TransparencyView) *Transparency {
	t := &Transparency{On: v.On, Size: int64(v.Size), Witnessed: int64(v.Witnessed), Threshold: v.Threshold, //nolint:gosec // G115: tree sizes are bounded (tlog)
		OwnStale: v.OwnStale, Own: v.Own, Problem: deref(v.Problem)}
	kids := make([]string, 0, len(v.Witnesses))
	for _, w := range v.Witnesses {
		kids = append(kids, w.Kid)
		if w.Stale {
			t.Stale++
		}
	}
	t.Witnesses = stringList(kids)
	if v.Alarm != nil {
		t.Alarm, t.AlarmAccount = v.Alarm.Kind, v.Alarm.Account
	}
	for _, c := range v.Conflicts {
		if !c.Acknowledged {
			t.Conflicts++
		}
	}
	return t
}

// SetWitnesses sets the witnesses this device requires (20 TL-5): kids of 64 hex digits separated by white space, and
// the number of them required (0 with no kid switches witnesses off).
func (x *App) SetWitnesses(kids string, threshold int) error {
	return x.b.SetWitnesses(strings.Fields(kids), threshold)
}
