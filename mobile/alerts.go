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
	// "device-unseen", "breakglass-request", "access-request", "access-check-failed", "breakglass-released",
	// "grant-expired", "rotation-pending", "key-conflict", a sign-in at the server that the account log does not list
	// ("registration-recent", "-unknown", "-removed", "-changed", "-truncated", "-check-failed") or an emergency request
	// ("emergency-request", "-used", "-trustee", "-more", "-unverified", "-truncated-own", "-truncated",
	// "-check-failed"). "contested" means that the devices of the accounts in Name kept changing the vault, so that a step
	// of this device did not finish (05 RV-9). "org-invited" means that the account waits for its admission to the org Name
	// again (05 SH-3). "vault-contradiction" means that the vault's changes contradict its log (04
	// HD-11): it is read-only here; Name is who signed the log entry. "broken-chain" means that the vault's changes do not
	// validate (04 HD-12): this device does not use it. "vault-waits" means that the vault stands still until an admin
	// releases it (VaultRelease).
	Kind string
	// Severity is "alarm", "warning" or "info".
	Severity string
	// Name names the devices, the account, the witness or the account an alarm concerns.
	Name string
	// Vault names the vault of an access alert, "" otherwise.
	Vault string
	// Detail is the alarm kind, the number of conflicts or of further requests, a request's reason, the kind of a sign-in,
	// "unverified" for an emergency request that does not verify, the owner of a request to a trustee, or an error code.
	// For a contradicting vault: "some" (Entries names the items in doubt), "none", "unknown" (the server does not prove
	// what the log names) or "short" (the server withholds newer changes). For a damaged vault: BrokenChain.Reason.
	Detail string
	// Changes are the entries of an account change, in log order.
	Changes *ChangeList
	// Own and Named are, for a contradicting vault, the last change this device accepted and the one the log names, as
	// number and short hash; "" for none. Entries are the titles of the items in doubt.
	Own     string
	Named   string
	Entries *StringList
	// At and Until are RFC 3339 times, "" when unknown.
	At    string
	Until string
	// Decision resolves the alert ("accept", "acknowledge", "end" for a sign-in at the server, "veto" for an emergency
	// request, "complete" to change the key that a damaged vault still owes); "" for a condition that ends with its cause.
	// The app asks before "end" and "veto"; "complete" asks itself (BrokenChain).
	Decision string
	// Request is the open request of an access alert, nil otherwise.
	Request *AccessRequest
}

// Change is an entry of an account change.
type Change struct {
	// Type is the entry type ("add-authority", "remove-authority", "rotate", "add-credential", "set-min-version",
	// "resolve-fork").
	Type string
	// Kind is the kind of the authority an entry adds or removes ("device", "passkey", "recovery", "emergency"), ""
	// for other entries; Subject names it.
	Kind    string
	Subject string
}

// ChangeList is a list of account changes.
type ChangeList struct{ v []Change }

// Len returns the number of changes.
func (l *ChangeList) Len() int { return len(l.v) }

// Get returns change i, nil if i is out of range.
func (l *ChangeList) Get(i int) *Change { return get(l.v, i) }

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
		changes := make([]Change, 0, len(a.Changes))
		for _, c := range a.Changes {
			changes = append(changes, Change{Type: c.Type, Kind: c.Kind, Subject: c.Subject})
		}
		var request *AccessRequest
		if r := a.Request; r != nil {
			request = &AccessRequest{VaultID: r.VaultID, RequestID: r.RequestID, Hash: r.Hash, AccountID: r.AccountID, Role: r.Role,
				Until: deref(r.Until), Unmatched: r.Unmatched}
		}
		out = append(out, Alert{ID: a.ID, Kind: a.Kind, Severity: a.Severity, Name: a.Name, Vault: deref(a.Vault),
			Detail: a.Detail, Changes: &ChangeList{v: changes}, At: deref(a.At), Until: deref(a.Until),
			Own: deref(a.Own), Named: deref(a.Named), Entries: &StringList{v: a.Entries}, Decision: deref(a.Decision),
			Request: request})
	}
	return &AlertList{v: out}, nil
}

// ResolveAlert applies the user's decision to an alert as Alerts returned it.
func (x *App) ResolveAlert(id, decision string) error { return x.b.ResolveAlert(id, decision) }

// Transparency is the status of the transparency log (spec 20 §5).
type Transparency struct {
	// On is false while the app reads its own copy (nothing is scanned).
	On bool
	// Generation is the tree's (20 CL-1). PQLow: fewer witnesses must be post-quantum capable than by default (CO-6).
	Generation int64
	PQLow      bool

	Size      int64
	Witnessed int64
	Threshold int
	// Witnesses are the configured witnesses; Stale counts those without a co-signature for 24 hours.
	Witnesses *WitnessList
	Stale     int
	// Alarm is the kind of the alarm that stands, "" without one; AlarmAccount names the account it concerns,
	// AlarmSize is the view's tree size and AlarmOther the other size involved.
	Alarm        string
	AlarmAccount string
	AlarmSize    int64
	AlarmOther   int64
	// Conflicts counts the conflicts not acknowledged yet, AllConflicts every conflict kept as evidence.
	Conflicts    int
	AllConflicts int
	OwnStale     bool
	// Own is "exact", "unwitnessed", "contradicted" or "unknown".
	Own string
	// Problem is the code of the last scan's failure other than an alarm, "" after a clean scan.
	Problem string
}

// Witness is a configured witness and its newest verified co-signature.
type Witness struct {
	Name string
	// Keys are its verifier keys, one per line. PostQuantum: one of them is an ML-DSA-44 key.
	Keys        string
	PostQuantum bool
	// Invalid: the co-signature the server relays does not count (20 CO-4).
	Invalid bool
	// Size is the tree size of the newest co-signature, At its RFC 3339 time ("" without one).
	Size int64
	At   string
	// Stale: no co-signature for 24 hours (20 TL-9).
	Stale bool
}

// WitnessList is a list of witnesses.
type WitnessList struct{ v []Witness }

// Len returns the number of witnesses.
func (l *WitnessList) Len() int { return len(l.v) }

// Get returns witness i, nil if i is out of range.
func (l *WitnessList) Get(i int) *Witness { return get(l.v, i) }

// Transparency scans the transparency log and returns its status.
func (x *App) Transparency() (*Transparency, error) {
	v, err := x.b.GetTransparency()
	if err != nil {
		return nil, err
	}
	return transparency(v), nil
}

func transparency(v vaultapp.TransparencyView) *Transparency {
	t := &Transparency{On: v.On, Generation: int64(v.Generation), PQLow: v.PQLow, Size: int64(v.Size), Witnessed: int64(v.Witnessed), Threshold: v.Threshold, //nolint:gosec // G115: tree sizes are bounded (tlog)
		OwnStale: v.OwnStale, Own: v.Own, Problem: deref(v.Problem)}
	ws := make([]Witness, 0, len(v.Witnesses))
	for _, w := range v.Witnesses {
		ws = append(ws, Witness{Name: w.Name, Keys: strings.Join(w.Keys, "\n"), PostQuantum: w.PostQuantum,
			Invalid: w.Invalid, Size: int64(w.Size), At: deref(w.At), Stale: w.Stale}) //nolint:gosec // G115: tree sizes are bounded (tlog)
		if w.Stale {
			t.Stale++
		}
	}
	t.Witnesses = &WitnessList{v: ws}
	if a := v.Alarm; a != nil {
		t.Alarm, t.AlarmAccount = a.Kind, a.Account
		t.AlarmSize, t.AlarmOther = int64(a.Size), int64(a.Other) //nolint:gosec // G115: as above
	}
	t.AllConflicts = len(v.Conflicts)
	for _, c := range v.Conflicts {
		if !c.Acknowledged {
			t.Conflicts++
		}
	}
	return t
}

// SetWitnesses sets the witnesses this device requires (20 TL-5): their verifier keys separated by white space, and the
// number of witnesses required (0 with no key switches witnesses off).
func (x *App) SetWitnesses(keys string, threshold int) error {
	return x.b.SetWitnesses(strings.Fields(keys), threshold)
}

// ConfirmGeneration takes a new generation of the tree that the operator announced on another channel (20 CL-1).
func (x *App) ConfirmGeneration(n int) error { return x.b.ConfirmGeneration(n) }
