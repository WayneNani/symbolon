package mobile

import (
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// What the user does when the server shows something else than this device knows (spec/03 FR-4 to FR-8, spec/28 W-B), as in the
// desktop app.

// ForkChange is a change of one version of the account: Change with the names of who signed it and an RFC 3339 time.
type ForkChange struct {
	Change  *Change
	Signers string
	At      string
}

// ForkChangeList is a list of such changes.
type ForkChangeList struct{ v []ForkChange }

// Len returns the number of changes.
func (l *ForkChangeList) Len() int { return len(l.v) }

// Get returns change i, nil if i is out of range.
func (l *ForkChangeList) Get(i int) *ForkChange { return get(l.v, i) }

// ForkSigner is a device or another authority that a resolution can remove.
type ForkSigner struct {
	ID   string
	Name string
	Kind string
}

// ForkSignerList is a list of those.
type ForkSignerList struct{ v []ForkSigner }

// Len returns the number of signers.
func (l *ForkSignerList) Len() int { return len(l.v) }

// Get returns signer i, nil if i is out of range.
func (l *ForkSignerList) Get(i int) *ForkSigner { return get(l.v, i) }

// AccountFork are the two versions of the account since they part. Resolved: AcceptAccountFork goes over to the server's.
// Resolvable: this device can clean that one up with a recovery code; Signers are then those it can remove.
type AccountFork struct {
	Since      string
	Own        *ForkChangeList
	Served     *ForkChangeList
	Resolved   bool
	Resolvable bool
	Signers    *ForkSignerList
}

// AccountFork compares both versions after an alert "account-fork".
func (x *App) AccountFork() (*AccountFork, error) {
	v, err := x.b.GetAccountFork()
	if err != nil {
		return nil, err
	}
	signers := make([]ForkSigner, 0, len(v.Signers))
	for _, s := range v.Signers {
		signers = append(signers, ForkSigner(s))
	}
	return &AccountFork{Since: deref(v.Since), Own: forkChanges(v.Own), Served: forkChanges(v.Served), Resolved: v.Resolved,
		Resolvable: v.Resolvable, Signers: &ForkSignerList{v: signers}}, nil
}

func forkChanges(cs []vaultapp.ForkChange) *ForkChangeList {
	out := make([]ForkChange, 0, len(cs))
	for _, c := range cs {
		out = append(out, ForkChange{Change: &Change{Type: c.Type, Kind: c.Kind, Subject: c.Subject}, Signers: c.Signers, At: deref(c.At)})
	}
	return &ForkChangeList{v: out}
}

// AcceptAccountFork follows the version of the server that AccountFork showed. CodeChanged if it is another one by now.
func (x *App) AcceptAccountFork() error { return x.b.AcceptAccountFork() }

// ResolveAccountFork cleans up the version of the server that AccountFork showed with a recovery code: it removes the signers with
// these ids (separated by spaces) and changes every key of the account.
func (x *App) ResolveAccountFork(code, signerIDs string) error {
	return x.b.ResolveAccountFork(code, strings.Fields(signerIDs))
}

// ReuploadFailure is a log that the server did not take: the name of its vault or organisation, "" for the account, and the code.
type ReuploadFailure struct {
	Name string
	Code string
}

// ReuploadFailureList is a list of those.
type ReuploadFailureList struct{ v []ReuploadFailure }

// Len returns the number of failures.
func (l *ReuploadFailureList) Len() int { return len(l.v) }

// Get returns failure i, nil if i is out of range.
func (l *ReuploadFailureList) Get(i int) *ReuploadFailure { return get(l.v, i) }

// ReuploadResult is the outcome of Reupload. Problem is the code of the sync after it, "" if this device syncs again.
type ReuploadResult struct {
	Uploaded int
	Failed   *ReuploadFailureList
	Problem  string
}

// Reupload uploads the changes again that the server lost with an older backup (alert "server-behind"), and syncs.
func (x *App) Reupload() (*ReuploadResult, error) {
	r, err := x.b.Reupload()
	if err != nil {
		return nil, err
	}
	failed := make([]ReuploadFailure, 0, len(r.Failed))
	for _, f := range r.Failed {
		failed = append(failed, ReuploadFailure{Name: f.Name, Code: f.Code})
	}
	return &ReuploadResult{Uploaded: r.Uploaded, Failed: &ReuploadFailureList{v: failed}, Problem: deref(r.Problem)}, nil
}

// LogChange is an entry of the log of a vault or an organisation. Type is "" for a change that somebody may have forged.
type LogChange struct {
	Type    string
	Subject string
	Signers string
	At      string
}

// LogChangeList is a list of entries.
type LogChangeList struct{ v []LogChange }

// Len returns the number of entries.
func (l *LogChangeList) Len() int { return len(l.v) }

// Get returns entry i, nil if i is out of range.
func (l *LogChangeList) Get(i int) *LogChange { return get(l.v, i) }

// ForkFact is a difference in rights (vaultapp.ForkFact): Kind is "role", "emergency", "only-own", "group", "manager", "threshold",
// "policy" or "underquorum".
type ForkFact struct {
	Kind   string
	Name   string
	Detail string
}

// ForkFactList is a list of differences.
type ForkFactList struct{ v []ForkFact }

// Len returns the number of differences.
func (l *ForkFactList) Len() int { return len(l.v) }

// Get returns difference i, nil if i is out of range.
func (l *ForkFactList) Get(i int) *ForkFact { return get(l.v, i) }

// LogFork are the two versions of a vault or an organisation (vaultapp.LogForkView). Served is nil if the server's ends before.
type LogFork struct {
	Kind       string
	Name       string
	OwnHead    string
	ServedHead string
	Own        *LogChangeList
	Served     *LogChange
	Lost       *ForkFactList
	Carried    *ForkFactList
	Readmitted *WaitingChangeList
	Forged     *LogChangeList
	Suspect    *WaitingChangeList
	Incomplete bool
	Resolved   bool
	ResolvedBy string
	Resolvable bool
	Threshold  int64
}

// LogFork compares both versions of the vault or organisation of an alert "log-fork".
func (x *App) LogFork(alertID string) (*LogFork, error) {
	v, err := x.b.GetLogFork(alertID)
	if err != nil {
		return nil, err
	}
	out := &LogFork{Kind: v.Kind, Name: v.Name, OwnHead: v.OwnHead, ServedHead: v.ServedHead, Own: logChanges(v.Own), Lost: forkFacts(v.Lost), Carried: forkFacts(v.Carried),
		Readmitted: waitingChanges(v.Readmitted), Forged: logChanges(v.Forged), Suspect: waitingChanges(v.Suspect),
		Incomplete: v.Incomplete, Resolved: v.Resolved, ResolvedBy: v.ResolvedBy, Resolvable: v.Resolvable,
		Threshold: int64(v.Threshold)} //nolint:gosec // G115: at most the number of admins
	if v.Served != nil {
		out.Served = logChanges([]vaultapp.LogChange{*v.Served}).Get(0)
	}
	return out, nil
}

func logChanges(cs []vaultapp.LogChange) *LogChangeList {
	out := make([]LogChange, 0, len(cs))
	for _, c := range cs {
		out = append(out, LogChange{Type: c.Type, Subject: c.Subject, Signers: c.Signers, At: deref(c.At)})
	}
	return &LogChangeList{v: out}
}

func forkFacts(fs []vaultapp.ForkFact) *ForkFactList {
	out := make([]ForkFact, 0, len(fs))
	for _, f := range fs {
		out = append(out, ForkFact(f))
	}
	return &ForkFactList{v: out}
}

// AcceptLogFork follows the version of the server that LogFork showed, if an admin resolved the fork.
func (x *App) AcceptLogFork(alertID string) error { return x.b.AcceptLogFork(alertID) }

// ResolveLogFork keeps the version of the server that LogFork showed and takes over the restrictions of this device's.
func (x *App) ResolveLogFork(alertID string) (*Approval, error) {
	return approval(x.b.ResolveLogFork(alertID))
}
