package vaultapp

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Forks of the logs of vaults and orgs (03 FR-6…FR-10, 05 §5.1), as `symbolon vault fork` and `symbolon org fork`: a sync that
// meets one leaves the vault out and shows a notification. The user compares both versions and keeps the server's: by accepting the
// resolution of an admin, or as an admin on both versions by appending one, which takes the restrictions of this device's version
// over.

// alertLogFork: the server shows another version of a vault (Vault) or an org (Name).
const alertLogFork = "log-fork"

func forkID(id logs.LogID) string { return "fork:" + string(id.Kind) + ":" + id.ID.String() }

// LogForkView is what a choice between two versions of a vault or an org depends on.
type LogForkView struct {
	// Kind is "vault" or "org".
	Kind string `json:"kind"`
	Name string `json:"name"`
	// OwnHead and ServedHead name the last entry of both versions, to compare with other members (05 §5.1).
	OwnHead    string `json:"ownHead"`
	ServedHead string `json:"servedHead"`
	// Own are the changes that only this device's version has. Served is the server's first other change, null if it ends before.
	Own    []LogChange `json:"own"`
	Served *LogChange  `json:"served"`
	// Lost is what this device's version restricted or gave, and Carried what a resolution by this device takes over.
	Lost    []ForkFact `json:"lost"`
	Carried []ForkFact `json:"carried"`
	// Readmitted are changes of items that count again with the server's version. Forged are entries and Suspect changes of items
	// that an identity signed which the own account replaced: a removed device may have forged them. Entries count with the
	// server's version, changes of items stay unused.
	Readmitted []WaitingChange `json:"readmitted"`
	Forged     []LogChange     `json:"forged"`
	Suspect    []WaitingChange `json:"suspect"`
	// Incomplete: the item changes of the server do not validate, so that Readmitted and Suspect may lack some.
	Incomplete bool `json:"incomplete"`
	// Resolved: an admin resolved it (AcceptLogFork); ResolvedBy names who. Resolvable: this device may (ResolveLogFork). Threshold
	// above 1: that only proposes it, and takes over nothing of Carried.
	Resolved   bool   `json:"resolved"`
	ResolvedBy string `json:"resolvedBy"`
	Resolvable bool   `json:"resolvable"`
	Threshold  uint64 `json:"threshold"`
}

// LogChange is an entry of the log of a vault or an org. Subject is whose access it changes, "" for other entries.
type LogChange struct {
	Seq     uint64  `json:"seq"`
	Type    string  `json:"type"`
	Subject string  `json:"subject"`
	Signers string  `json:"signers"`
	At      *string `json:"at"`
}

// ForkFact is a difference in rights: Kind is "role" (Detail is what is left, "" for nothing), "emergency" (its access in an
// emergency ended), "only-own" (has access only in this device's version), "group" or "manager" (Name is no member or no manager of
// the group Detail any more; in Carried, the names of all who still are), "threshold" (Detail approvals), "policy" (Detail is a
// setting; in Carried, Name is its value) or "underquorum" (Detail is the type of an entry that Name signed).
type ForkFact struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// noteFault keeps for the notification area why the sync of a vault or an org failed, if the server shows something else than
// this device validated (misses): the log that forks, which is its own or that of an org that the vault follows, or else that the
// server is behind. A fork that this device cannot compare is one of the log itself.
func (s *session) noteFault(ctx context.Context, id logs.ID, err error) {
	if s.local != nil || !misses(err) {
		return
	}
	marks := s.eng.State().Logs
	is := func(h sync.LogHWM) bool { return h.ID == id }
	var logIDs []logs.LogID
	if slices.ContainsFunc(marks.Vaults, is) {
		logIDs = append(logIDs, logs.LogID{Kind: logs.KindVault, ID: id})
	}
	for _, o := range marks.Orgs {
		if is(o) || len(logIDs) > 0 && id != s.personal() { // the personal vault follows no org
			logIDs = append(logIDs, logs.LogID{Kind: logs.KindOrg, ID: o.ID})
		}
	}
	for _, l := range logIDs {
		if slices.Contains(s.alerts.forks, l) {
			return
		}
		if _, e := s.eng.LogForkOf(ctx, l); e == nil {
			s.alerts.forks = append(s.alerts.forks, l)
			return
		}
	}
	i := slices.IndexFunc(logIDs, func(l logs.LogID) bool { return l.ID == id })
	if i >= 0 && errors.Is(err, logs.ErrFork) {
		s.alerts.forks = append(s.alerts.forks, logIDs[i])
		return
	}
	s.alerts.behind = true
}

func (s *session) logForkAlerts() []SecurityAlert {
	var out []SecurityAlert
	for _, id := range s.alerts.forks {
		a := SecurityAlert{ID: forkID(id), Kind: alertLogFork, Severity: severityAlarm}
		if id.Kind == logs.KindVault {
			a.Vault = ptr(s.logName(id))
		} else {
			a.Name = s.logName(id)
		}
		out = append(out, a)
	}
	return out
}

// forkedLog returns the log of a notification alertLogFork.
func (s *session) forkedLog(alertID string) (logs.LogID, error) {
	i := slices.IndexFunc(s.alerts.forks, func(id logs.LogID) bool { return forkID(id) == alertID })
	if i < 0 {
		return logs.LogID{}, CodeNotFound
	}
	return s.alerts.forks[i], nil
}

func (s *session) logFork(ctx context.Context, alertID string) (LogForkView, error) {
	id, err := s.forkedLog(alertID)
	if err != nil {
		return LogForkView{}, err
	}
	delete(s.logForks, id)
	f, err := s.eng.LogForkOf(ctx, id)
	if err != nil {
		return LogForkView{}, noFork(err)
	}
	s.logForks[id] = f
	v := LogForkView{Kind: string(id.Kind), Name: s.logName(id), OwnHead: refLabel(f.OwnHead.Seq, f.OwnHead.Hash), ServedHead: refLabel(f.ServedHead.Seq, f.ServedHead.Hash), Own: []LogChange{}, Lost: s.dropped(f), Carried: s.carried(f.Carry),
		Readmitted: s.forkHeads(f.Readmitted), Forged: []LogChange{}, Suspect: s.forkHeads(f.StaleHeads), Incomplete: f.HeadsErr != nil,
		Resolvable: f.Resolvable && s.writable() == nil, Threshold: f.Quorum}
	if f.Resolution != nil {
		v.Resolved, v.ResolvedBy = true, s.entrySigners(f.Resolution)
	}
	for _, en := range f.Abandoned {
		v.Own = append(v.Own, s.logChange(id.Kind, en))
	}
	if f.Served != nil {
		v.Served = ptr(s.logChange(id.Kind, f.Served))
	}
	for _, r := range f.Stale {
		v.Forged = append(v.Forged, LogChange{Seq: r.Seq, Signers: s.personName(s.d.Log().Account())})
	}
	return v, nil
}

func (s *session) logChange(kind logs.Kind, en *logs.Entry) LogChange {
	return LogChange{Seq: en.Seq, Type: en.Type, Subject: s.concerned(kind, en), Signers: s.entrySigners(en), At: unixISO(en.Time)}
}

// concerned names whose access an entry of a validated log changes.
func (s *session) concerned(kind logs.Kind, en *logs.Entry) string {
	switch en.Type {
	case logs.TypeGrant:
		p := logs.CheckedBody[logs.GrantBody](en.Body).Principal
		if p.Account == nil {
			return shortID(*p.Machine)
		}
		return s.personName(p.Account.Account)
	case logs.TypeRevoke:
		return s.personName(logs.CheckedBody[logs.RevokeBody](en.Body).Principal)
	case logs.TypeSetRole:
		if kind == logs.KindVault {
			return s.personName(logs.CheckedBody[logs.VaultSetRoleBody](en.Body).Principal)
		}
		return s.personName(logs.CheckedBody[logs.OrgSetRoleBody](en.Body).Member)
	case logs.TypeAddMember:
		return s.personName(logs.CheckedBody[logs.AddMemberBody](en.Body).Member.Account)
	case logs.TypeRemoveMember:
		return s.personName(logs.CheckedBody[logs.RemoveMemberBody](en.Body).Member)
	}
	return ""
}

func (s *session) entrySigners(en *logs.Entry) string {
	ids := make([]logs.ID, 0, len(en.Signers))
	for _, sig := range en.Signers {
		ids = append(ids, sig.Account)
	}
	return s.personNames(ids)
}

func (s *session) forkHeads(hs []sync.ForkHead) []WaitingChange {
	out := []WaitingChange{}
	for _, h := range hs {
		out = append(out, WaitingChange{Seq: h.Seq, Account: s.personName(h.Account)})
	}
	return out
}

// dropped lists what the server's version does not have of this device's.
func (s *session) dropped(f sync.LogFork) []ForkFact {
	out := []ForkFact{}
	add := func(kind, detail string, ids []logs.ID) {
		for _, id := range ids {
			out = append(out, ForkFact{Kind: kind, Name: s.personName(id), Detail: detail})
		}
	}
	add("role", "", f.Reduced)
	add("emergency", "", f.Ended)
	add("only-own", "", f.OnlyOwn)
	for _, g := range f.Groups {
		add("group", s.groupName(g.Group), g.Members)
		add("manager", s.groupName(g.Group), g.Managers)
	}
	if f.Threshold > 0 {
		out = append(out, ForkFact{Kind: "threshold", Detail: number(f.Threshold)})
	}
	for _, key := range f.Policy {
		out = append(out, ForkFact{Kind: "policy", Detail: key})
	}
	for _, en := range f.Underquorum {
		out = append(out, ForkFact{Kind: "underquorum", Name: s.entrySigners(en), Detail: en.Type})
	}
	return out
}

func number(n uint64) string { return strconv.FormatUint(n, 10) }

// carried lists what a resolution by this device takes over into the server's version (FR-7).
func (s *session) carried(c logs.CarryOver) []ForkFact {
	out := []ForkFact{}
	for _, r := range c.Roles {
		out = append(out, ForkFact{Kind: "role", Name: s.personName(r.Account), Detail: r.Role})
	}
	for _, id := range c.Ended {
		out = append(out, ForkFact{Kind: "emergency", Name: s.personName(id)})
	}
	for _, g := range c.Groups {
		out = append(out, ForkFact{Kind: "group", Name: s.personNames(g.Members), Detail: s.groupName(g.Group)},
			ForkFact{Kind: "manager", Name: s.personNames(g.Managers), Detail: s.groupName(g.Group)})
	}
	if c.Threshold > 0 {
		out = append(out, ForkFact{Kind: "threshold", Detail: number(c.Threshold)})
	}
	for _, p := range c.Settings {
		if p.Changed() {
			out = append(out, ForkFact{Kind: "policy", Name: p.New.Text, Detail: p.Key})
		}
	}
	return out
}

// settleLogFork runs fn with the fork shown last: the question of the engine is answered with yes for exactly that one.
func (s *session) settleLogFork(alertID string, fn func(shown sync.LogFork) error) error {
	id, _ := s.forkedLog(alertID)
	shown, ok := s.logForks[id] // nothing was shown of a log that does not fork
	if !ok {
		return CodeNotFound
	}
	err := fn(shown)
	if errors.Is(err, sync.ErrDeclined) || errors.Is(err, sync.ErrConflict) {
		return CodeChanged
	}
	return noFork(err)
}

func (s *session) acceptLogFork(ctx context.Context, alertID string) error {
	return s.settleLogFork(alertID, func(shown sync.LogFork) error {
		return s.eng.AcceptLogResolution(ctx, shown.Log, shown.Same)
	})
}

func (s *session) resolveLogFork(ctx context.Context, alertID string) (ApprovalResult, error) {
	var q sync.QuorumOutcome
	err := s.settleLogFork(alertID, func(shown sync.LogFork) error {
		err := s.asking(ctx, func() (err error) {
			q, err = s.eng.ResolveLogFork(ctx, s.d, shown.Log, shown.Same)
			return err
		})
		if shown.Carry.Policy != nil && q.Appended {
			s.followPolicy(ctx, shown.Log.ID)
		}
		return err
	})
	return ApprovalResult{Appended: q.Appended, Approvals: q.Approvals, Threshold: q.Threshold}, err
}

// GetLogFork compares both versions of the vault or org of a notification "log-fork". "not-found" if they do not part any more,
// "no-copy" if this device cannot compare them: the admins create a new vault or org then.
func (b *Bindings) GetLogFork(alertID string) (LogForkView, error) {
	return on(b, func(ctx context.Context, s *session) (LogForkView, error) { return s.logFork(ctx, alertID) })
}

// AcceptLogFork follows the server's version that GetLogFork showed, if an admin resolved the fork, and syncs. "changed" if the
// server shows something else by now.
func (b *Bindings) AcceptLogFork(alertID string) error {
	return b.settle(func(ctx context.Context) error {
		err := b.app.s.acceptLogFork(ctx, alertID)
		b.app.syncLocked(ctx)
		return err
	})
}

// ResolveLogFork keeps the server's version that GetLogFork showed, takes over the restrictions of this device's and syncs. An org
// with a threshold above 1 gets a proposal instead: this device follows with AcceptLogFork once it is approved and other admins
// took this device's restrictions over (03 FR-8).
func (b *Bindings) ResolveLogFork(alertID string) (ApprovalResult, error) {
	return changing(b, func(ctx context.Context, s *session) (ApprovalResult, error) { return s.resolveLogFork(ctx, alertID) })
}
