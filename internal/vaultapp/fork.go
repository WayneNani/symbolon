package vaultapp

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// What the user does when the server shows something else than this device knows (03 FR-4, FR-5, 05 §5, 28 W-B), as
// `symbolon fork` and `symbolon reupload`: the server's account log parted from this device's version, or the server ends
// before it. The app stays readable meanwhile (offline.go). The operations open the device a second time, online on the copy of
// its own version (App.open with own); what they changed takes effect in a new session on the server's version, which passes
// every check of an unlock. The app never goes over to the server's version by itself.

const (
	// alertAccountFork: the server shows another version of the own account log (GetAccountFork).
	alertAccountFork = "account-fork"
	// alertServerBehind: the server lacks what this device validated there before (Reupload).
	alertServerBehind = "server-behind"
)

// AccountForkView are the two versions of the account log from where they part.
type AccountForkView struct {
	// Since is when the last common change was made.
	Since *string `json:"since"`
	// Own are the changes of this device's version, which go if it follows the server's.
	Own    []ForkChange `json:"own"`
	Served []ForkChange `json:"served"`
	// Resolved: another device resolved it with a recovery code (AcceptAccountFork).
	Resolved bool `json:"resolved"`
	// Resolvable: this device may do that (ResolveAccountFork). Signers signed changes of this device's version and count in the
	// server's: the resolution can remove them. Names carry the start of the id: two devices can have the same name.
	Resolvable bool         `json:"resolvable"`
	Signers    []ForkSigner `json:"signers"`
}

// ForkChange is a change of one version with the names of who signed it.
type ForkChange struct {
	AccountChange
	Signers string  `json:"signers"`
	At      *string `json:"at"`
}

// ForkSigner is a device or another authority of the account.
type ForkSigner struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// ReuploadResult is the outcome of Reupload.
type ReuploadResult struct {
	Uploaded int `json:"uploaded"`
	// Failed are the logs that the server did not take.
	Failed []ReuploadFailure `json:"failed"`
	// Problem is the error code of the sync after it, null if this device syncs again.
	Problem *string `json:"problem"`
}

// ReuploadFailure names a log: kind "account", "vault" or "org" with its name, and the error code.
type ReuploadFailure struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Code string `json:"code"`
}

// faultAlerts say that the server shows something else than this device knows.
func (s *session) faultAlerts() []SecurityAlert {
	var out []SecurityAlert
	var personal personalFault
	fork := s.d.Forked() || errors.Is(s.local, sync.ErrFork) && !errors.As(s.local, &personal)
	if fork {
		out = append(out, SecurityAlert{ID: alertAccountFork, Kind: alertAccountFork, Severity: severityAlarm})
	}
	if s.alerts.behind || !fork && misses(s.local) {
		out = append(out, SecurityAlert{ID: alertServerBehind, Kind: alertServerBehind, Severity: severityAlarm})
	}
	return append(out, s.logForkAlerts()...)
}

// ownVersionLocked opens the device beside the open session on the copy of its own version; a.mu is held, the caller wipes it.
// Without a copy that reaches back far enough the versions cannot be compared.
func (a *App) ownVersionLocked(ctx context.Context) (*session, error) {
	s, err := a.open(ctx, a.s.rec, a.s.ps, true)
	if misses(err) {
		return nil, sync.ErrNoCopy
	}
	return s, err
}

func (a *App) accountFork(ctx context.Context) (AccountForkView, error) {
	a.s.fork = nil
	s, err := a.ownVersionLocked(ctx)
	if err != nil {
		return AccountForkView{}, err
	}
	defer s.wipe()
	f, resolved, err := s.layer().AccountFork(ctx)
	if errors.Is(err, sync.ErrInvalid) {
		a.syncLocked(ctx) // the notifications say what the server shows now
	}
	if err != nil {
		return AccountForkView{}, noFork(err)
	}
	served, _ := logs.ReplayAccount(s.d.Log().Account(), f.Keep) // validated by AccountFork
	common, _ := served.Entry(f.Seq - 1)                         // both versions hold the genesis entry
	v := AccountForkView{Since: unixISO(common.Time), Own: s.forkChanges(s.d.Log(), f.Seq), Served: s.forkChanges(served, f.Seq),
		Resolved: resolved, Signers: []ForkSigner{}}
	if !resolved && s.d.Status() == account.StatusConfirmed {
		r, err := s.eng.PrepareResolution(ctx, s.d, nil)
		if err != nil {
			return AccountForkView{}, noFork(err)
		}
		if !f.Same(r.Fork) {
			return AccountForkView{}, CodeChanged
		}
		v.Resolvable = true
		for _, id := range r.Remove {
			au, _ := served.Authority(id)
			v.Signers = append(v.Signers, ForkSigner{ID: id.String(), Name: s.forkName(served)(au), Kind: string(au.Kind)})
		}
	}
	a.s.fork = &f
	return v, nil
}

func (s *session) forkChanges(l *logs.AccountLog, from uint64) []ForkChange {
	out, name := []ForkChange{}, s.forkName(l)
	for _, c := range logChanges(l, from) {
		v := ForkChange{AccountChange: AccountChange{Seq: c.seq, Type: c.typ}, Signers: signerNames(l, c.signers, name), At: unixISO(c.at)}
		if a, ok := subject(l, c); ok {
			v.Subject, v.Kind = name(a), string(a.Kind)
		}
		out = append(out, v)
	}
	return out
}

// forkName names the authorities of a version l of the account log with the start of their id.
func (s *session) forkName(l *logs.AccountLog) func(*logs.Authority) string {
	return func(a *logs.Authority) string { return fmt.Sprintf("%s (%s)", s.nameIn(l, a), shortID(a.ID)) }
}

// noFork is the error of a fork operation when there is none any more: the view is out of date.
func noFork(err error) error {
	if errors.Is(err, sync.ErrInvalid) {
		return CodeNotFound
	}
	return err
}

// acceptAccountFork goes over to the server's version if it still is the one shown.
func (a *App) acceptAccountFork(ctx context.Context) error {
	return a.settleFork(ctx, func(s *session, shown sync.Fork) error {
		return s.layer().AcceptFork(ctx, shown.Same)
	})
}

// resolveAccountFork cleans up the server's version with a recovery code and goes over to it.
func (a *App) resolveAccountFork(ctx context.Context, code string, remove []string) error {
	return a.settleFork(ctx, func(s *session, shown sync.Fork) error {
		if s.d.Status() != account.StatusConfirmed {
			return logs.ErrUnconfirmed
		}
		r, err := s.eng.PrepareResolution(ctx, s.d, nil)
		if err != nil {
			return err
		}
		if !shown.Same(r.Fork) {
			return sync.ErrDeclined
		}
		var ids []logs.ID
		for _, x := range remove {
			id, _ := parseID(x)
			if !slices.Contains(r.Remove, id) {
				return CodeInvalid
			}
			ids = append(ids, id)
		}
		_, err = s.layer().ResolveFork(ctx, r, code, ids)
		s.reanchor = err == nil
		return err
	})
}

// settleFork runs fn on this device's version with the fork that accountFork showed last, and then opens the server's version. The
// fork stays the one shown when fn fails: the user can correct a recovery code, and fn accepts no other fork. When fn succeeds, the
// fork is settled at the server: if the server's version does not open after it, the status says why, and every sync tries again.
func (a *App) settleFork(ctx context.Context, fn func(s *session, shown sync.Fork) error) error {
	shown := a.s.fork
	if shown == nil {
		return CodeNotFound
	}
	s, err := a.ownVersionLocked(ctx)
	if err != nil {
		return err
	}
	err = fn(s, *shown)
	defer s.wipe()
	if errors.Is(err, sync.ErrDeclined) {
		return CodeChanged
	}
	if err != nil {
		return noFork(err)
	}
	a.s.reanchor, a.s.local = s.reanchor, nil
	a.reconnectLocked(ctx)
	return nil
}

// reupload uploads what the server lost, after the user said that the operator restored a backup (28 RU-1…RU-6), and syncs.
func (a *App) reupload(ctx context.Context) (ReuploadResult, error) {
	s, err := a.ownVersionLocked(ctx)
	if err != nil {
		return ReuploadResult{}, err
	}
	res, err := s.eng.Reupload(ctx)
	s.wipe()
	if err == nil && unreachable(res[0].Err) {
		err = res[0].Err
	}
	if err != nil {
		return ReuploadResult{}, err
	}
	out := ReuploadResult{Failed: []ReuploadFailure{}}
	for _, r := range res {
		out.Uploaded += r.Uploaded
		if r.Err != nil {
			out.Failed = append(out.Failed, ReuploadFailure{Kind: string(r.Log.Kind), Name: a.s.logName(r.Log), Code: string(codeOf(r.Err))})
		}
	}
	a.reconnectLocked(ctx)
	if err := a.status.problem; err != nil {
		out.Problem = ptr(string(codeOf(err)))
	} else if len(a.s.faultAlerts()) > 0 { // a vault still lacks something
		out.Problem = ptr(string(CodeIntegrity))
	}
	return out, nil
}

// logName names a log of the account for the user, "" for the account log.
func (s *session) logName(id logs.LogID) string { return text.Display(s.rawLogName(id)) }

func (s *session) rawLogName(id logs.LogID) string {
	switch id.Kind {
	case logs.KindVault:
		if id.ID == s.personal() {
			return "Persönlich"
		}
		if name := s.anchorName(id.ID); name != nil {
			return *name
		}
	case logs.KindOrg:
		if i := slices.IndexFunc(s.anchorOrgs(), func(o devicelayer.Org) bool { return o.ID == id.ID }); i >= 0 {
			return s.anchorOrgs()[i].Name
		}
	default:
		return ""
	}
	return shortID(id.ID)
}

// GetAccountFork compares the server's version of the account log with this device's. "not-found" if they do not part any
// more, "no-copy" if this device cannot compare them.
func (b *Bindings) GetAccountFork() (AccountForkView, error) {
	return on(b, func(ctx context.Context, _ *session) (AccountForkView, error) { return b.app.accountFork(ctx) })
}

// AcceptAccountFork follows the server's version that GetAccountFork showed, if another device resolved the fork. Who was removed
// in this device's version stays distrusted here. "changed" if the server shows something else by now.
func (b *Bindings) AcceptAccountFork() error {
	return b.settle(func(ctx context.Context) error { return b.app.acceptAccountFork(ctx) })
}

// ResolveAccountFork keeps the server's version that GetAccountFork showed and resolves the fork with a recovery code: it removes
// the signers with these ids and changes every key of the account. "invalid" for a wrong code.
func (b *Bindings) ResolveAccountFork(code string, remove []string) error {
	return b.settle(func(ctx context.Context) error { return b.app.resolveAccountFork(ctx, code, remove) })
}

func (b *Bindings) settle(fn func(ctx context.Context) error) error {
	_, err := on(b, func(ctx context.Context, _ *session) (struct{}, error) { return struct{}{}, fn(ctx) })
	return err
}

// Reupload uploads the changes again that the server lost with an older backup, and syncs.
func (b *Bindings) Reupload() (ReuploadResult, error) {
	return on(b, func(ctx context.Context, _ *session) (ReuploadResult, error) { return b.app.reupload(ctx) })
}
