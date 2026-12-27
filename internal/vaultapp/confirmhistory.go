package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// The confirmation of a recovered device without another device (05 CF-5, the CLI's `symbolon confirm --history`): the user
// recognises everything that ever had access to the account, as the server presents it.

// AccountHistory is what the user has to recognise.
type AccountHistory struct {
	// Head names the state of the account log shown; ConfirmByHistory confirms exactly it.
	Head string `json:"head"`
	// Own is the verdict of the transparency log on it (05 CF-7): "exact", "unwitnessed" (logged, but not covered by fresh
	// co-signatures of the witnesses), or "contradicted" and "unknown" (not checked), which block the confirmation.
	Own         string          `json:"own"`
	Authorities []PastAuthority `json:"authorities"`
}

// PastAuthority is a device, passkey or recovery code that has or had access.
type PastAuthority struct {
	Name string `json:"name"`
	// Kind is "device", "passkey", "recovery" or "emergency".
	Kind string `json:"kind"`
	// Count is the number of recovery codes of one set, else 1.
	Count   int     `json:"count"`
	AddedAt *string `json:"addedAt"`
	// AddedBy names the authority that added it, "" for the first one.
	AddedBy   string  `json:"addedBy"`
	RemovedAt *string `json:"removedAt"`
	Current   bool    `json:"current"`
}

// unconfirmed is nil for a device that may confirm itself now.
func (s *session) unconfirmed() error {
	if s.local != nil {
		return devicelayer.ErrOffline
	}
	if s.d.Status() == account.StatusConfirmed {
		return CodeInvalid
	}
	return nil
}

// accountHistory scans the transparency log and lists the authorities; the unused codes of one set are one entry.
func (s *session) accountHistory(ctx context.Context) (AccountHistory, error) {
	if err := s.unconfirmed(); err != nil {
		return AccountHistory{}, err
	}
	s.scanTransparency(ctx)
	l := s.d.Log()
	at := func(seq uint64) *string {
		e, _ := l.Entry(seq)
		return unixISO(e.Time)
	}
	out := AccountHistory{Head: headName(l), Own: s.historyVerdict(), Authorities: []PastAuthority{}}
	names := map[logs.ID]string{}
	var last *logs.Authority // the newest code of the last entry
	for _, a := range l.Authorities() {
		names[a.ID] = s.authorityName(a)
		if n := len(out.Authorities) - 1; n >= 0 && sameSheet(last, a, out.Authorities[n].Count) {
			out.Authorities[n].Count++
			last = a
			continue
		}
		last = a
		p := PastAuthority{Name: names[a.ID], Kind: string(a.Kind), Count: 1, AddedAt: at(a.Added),
			Current: a.ID == s.d.Authority()}
		if a.AddedBy != a.ID {
			p.AddedBy = names[a.AddedBy]
		}
		if a.Removed {
			p.RemovedAt = at(a.RemovedAt)
		}
		out.Authorities = append(out.Authorities, p)
	}
	return out, nil
}

// sameSheet reports whether the unused code b was written right after the code a, by the same authority, for the same set, which
// has n codes so far. The log does not check who adds a code to a set, so any other one is shown on its own.
func sameSheet(a, b *logs.Authority, n int) bool {
	return n < account.RecoverySetSize && a.Set != nil && b.Set != nil && *a.Set == *b.Set && !a.Removed && !b.Removed &&
		a.AddedBy == b.AddedBy && a.Added+1 == b.Added
}

// historyVerdict is ownVerdict of a scan that reached the tree: without one nothing is known.
func (s *session) historyVerdict() string {
	if err := s.alerts.tlogErr; err != nil && !errors.Is(err, sync.ErrTransparency) {
		return "unknown"
	}
	return s.ownVerdict()
}

// headName is the hash of the log's newest entry.
func headName(l *logs.AccountLog) string {
	h := l.Head().Hash
	return hex.EncodeToString(h[:])
}

// confirmByHistory confirms this device for the state the user recognised and completes the recovery.
func (s *session) confirmByHistory(ctx context.Context, head, own string) error {
	if err := s.unconfirmed(); err != nil {
		return err
	}
	s.scanTransparency(ctx)
	now := s.historyVerdict()
	switch {
	case now == "unknown":
		return s.alerts.tlogErr
	case now == "contradicted":
		return CodeIntegrity
	case now != own || headName(s.d.Log()) != head:
		return CodeChanged // another state than the one shown
	}
	s.stopConfirmation()
	invariant(s.d.ConfirmByHistory(s.d.Log().Head()))
	if err := s.eng.SetStatus(sync.StatusConfirmed); err != nil {
		return err
	}
	if err := s.save(); err != nil {
		return err
	}
	s.app.syncLocked(ctx) // syncs as a confirmed device and completes the recovery; its failure shows in the sync status
	return nil
}

// GetAccountHistory lists what the user has to recognise to confirm this device without another one; "invalid" on a
// confirmed device.
func (b *Bindings) GetAccountHistory() (AccountHistory, error) {
	return on(b, func(ctx context.Context, s *session) (AccountHistory, error) { return s.accountHistory(ctx) })
}

// ConfirmByHistory confirms this device after the user recognised the history with this head and verdict.
func (b *Bindings) ConfirmByHistory(head, own string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.confirmByHistory(ctx, head, own)
	})
	return err
}
