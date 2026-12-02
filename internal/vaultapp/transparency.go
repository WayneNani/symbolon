package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Transparency log in the app (spec/20 §5, OI-203), as `symbolon transparency`: the engine keeps the view, scans the
// tree on a sync when the scan is due (TL-3b) and whenever the user opens the status, compares it with the own and
// the pinned logs and the witnesses' co-signatures and gates key material on it (TL-8). The app shows the status,
// configures the witnesses (TL-5) and acknowledges an alarm only on the user's explicit decision after showing the
// evidence (TL-7, the alert "transparency-alarm" with decision "accept"). A local session (07 CS-18) shows the
// persisted view and scans nothing.

// TransparencyView is getTransparency.
type TransparencyView struct {
	// On is false in a local session: the view is the persisted one and is not scanned.
	On bool `json:"on"`
	// Size is the view's tree size; Witnessed the size covered by Threshold co-signatures (TL-5).
	Size      uint64        `json:"size"`
	Witnessed uint64        `json:"witnessed"`
	Threshold int           `json:"threshold"`
	Witnesses []WitnessView `json:"witnesses"`
	// Alarm is the alarm that stands (TL-7), null without one.
	Alarm     *TransparencyAlarm `json:"alarm"`
	Conflicts []ConflictView     `json:"conflicts"`
	// OwnStale: this account's newest entry is not witnessed for 24 hours (TL-9).
	OwnStale bool `json:"ownStale"`
	// Own is the verdict on the own account log (TL-4, TL-10): "exact" (logged exactly, witnessed where witnesses are
	// configured), "unwitnessed" (logged, not yet covered by fresh co-signatures), "contradicted" (the tree does not
	// hold it exactly) or "unknown" (no scan in this session).
	Own string `json:"own"`
	// Problem is the code of the last scan's failure other than an alarm, null after a clean scan.
	Problem *string `json:"problem"`
}

// WitnessView is a configured witness and its newest verified co-signature.
type WitnessView struct {
	Kid  string  `json:"kid"`
	Size uint64  `json:"size"`
	At   *string `json:"at"`
	// Stale: no co-signature for 24 hours (TL-9).
	Stale bool `json:"stale"`
}

// TransparencyAlarm is the evidence of an alarm.
type TransparencyAlarm struct {
	// Kind is "rollback", "split", "conflict", "unlogged" or "mismatch".
	Kind string  `json:"kind"`
	At   *string `json:"at"`
	// Size is the view's size, Other the other size involved.
	Size  uint64 `json:"size"`
	Other uint64 `json:"other"`
	// Account names the account it concerns, "" for an alarm about the tree.
	Account string `json:"account"`
}

// ConflictView is a conflict kept as evidence (TL-3a).
type ConflictView struct {
	Index        uint64 `json:"index"`
	Seq          uint64 `json:"seq"`
	Account      string `json:"account"`
	Acknowledged bool   `json:"acknowledged"`
}

// scanTransparency syncs the tree (TL-3); a failure is kept for the view, an alarm is in the state (TL-7).
func (s *session) scanTransparency(ctx context.Context) {
	_, err := s.eng.SyncTransparency(ctx)
	s.alerts.tlogErr = err
	s.alerts.scanned = true
}

// transparency scans (online) and describes the view.
func (s *session) transparency(ctx context.Context) TransparencyView {
	if s.local == nil {
		s.scanTransparency(ctx)
	}
	st := s.eng.Transparency()
	v := TransparencyView{On: st.On, Size: st.Size, Witnessed: st.Witnessed, Threshold: st.Threshold,
		Witnesses: []WitnessView{}, Conflicts: []ConflictView{}, OwnStale: st.OwnStale, Own: s.ownVerdict()}
	for _, w := range st.Witnesses {
		v.Witnesses = append(v.Witnesses, WitnessView{Kid: w.Kid.String(), Size: w.Size, At: unixISO(w.Time),
			Stale: w.Stale})
	}
	if a := st.Alarm; a != nil {
		v.Alarm = &TransparencyAlarm{Kind: a.Kind, At: unixISO(a.At), Size: a.Size, Other: a.Other,
			Account: s.tagName(a.Tag)}
	}
	for _, c := range st.Conflicts {
		v.Conflicts = append(v.Conflicts, ConflictView{Index: c.Index, Seq: c.Seq, Account: s.tagName(&c.Tag),
			Acknowledged: c.Acknowledged})
	}
	if err := s.alerts.tlogErr; err != nil {
		if !errors.Is(err, sync.ErrTransparency) {
			v.Problem = ptr(string(codeOf(err)))
		}
	}
	return v
}

// ownVerdict is the verdict on the own account log after a scan of this session (TL-10).
func (s *session) ownVerdict() string {
	if !s.alerts.scanned {
		return "unknown"
	}
	err := s.eng.CheckOwn()
	if err == nil {
		return "exact"
	}
	if errors.Is(err, sync.ErrUnwitnessed) {
		return "unwitnessed"
	}
	return "contradicted"
}

// acceptTransparency acknowledges the alarm and the conflicts after the user's decision (TL-7): the view is dropped
// and the tree scanned again; an alarm the new scan finds stays and fails the call.
func (s *session) acceptTransparency(ctx context.Context) error {
	if s.local != nil {
		return devicelayer.ErrOffline
	}
	err := s.eng.AcceptTransparency(ctx)
	s.alerts.tlogErr, s.alerts.scanned = err, true
	return err
}

// setWitnesses configures the witnesses this device requires (TL-5): kids of 64 hex digits, a threshold between 1
// and their number (none and 0 switch witnesses off).
func (s *session) setWitnesses(kids []string, threshold int) error {
	if s.local != nil {
		return devicelayer.ErrOffline
	}
	if threshold < 0 {
		return CodeInvalid
	}
	list := make([]crypto.Kid, 0, len(kids))
	for _, k := range kids {
		b, err := hex.DecodeString(k)
		if err != nil {
			return CodeInvalid
		}
		if len(b) != crypto.KidSize {
			return CodeInvalid
		}
		list = append(list, crypto.Kid(b))
	}
	if s.eng.SetWitnesses(list, uint64(threshold)) != nil {
		return CodeInvalid // more than 8, a kid twice or a threshold out of range (sync.ErrInvalid)
	}
	return nil
}

// GetTransparency scans the transparency log and returns its status (spec/20 §5, TL-3b: the status always scans).
func (b *Bindings) GetTransparency() (TransparencyView, error) {
	return on(b, func(ctx context.Context, s *session) (TransparencyView, error) { return s.transparency(ctx), nil })
}

// SetWitnesses sets the witnesses this device requires (TL-5); "invalid" for a kid that is not 64 hex digits, more
// than 8, a kid twice or a threshold out of range.
func (b *Bindings) SetWitnesses(kids []string, threshold int) error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.setWitnesses(kids, threshold)
	})
	return err
}
