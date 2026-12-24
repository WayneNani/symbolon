package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/autotype"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/sync"
)

// Auto-Type (spec/25, AP 4.3): the app types an item's values into the previously focused window of another
// program. The switch and the sequences are device-local, sealed under K_state in the file "autotype" (07 CS-17,
// TY-1…TY-3); the sequence grammar, the value checks and the run are in core/autotype; the desktop module supplies
// the RemoteDesktop portal and the app window (AutoTyper). Values never cross the bindings.

const (
	fileAutoType        = "autotype"
	autoTypeVersion     = 1
	autoTypeMaxEntries  = 4096
	autoTypeMaxBytes    = 1 << 20
	autoTypeCountdown   = 3 * time.Second  // TY-13
	autoTypeConsentWait = 2 * time.Minute  // TY-10
	autoTypeSessionIdle = 10 * time.Minute // TY-11
)

// AutoTyper is the desktop's side of Auto-Type: the XDG RemoteDesktop portal (TY-10, TY-11, TY-20, TY-21) and the
// app's own window (TY-13, TY-14). Its Key and Focused are the keyboard and window of core/autotype.
type AutoTyper interface {
	// Unavailable returns "" when this session offers typing, else the reason ("x11", "not-wayland", "no-portal") (TY-20).
	Unavailable() string
	// Open makes sure a portal session with keyboard access is open, asking the user in the portal's dialog if
	// there is none (TY-10); a refusal is autotype.ErrDenied.
	Open(ctx context.Context) error
	// Key presses or releases one keysym; autotype.ErrClosed when the portal session is gone.
	Key(ctx context.Context, keysym uint32, pressed bool) error
	// Close ends the portal session, if one is open (TY-11). It does not block on the user.
	Close()
	// Hide minimises the app's window (TY-13).
	Hide()
	// Focused reports whether the app's window has the keyboard focus (TY-14).
	Focused() bool
}

// AutoTypeStatus is the device's Auto-Type state (AutoTypeStatus in ui/src/backend/autotype-types.ts).
type AutoTypeStatus struct {
	Enabled bool `json:"enabled"`
	// Available is false when the platform offers no typing; Reason says why ("unsupported", "x11", "not-wayland", "no-portal").
	Available        bool   `json:"available"`
	Reason           string `json:"reason"`
	DefaultSequence  string `json:"defaultSequence"`
	CountdownSeconds int    `json:"countdownSeconds"`
}

// ItemAutoType is an item's sequence on this device; Custom is false for the default (TY-2).
type ItemAutoType struct {
	Sequence string `json:"sequence"`
	Custom   bool   `json:"custom"`
}

// AutoTypeResult is the outcome of a run that started (TY-16): Outcome "typed" or "aborted" with the Reason
// ("focus", "cancelled", "locked", "keyboard", "closed") and the number of tokens completed. It never carries a value.
type AutoTypeResult struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
	Tokens  int    `json:"tokens"`
}

// Outcomes of a run.
const (
	autoTyped   = "typed"
	autoAborted = "aborted"
)

// autoTypeState is the opened file: the switch and the custom sequences.
type autoTypeState struct {
	enabled bool
	seqs    map[key]string
}

type autoTypeWire struct {
	V         uint64            `cbor:"v"`
	Enabled   bool              `cbor:"enabled"`
	Sequences []autoTypeSeqWire `cbor:"sequences"`
}

type autoTypeSeqWire struct {
	Vault [16]byte `cbor:"vault"`
	Item  [16]byte `cbor:"item"`
	Seq   string   `cbor:"seq"`
}

// typingHost is the app's Auto-Type run state, guarded by a.mu.
type typingHost struct {
	running bool
	cancel  context.CancelCauseFunc
	idle    Timer
	gen     uint64
}

func (s *session) autoTypeAD() []byte {
	ad, _ := cbor.Marshal(struct {
		Holder  [16]byte `cbor:"holder"`
		File    string   `cbor:"file"`
		Counter uint64   `cbor:"counter"`
	}{s.rec.Authority, fileAutoType, 0})
	return ad
}

// loadAutoType reads the Auto-Type file (TY-3): missing is off without sequences; anything that does not open,
// decode or validate is sync.ErrState.
func (s *session) loadAutoType() error {
	s.autoType = autoTypeState{seqs: map[key]string{}}
	raw, err := s.app.files().Load(fileAutoType)
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(raw) > autoTypeMaxBytes {
		return sync.ErrState
	}
	pt, err := crypto.CAEADOpen(s.sk, "client-state", s.autoTypeAD(), raw)
	if err != nil {
		return sync.ErrState
	}
	st, err := decodeAutoType(pt)
	if err != nil {
		return sync.ErrState
	}
	s.autoType = st
	return nil
}

// decodeAutoType decodes and checks the file's content: version 1, at most 4096 entries, sorted and unique by vault
// and item, every sequence valid (TY-3, TY-4).
func decodeAutoType(pt []byte) (autoTypeState, error) {
	var w autoTypeWire
	if err := cbor.Unmarshal(pt, &w); err != nil {
		return autoTypeState{}, err
	}
	if w.V != autoTypeVersion {
		return autoTypeState{}, sync.ErrState
	}
	if len(w.Sequences) > autoTypeMaxEntries {
		return autoTypeState{}, sync.ErrState
	}
	st := autoTypeState{enabled: w.Enabled, seqs: map[key]string{}}
	var last []byte
	for _, e := range w.Sequences {
		k := slices.Concat(e.Vault[:], e.Item[:])
		if bytes.Compare(k, last) <= 0 {
			return autoTypeState{}, sync.ErrState
		}
		last = k
		if _, err := autotype.Parse(e.Seq); err != nil {
			return autoTypeState{}, sync.ErrState
		}
		st.seqs[key{vault: e.Vault, item: e.Item}] = e.Seq
	}
	return st, nil
}

// saveAutoType writes the file with the switch and the sequences of items the device still has (TY-2).
func (s *session) saveAutoType(st autoTypeState) error {
	w := autoTypeWire{V: autoTypeVersion, Enabled: st.enabled, Sequences: []autoTypeSeqWire{}}
	for k, q := range st.seqs {
		if _, ok := s.entries[k]; ok {
			w.Sequences = append(w.Sequences, autoTypeSeqWire{Vault: k.vault, Item: k.item, Seq: q})
		}
	}
	if len(w.Sequences) > autoTypeMaxEntries {
		return CodeInvalid
	}
	slices.SortFunc(w.Sequences, func(a, b autoTypeSeqWire) int {
		return bytes.Compare(slices.Concat(a.Vault[:], a.Item[:]), slices.Concat(b.Vault[:], b.Item[:]))
	})
	b, _ := cbor.Marshal(w)
	ct, _ := crypto.CAEADSeal(s.sk, "client-state", s.autoTypeAD(), b)
	if err := s.app.files().Save(fileAutoType, ct); err != nil {
		return err
	}
	kept := map[key]string{}
	for _, e := range w.Sequences {
		kept[key{vault: e.Vault, item: e.Item}] = e.Seq
	}
	s.autoType = autoTypeState{enabled: st.enabled, seqs: kept}
	return nil
}

// autoTypeStatus is GetAutoType.
func (s *session) autoTypeStatus(reason string) AutoTypeStatus {
	st := AutoTypeStatus{Enabled: s.autoType.enabled, DefaultSequence: autotype.Default,
		CountdownSeconds: int(autoTypeCountdown / time.Second)}
	st.Reason = reason
	st.Available = st.Reason == ""
	return st
}

// autoTypeUnavailable is "" when the platform offers typing, else the reason. The first call may ask the desktop over
// D-Bus: it runs without a.mu.
func (a *App) autoTypeUnavailable() string {
	if a.cfg.AutoType == nil {
		return "unsupported"
	}
	return a.cfg.AutoType.Unavailable()
}

// setAutoTypeEnabled is SetAutoTypeEnabled (TY-1): switching off stops a run and ends the portal session.
func (s *session) setAutoTypeEnabled(on bool) error {
	if s.app.cfg.AutoType == nil {
		return CodeUnavailable
	}
	if err := s.saveAutoType(autoTypeState{enabled: on, seqs: s.autoType.seqs}); err != nil {
		return err
	}
	if !on {
		s.app.stopAutoTypeLocked(autotype.ReasonCancelled)
	}
	return nil
}

// itemAutoType is GetItemAutoType.
func (s *session) itemAutoType(itemID string) (ItemAutoType, error) {
	e, err := s.item(itemID)
	if err != nil {
		return ItemAutoType{}, err
	}
	q, ok := s.autoType.seqs[e.key]
	if !ok {
		return ItemAutoType{Sequence: autotype.Default}, nil
	}
	return ItemAutoType{Sequence: q, Custom: true}, nil
}

// setItemAutoType is SetItemAutoType (TY-2, TY-4): "" or the default removes the item's own sequence.
func (s *session) setItemAutoType(itemID, seq string) error {
	e, err := s.item(itemID)
	if err != nil {
		return err
	}
	if seq == "" {
		seq = autotype.Default
	}
	if _, err := autotype.Parse(seq); err != nil {
		return CodeInvalid
	}
	seqs := maps.Clone(s.autoType.seqs)
	delete(seqs, e.key)
	if seq != autotype.Default {
		seqs[e.key] = seq
	}
	return s.saveAutoType(autoTypeState{enabled: s.autoType.enabled, seqs: seqs})
}

// autoTypeSteps resolves an item's sequence with its values into the steps of a run (TY-5…TY-7, TY-12).
func (s *session) autoTypeSteps(itemID string) ([]autotype.Step, error) {
	e, err := s.releasableItem(itemID)
	if err != nil {
		return nil, err
	}
	text, ok := s.autoType.seqs[e.key]
	if !ok {
		text = autotype.Default
	}
	q, err := autotype.Parse(text)
	invariant(err) // the file and SetItemAutoType admit valid sequences only, and the default is valid
	values := map[autotype.Kind]string{
		autotype.Username: firstField(e.plain, items.KindUsername),
		autotype.Password: firstField(e.plain, items.KindPassword),
	}
	if q.Needs(autotype.TOTP) {
		c, err := s.totp(itemID, s.app.cfg.Clock.Now())
		if err != nil {
			return nil, err
		}
		values[autotype.TOTP] = c.Code
	}
	steps, err := autotype.Plan(q, values)
	if err != nil {
		return nil, err
	}
	s.touchRecent(e.key)
	return steps, nil
}

// beginAutoType checks the preconditions of a run (TY-9, TY-12) and marks it running; a.mu is held.
func (a *App) beginAutoType(s *session, itemID, unavailable string) (context.Context, error) {
	if !s.autoType.enabled {
		return nil, CodeUnavailable
	}
	if unavailable != "" {
		return nil, CodeUnavailable
	}
	if a.typing.running {
		return nil, CodeInvalid
	}
	steps, err := s.autoTypeSteps(itemID)
	if err != nil {
		return nil, err
	}
	clear(steps)
	if err := a.allowSecret(); err != nil {
		return nil, err
	}
	a.stopTypingIdle()
	ctx, cancel := context.WithCancelCause(context.Background())
	a.typing.running, a.typing.cancel = true, cancel
	return ctx, nil
}

// AutoType runs Auto-Type for one item (TY-8…TY-16): preconditions, the portal's consent if no session is open,
// the values again (a fresh TOTP code), hiding the window, the countdown and the run. A refusal is an error and
// types nothing; a run that started returns its outcome.
func (a *App) AutoType(itemID string) (AutoTypeResult, error) {
	reason := a.autoTypeUnavailable()
	ctx, err := with(a, func(s *session) (context.Context, error) { return a.beginAutoType(s, itemID, reason) })
	if err != nil {
		return AutoTypeResult{}, err
	}
	defer a.endAutoType()
	ty := a.cfg.AutoType
	octx, stop := context.WithTimeout(ctx, autoTypeConsentWait)
	err = ty.Open(octx)
	stop()
	if err != nil {
		return a.refused(ctx, err)
	}
	steps, err := with(a, func(s *session) ([]autotype.Step, error) { return s.autoTypeSteps(itemID) })
	if err != nil {
		return AutoTypeResult{}, err
	}
	defer clear(steps)
	ty.Hide()
	if err := a.cfg.Clock.Sleep(ctx, autoTypeCountdown); err != nil {
		return AutoTypeResult{Outcome: autoAborted, Reason: string(autotype.Cause(ctx, err))}, nil
	}
	r := autotype.Run(ctx, steps, ty, ty, a.cfg.Clock.Sleep)
	if r.Reason != "" {
		return AutoTypeResult{Outcome: autoAborted, Reason: string(r.Reason), Tokens: r.Tokens}, nil
	}
	return AutoTypeResult{Outcome: autoTyped, Tokens: r.Tokens}, nil
}

// refused maps a failed consent (TY-10): a lock or cancel during the dialog is an aborted run, a refusal or a
// missing answer is the error.
func (a *App) refused(ctx context.Context, err error) (AutoTypeResult, error) {
	if ctx.Err() != nil {
		return AutoTypeResult{Outcome: autoAborted, Reason: string(autotype.Cause(ctx, err))}, nil
	}
	a.cfg.AutoType.Close()
	if errors.Is(err, context.DeadlineExceeded) {
		return AutoTypeResult{}, CodeCancelled
	}
	return AutoTypeResult{}, err
}

// endAutoType marks the run finished and closes the portal session after TY-11's idle time.
func (a *App) endAutoType() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.typing.running = false
	a.typing.cancel(nil)
	a.typing.cancel = nil
	if a.s == nil {
		return // the lock closed the session
	}
	a.typing.gen++
	gen := a.typing.gen
	a.typing.idle = a.cfg.Clock.AfterFunc(autoTypeSessionIdle, func() { a.closeTypingIdle(gen) })
}

// closeTypingIdle ends the portal session when no run started since the timer was set.
func (a *App) closeTypingIdle(gen uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.typing.gen != gen {
		return // a run started since
	}
	a.cfg.AutoType.Close()
}

func (a *App) stopTypingIdle() {
	a.typing.gen++
	if a.typing.idle != nil {
		a.typing.idle.Stop()
		a.typing.idle = nil
	}
}

// stopAutoTypeLocked stops a run with reason r and ends the portal session (TY-11, TY-15); a.mu is held.
func (a *App) stopAutoTypeLocked(r autotype.Reason) {
	if a.cfg.AutoType == nil {
		return
	}
	a.stopTypingIdle()
	if a.typing.cancel != nil {
		a.typing.cancel(r)
	}
	a.cfg.AutoType.Close()
}

// CancelAutoType stops a run in progress (TY-15); without one it does nothing.
func (a *App) CancelAutoType() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.typing.cancel != nil {
		a.typing.cancel(autotype.ReasonCancelled)
	}
}

// GetAutoType returns the device's Auto-Type state.
func (b *Bindings) GetAutoType() (AutoTypeStatus, error) {
	return run(b, func(context.Context) (AutoTypeStatus, error) {
		reason := b.app.autoTypeUnavailable()
		return with(b.app, func(s *session) (AutoTypeStatus, error) { return s.autoTypeStatus(reason), nil })
	})
}

// SetAutoTypeEnabled switches Auto-Type on or off on this device (TY-1).
func (b *Bindings) SetAutoTypeEnabled(enabled bool) error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.setAutoTypeEnabled(enabled)
	})
	return err
}

// GetItemAutoType returns an item's sequence on this device (TY-2).
func (b *Bindings) GetItemAutoType(itemID string) (ItemAutoType, error) {
	return on(b, func(_ context.Context, s *session) (ItemAutoType, error) { return s.itemAutoType(itemID) })
}

// SetItemAutoType sets an item's sequence on this device; "" restores the default. An invalid sequence is
// CodeInvalid (TY-4).
func (b *Bindings) SetItemAutoType(itemID, sequence string) error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.setItemAutoType(itemID, sequence)
	})
	return err
}

// AutoType types an item's sequence into the previously focused window (TY-8…TY-16). It returns when the run ended.
func (b *Bindings) AutoType(itemID string) (AutoTypeResult, error) {
	return run(b, func(context.Context) (AutoTypeResult, error) { return b.app.AutoType(itemID) })
}

// CancelAutoType stops a run in progress.
func (b *Bindings) CancelAutoType() error {
	return do(b, func(context.Context) error { b.app.CancelAutoType(); return nil })
}
