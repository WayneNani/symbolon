package vaultapp

import (
	"context"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/sync"
)

// Device-local settings of the app (OI-75): idle lock, clipboard clearing and the breach check. They are sealed
// under K_state like the favourites (07 KS-8, CS-2), so that a program with write access to the data directory cannot
// stretch the idle lock unnoticed; they take effect at the next unlock and when changed. Notifications are not part
// of the desktop app (spec/17 §10).
const (
	fileSettings     = "settings"
	minIdleMinutes   = 1
	maxIdleMinutes   = 60
	minClipSeconds   = 10
	maxClipSeconds   = 120
	settingsVersion  = 1
	defaultIdleMins  = int(DefaultIdleTimeout / time.Minute)
	defaultClipSecs  = int(DefaultClipboardTimeout / time.Second)
	settingsMaxBytes = 256
)

// Settings are the device-local settings (Settings in ui/src/backend/settings-types.ts).
type Settings struct {
	IdleLockMinutes  int  `json:"idleLockMinutes"`
	ClipboardSeconds int  `json:"clipboardSeconds"`
	BreachCheck      bool `json:"breachCheck"`
	// BreachAvailable is false when the app has no client for the breach check (read-only).
	BreachAvailable bool `json:"breachAvailable"`
}

type settingsWire struct {
	V         uint64 `cbor:"v"`
	Idle      uint64 `cbor:"idle_minutes"`
	Clipboard uint64 `cbor:"clipboard_seconds"`
	Breach    bool   `cbor:"breach_check"`
}

// settingsAD is the associated data of the settings file.
func (s *session) settingsAD() []byte {
	ad, _ := cbor.Marshal(struct {
		Holder  [16]byte `cbor:"holder"`
		File    string   `cbor:"file"`
		Counter uint64   `cbor:"counter"`
	}{s.rec.Authority, fileSettings, 0})
	return ad
}

// defaults are the settings of a device that never changed them.
func (a *App) defaults() Settings {
	return Settings{IdleLockMinutes: defaultIdleMins, ClipboardSeconds: defaultClipSecs,
		BreachAvailable: a.cfg.Breach != nil}
}

// checkSettings checks the bounds of settings from the UI or the file.
func checkSettings(st Settings) error {
	if st.IdleLockMinutes < minIdleMinutes {
		return CodeInvalid
	}
	if st.IdleLockMinutes > maxIdleMinutes {
		return CodeInvalid
	}
	if st.ClipboardSeconds < minClipSeconds {
		return CodeInvalid
	}
	if st.ClipboardSeconds > maxClipSeconds {
		return CodeInvalid
	}
	return nil
}

// loadSettings reads the settings; a missing file gives the defaults, a file that does not open or decode or is out of
// bounds is sync.ErrState (it was not written by this device).
func (s *session) loadSettings() error {
	s.settings = s.app.defaults()
	raw, err := s.app.files().Load(fileSettings)
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(raw) > settingsMaxBytes {
		return sync.ErrState
	}
	pt, err := crypto.CAEADOpen(s.sk, "client-state", s.settingsAD(), raw)
	if err != nil {
		return sync.ErrState
	}
	var w settingsWire
	if err := cbor.Unmarshal(pt, &w); err != nil {
		return sync.ErrState
	}
	if w.V != settingsVersion {
		return sync.ErrState
	}
	st := Settings{IdleLockMinutes: int(min(w.Idle, maxIdleMinutes+1)), //nolint:gosec // G115: capped
		ClipboardSeconds: int(min(w.Clipboard, maxClipSeconds+1)), //nolint:gosec // G115: capped
		BreachCheck:      w.Breach, BreachAvailable: s.settings.BreachAvailable}
	if checkSettings(st) != nil {
		return sync.ErrState
	}
	s.settings = st
	return nil
}

// applySettings puts the timeouts into effect; a.mu is held.
func (a *App) applySettings(st Settings) {
	a.cfg.IdleTimeout = time.Duration(st.IdleLockMinutes) * time.Minute
	a.cfg.ClipboardTimeout = time.Duration(st.ClipboardSeconds) * time.Second
	a.clip.setAfter(a.cfg.ClipboardTimeout)
}

// setSettings checks, stores and applies new settings; the idle timer restarts with the new time.
func (s *session) setSettings(st Settings) error {
	if err := checkSettings(st); err != nil {
		return err
	}
	st.BreachAvailable = s.settings.BreachAvailable
	b, _ := cbor.Marshal(settingsWire{V: settingsVersion, Idle: uint64(st.IdleLockMinutes), //nolint:gosec // G115: checked
		Clipboard: uint64(st.ClipboardSeconds), Breach: st.BreachCheck}) //nolint:gosec // G115: checked
	ct, _ := crypto.CAEADSeal(s.sk, "client-state", s.settingsAD(), b)
	if err := s.app.files().Save(fileSettings, ct); err != nil {
		return err
	}
	s.settings = st
	s.breach = nil
	s.app.applySettings(st)
	s.app.startIdle()
	return nil
}

// breachReport runs the breach check (spec/10 §5, k-anonymity: only 5-hex-digit prefixes leave the device) over the
// index when the setting is on and the app has a client; the result is kept until the index changes. Items of org
// vaults whose policy switches it off are left out (13 PO-2 breach_check).
func (s *session) breachReport(ctx context.Context) *health.Report {
	if !s.settings.BreachCheck {
		return s.report
	}
	if s.app.cfg.Breach == nil {
		return s.report
	}
	if s.breach != nil {
		return s.breach
	}
	in := make([]health.Input, 0, len(s.entries))
	for _, e := range s.sorted() {
		in = append(in, health.Input{Vault: [16]byte(e.vault), Item: [16]byte(e.item), Plain: e.plain,
			NoBreachCheck: s.noBreachCheck(e)})
	}
	opt := health.Options{Now: s.app.now(), Fetcher: s.app.cfg.Breach}
	opt.Sites, _ = health.Embedded()
	s.breach = health.Check(ctx, in, opt)
	return s.breach
}

// noBreachCheck reports whether the org policy of an item's vault switches the breach check off.
func (s *session) noBreachCheck(e *entry) bool {
	p, err := s.eng.HeldPolicy(e.vault)
	if err != nil {
		return true // fail closed: no request for a vault whose policy is not usable
	}
	if p == nil {
		return false
	}
	return !p.BreachCheck
}

// GetSettings returns the device-local settings.
func (b *Bindings) GetSettings() (Settings, error) {
	return on(b, func(_ context.Context, s *session) (Settings, error) { return s.settings, nil })
}

// SetSettings stores and applies the device-local settings.
func (b *Bindings) SetSettings(st Settings) error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) { return struct{}{}, s.setSettings(st) })
	return err
}
