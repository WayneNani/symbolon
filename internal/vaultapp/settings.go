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
	st := Settings{IdleLockMinutes: int(min(w.Idle, maxIdleMinutes+1)),
		ClipboardSeconds: int(min(w.Clipboard, maxClipSeconds+1)),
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
	s.gen++ // a breach check that runs now belongs to the old setting
	s.app.applySettings(st)
	s.app.startIdle()
	return nil
}

// The breach check (spec/10 §5, k-anonymity: only 5-hex-digit prefixes leave the device) runs over the index when the
// setting is on and the app has a client. Its network part runs without the app's lock (OI-75): the job is prepared
// under the lock (the inputs, the opened health file), run outside it with a context the lock cancels, and its result
// is kept under the lock only if the session and its index are still the ones it started from (otherwise the next
// report checks again). One check runs at a time (App.breachMu), so the health file is never used by two. Fetched
// results go into the health file `health` beside the client state, sealed under K_state like the CLI's (10 HE-22),
// so a later check and the next unlock ask only for prefixes not fetched within the cache's lifetime. A local session
// (07 CS-18) writes no file. Items of org vaults whose policy switches the check off are left out (13 PO-2
// breach_check).

// breachJob is a breach check prepared under the app's lock and run without it.
type breachJob struct {
	s      *session
	gen    uint64
	in     []health.Input
	opt    health.Options
	ctx    context.Context
	cancel context.CancelFunc
}

// breachReport is the report the security report shows: with the breach result when the setting is on and a check
// finished for the current index, else the report without the network.
func (s *session) breachReport() *health.Report {
	if !s.breachWanted() {
		return s.healthReport()
	}
	if s.breach == nil {
		return s.healthReport() // the check was discarded (the index changed or the app locked meanwhile)
	}
	return s.breach
}

// breachWanted reports whether the setting is on and the app has a client.
func (s *session) breachWanted() bool {
	if !s.settings.BreachCheck {
		return false
	}
	return s.app.cfg.Breach != nil
}

// prepareBreach returns the job of a breach check, nil when the report needs none (off, no client, a result for the
// current index); a.mu is held.
func (s *session) prepareBreach(ctx context.Context) *breachJob {
	if !s.breachWanted() {
		return nil
	}
	if s.breach != nil {
		return nil
	}
	in := make([]health.Input, 0, len(s.entries))
	for _, e := range s.sorted() {
		in = append(in, health.Input{Vault: [16]byte(e.vault), Item: [16]byte(e.item), Plain: e.plain,
			NoBreachCheck: s.noBreachCheck(e)})
	}
	opt := health.Options{Now: s.app.now(), Fetcher: s.app.cfg.Breach, Cache: s.healthCache()}
	opt.Sites, _ = health.Embedded()
	jctx, cancel := context.WithCancel(ctx)
	s.breachCancel = cancel
	return &breachJob{s: s, gen: s.gen, in: in, opt: opt, ctx: jctx, cancel: cancel}
}

// run runs the check; the app's lock is not held.
func (j *breachJob) run() *health.Report {
	defer j.cancel()
	return health.Check(j.ctx, j.in, j.opt)
}

// finishBreach stores the health file and keeps the report if the session and its index are unchanged; a.mu is held.
func (s *session) finishBreach(j *breachJob, r *health.Report) error {
	if j.s != s {
		return nil // the app locked meanwhile; this session's next report checks again
	}
	s.breachCancel = nil
	if err := s.saveHealth(r); err != nil {
		return err
	}
	if j.gen != s.gen {
		return nil // the index or the setting changed meanwhile
	}
	s.breach = r
	return nil
}

// healthCache returns the opened health file, loaded on first use; a file that does not open starts empty (HE-22).
func (s *session) healthCache() *health.Cache {
	if s.health == nil {
		raw, _ := s.app.syncStore().Load(health.CacheFile) // a missing or unreadable file is an empty cache
		c, err := health.OpenCache(s.sk, [16]byte(s.rec.Authority), raw)
		invariant(err) // K_state is 32 bytes
		s.health = c
	}
	return s.health
}

// saveHealth writes the health file after a check that asked the service (HE-22); a local session writes nothing.
func (s *session) saveHealth(r *health.Report) error {
	if s.local != nil {
		return nil
	}
	switch r.Leak { //nolint:exhaustive // the cache changed only if the breach check ran
	case health.LeakChecked, health.LeakIncomplete:
		return s.app.syncStore().Save(health.CacheFile, s.health.Seal(s.app.now()))
	}
	return nil
}

// securityReport runs the breach check when the report needs one, without holding the app's lock while it asks the
// service, and returns the security report.
func (a *App) securityReport(ctx context.Context) (SecurityReport, error) {
	a.breachMu.Lock()
	defer a.breachMu.Unlock()
	j, err := with(a, func(s *session) (*breachJob, error) { return s.prepareBreach(ctx), nil })
	if err != nil {
		return SecurityReport{}, err
	}
	var r *health.Report
	if j != nil {
		r = j.run()
	}
	return with(a, func(s *session) (SecurityReport, error) {
		if j != nil {
			if err := s.finishBreach(j, r); err != nil {
				return SecurityReport{}, err
			}
		}
		return s.securityReport(), nil
	})
}

// noBreachCheck reports whether the org policy of an item's vault switches the breach check off.
func (s *session) noBreachCheck(e *entry) bool {
	if s.halted(e.vault) {
		return true // 04 HD-11: nothing derived from its items goes out (releasable)
	}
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
