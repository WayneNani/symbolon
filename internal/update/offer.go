package update

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
)

// Prompter shows the dialogs of the desktop app's update flow.
type Prompter interface {
	// Ask asks a yes/no question; only an explicit yes returns true.
	Ask(title, message string) bool
	Inform(title, message string)
	Warn(title, message string)
}

// alarming are the check failures the user must see at once: they mean an attack or a broken or stale (frozen)
// mirror, not a network problem. Every other failure is reported when it lasts (Overdue).
var alarming = []error{tuf.ErrRollback, tuf.ErrSignature, tuf.ErrMismatch, tuf.ErrExpired, tuf.ErrNoRoot,
	tuf.ErrFormat, ErrTooLarge}

// Offer is the update flow of the desktop app (spec/16 UP-14): at most one automatic check per interval, none in a
// Flatpak (flatpak updates it), none for a development build and none with SYMBOLON_UPDATE_CHECK=off. A failed check
// warns if it is alarming or if none has succeeded for a while (UP-16), so at most once per interval. A newer
// release is installed only after the user said yes, and only after the checks of Apply. exe returns the
// resolved path of the running binary.
func Offer(ctx context.Context, cfg Config, every time.Duration, exe func() (string, error), p Prompter) error {
	u, err := New(cfg)
	if err != nil {
		return err
	}
	c := u.cfg
	if c.Getenv("FLATPAK_ID") != "" {
		return nil
	}
	if c.Getenv("SYMBOLON_UPDATE_CHECK") == "off" {
		return nil
	}
	if _, err := tuf.ParseVersion(c.Current); err != nil {
		return nil
	}
	if !Due(c.StateDir, c.Now(), every) {
		return nil
	}
	if err := MarkChecked(c.StateDir, c.Now()); err != nil {
		p.Warn("Update check failed", "The app cannot record its update checks, so none was made: "+err.Error())
		return err
	}
	st, err := u.Check(ctx)
	if err != nil {
		if slices.ContainsFunc(alarming, func(a error) bool { return errors.Is(err, a) }) {
			p.Warn("Update check failed", "The update metadata did not verify: "+err.Error()+
				". Nothing was installed. If this persists, report it (SECURITY.md).")
		} else if msg := u.Overdue(); msg != "" {
			p.Warn("No update check for a while", msg+" Last error: "+err.Error()+
				". SYMBOLON_UPDATE_CHECK=off turns the automatic check off.")
		}
		return err
	}
	if st.Stale {
		p.Warn("Update information is old", fmt.Sprintf("The newest signed update information expires on %s, so "+
			"it is more than 45 days old, although it is renewed every month. The update mirror may be withholding "+
			"newer releases. If this persists, report it (SECURITY.md).", st.TargetsExpires.UTC().Format(time.DateOnly)))
	}
	if !st.Available {
		return nil
	}
	if !p.Ask("Update available", fmt.Sprintf("Symbolon %s is available (installed: %s). It is verified (TUF "+
		"metadata, release signature, checksums) before it replaces this program. Install it now?", st.Latest, st.Current)) {
		return nil
	}
	path, err := exe()
	if err == nil {
		err = u.Apply(ctx, st, path)
	}
	if err != nil {
		p.Warn("Update failed", "The installed version is kept: "+err.Error())
		return err
	}
	p.Inform("Update installed", fmt.Sprintf("Symbolon %s is installed. Restart the app to use it.", st.Latest))
	return nil
}
