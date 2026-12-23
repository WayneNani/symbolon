package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// A mirror, a network or a full disk can make every check fail without any error a user would see (spec/16 UP-16).
// The state directory therefore records when a check last succeeded and on how many days since then one failed.
const (
	// OverdueAfter is how long checks must have had no success before the front ends warn.
	OverdueAfter = 7 * 24 * time.Hour
	// overdueDays is on how many different days (UTC) a check must have failed since then: a device that was off or
	// a program not started for weeks does not warn because of its first failed check.
	overdueDays = 3

	healthFile = "check-health.json"
)

// health is the record; the zero value is a new installation.
type health struct {
	// Since is the last success, or the first failed check of an installation without one (Never).
	Since time.Time `json:"since"`
	Never bool      `json:"never,omitempty"`
	// Days counts the days with a failed check since then, Last is the last of them.
	Days int       `json:"days,omitempty"`
	Last time.Time `json:"last,omitzero"`
}

// loadHealth returns the record; one that is missing or damaged starts anew.
func loadHealth(stateDir string) health {
	var h health
	b, err := os.ReadFile(filepath.Join(stateDir, healthFile)) //nolint:gosec // G304: the state directory of the installation
	if err != nil || json.Unmarshal(b, &h) != nil {
		return health{}
	}
	return h
}

// record changes the record of the state directory. It reads and writes it under the lock of the directory (UP-19), so
// that a check does not take back the success another one has just recorded. Without the lock it still writes: a day
// counted wrongly is better than failures that are never counted.
func (u *Updater) record(change func(health, time.Time) health) {
	dir := u.cfg.StateDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return // fails the check itself, see save
	}
	if release, err := lockDir(dir); err == nil {
		defer release()
	}
	change(loadHealth(dir), u.cfg.Now()).save(dir)
}

func (h health) save(stateDir string) {
	b, err := json.Marshal(h)
	if err == nil {
		err = os.MkdirAll(stateDir, 0o700)
	}
	if err == nil {
		// A state directory that cannot be written fails the check itself (tuf.Store) and MarkChecked.
		_ = writeFile(filepath.Join(stateDir, healthFile), append(b, '\n'))
	}
}

// succeeded returns the record after a successful check at now, whatever failed before.
func (health) succeeded(now time.Time) health { return health{Since: now.UTC()} }

// failed returns the record after a failed check at now. Times in the future (the clock was wrong) count as now.
func (h health) failed(now time.Time) health {
	now = now.UTC()
	if h.Since.IsZero() {
		h = health{Since: now, Never: true}
	}
	if h.Since.After(now) {
		h.Since = now
	}
	if h.Days == 0 || h.Last.UTC().Format(time.DateOnly) != now.Format(time.DateOnly) {
		h.Days++
	}
	h.Last = now
	return h
}

func (h health) overdue(now time.Time) bool {
	return h.Days >= overdueDays && now.Sub(h.Since) >= OverdueAfter
}

// Overdue returns the warning of UP-16 if no check has succeeded for OverdueAfter, "" otherwise.
func (u *Updater) Overdue() string {
	h := loadHealth(u.cfg.StateDir)
	if !h.overdue(u.cfg.Now()) {
		return ""
	}
	last := "No update check has succeeded since " + h.Since.Format(time.DateOnly)
	if h.Never {
		last = "No update check has succeeded on this installation (first attempt " + h.Since.Format(time.DateOnly) + ")"
	}
	return fmt.Sprintf("%s; checks failed on %d days. This is harmless if the device was offline or its network blocks "+
		"%s. Otherwise newer releases may be withheld from you: try another network, or compare the installed version %s "+
		"with the project's release page.", last, h.Days, u.cfg.MetadataURL, u.cfg.Current)
}
