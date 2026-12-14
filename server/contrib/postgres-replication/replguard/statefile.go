package replguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// fileState is the JSON of the state file. Times are RFC 3339 in UTC; Updated is refreshed at least every
// rewriteEvery while the guard observes the primary successfully.
type fileState struct {
	Mode    string `json:"mode"`
	Since   string `json:"since"`
	LSN     string `json:"lsn"`
	Updated string `json:"updated,omitempty"`
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// writeState replaces the state file atomically: a temporary file in the same directory, mode 0644, renamed over
// the old one. Readers see the old or the new content, never a part.
func writeState(path string, f fileState) error {
	b, _ := json.Marshal(f) // strings only: cannot fail
	tmp, err := os.CreateTemp(filepath.Dir(path), ".replguard-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(append(b, '\n'))
	merr := tmp.Chmod(0o644) // public: host monitoring reads the state
	err = errors.Join(werr, merr, tmp.Close())
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// Exit codes of Status (symbolon-replguard status).
const (
	StatusSync     = 0 // the standby holds every committed transaction
	StatusDegraded = 1 // degraded or restoring: the standby may lack committed transactions
	StatusUnknown  = 2 // no state file, unreadable or stale: the guard is not running or cannot see the primary
)

// StaleAfter is how old the state file's "updated" may be before Status calls it stale: three ticks and ten
// seconds, more than the gap of rewriteEvery between two writes at any allowed interval.
func StaleAfter(interval time.Duration) time.Duration { return 3*interval + 10*time.Second }

// Status evaluates the content of the state file (or the error reading it) at now and returns the exit code and one
// line for the operator.
func Status(data []byte, readErr error, now time.Time, interval time.Duration) (int, string) {
	if readErr != nil {
		return StatusUnknown, "unknown: state file unreadable: " + readErr.Error()
	}
	var f fileState
	if err := json.Unmarshal(data, &f); err != nil {
		return StatusUnknown, "unknown: state file malformed"
	}
	updated, err := time.Parse(time.RFC3339, f.Updated)
	if err != nil {
		return StatusUnknown, "unknown: state file has no valid updated time"
	}
	age := now.Sub(updated)
	if age > StaleAfter(interval) {
		return StatusUnknown, fmt.Sprintf("unknown: state file stale, last updated %s (mode was %q)", f.Updated, f.Mode)
	}
	line := fmt.Sprintf("%s since %s, lsn %s, updated %s", f.Mode, f.Since, f.LSN, f.Updated)
	switch Mode(f.Mode) {
	case ModeSync:
		return StatusSync, line
	case ModeDegraded, ModeRestoring:
		return StatusDegraded, line
	default:
		return StatusUnknown, fmt.Sprintf("unknown: state file has mode %q", f.Mode)
	}
}
