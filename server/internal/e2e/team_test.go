package e2e_test

import "github.com/WayneNani/symbolon/core/sync"

// qerr returns the error of a quorum change (the outcome is checked where it matters).
func qerr(_ sync.QuorumOutcome, err error) error { return err }
