package devicelayer

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestDamaged: only changes that do not validate stop a vault alone. What contradicts this device's state ends the
// command as before, also if the changes do not validate either.
func TestDamaged(t *testing.T) {
	t.Parallel()
	for _, err := range []error{items.ErrIntegrity, sync.ErrMalformed} {
		if !Damaged(fmt.Errorf("x: %w", err)) {
			t.Errorf("%v ends the command", err)
		}
	}
	for _, err := range []error{nil, io.EOF, sync.ErrRollback, sync.ErrFork, sync.ErrMissing, logs.ErrFork} {
		if Damaged(err) || Damaged(errors.Join(err, sync.ErrRollback, items.ErrIntegrity)) {
			t.Errorf("%v does not end the command", err)
		}
	}
}
