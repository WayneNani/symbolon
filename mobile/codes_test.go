package mobile

import (
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// TestStates pins the lock states of the surface to those of internal/vaultapp, which produces them.
func TestStates(t *testing.T) {
	if StateLocked != vaultapp.Locked || StateUnlocked != vaultapp.Unlocked {
		t.Fatal("the lock states are not those of vaultapp")
	}
}
