package mobile

import (
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// TestCodes pins the codes and states of the surface to those of internal/vaultapp, which produces them.
func TestCodes(t *testing.T) {
	pairs := [][2]string{
		{CodeLocked, string(vaultapp.CodeLocked)}, {CodeNotFound, string(vaultapp.CodeNotFound)},
		{CodeIntegrity, string(vaultapp.CodeIntegrity)}, {CodeInvalid, string(vaultapp.CodeInvalid)},
		{CodeUnavailable, string(vaultapp.CodeUnavailable)}, {CodeCancelled, string(vaultapp.CodeCancelled)},
		{CodeUnlockFailed, string(vaultapp.CodeUnlockFailed)}, {CodeWithheld, string(vaultapp.CodeWithheld)},
		{CodeQuota, string(vaultapp.CodeQuota)}, {CodeUpdate, string(vaultapp.CodeUpdate)},
		{CodeChanged, string(vaultapp.CodeChanged)}, {CodeUnknown, string(vaultapp.CodeUnknown)},
		{CodeNoPairingWindow, string(vaultapp.CodeNoPairingWindow)},
		{CodeStateMissing, string(vaultapp.CodeStateMissing)}, {CodeStateChanged, string(vaultapp.CodeStateChanged)},
		{CodeStorageFull, string(vaultapp.CodeStorageFull)}, {CodeNotStored, string(vaultapp.CodeNotStored)},
		{CodeServerUpdate, string(vaultapp.CodeServerUpdate)}, {CodeContested, string(vaultapp.CodeContested)},
		{CodeBrokenHeads, string(vaultapp.CodeBrokenHeads)}, {CodeWriteLost, string(vaultapp.CodeWriteLost)},
		{CodeKeyPending, string(vaultapp.CodeKeyPending)}, {CodeVaultBusy, string(vaultapp.CodeVaultBusy)},
		{CodeNoCopies, string(vaultapp.CodeNoCopies)}, {CodeSavedUnread, string(vaultapp.CodeSavedUnread)},
		{CodeVaultStopped, string(vaultapp.CodeVaultStopped)},
		{StateLocked, vaultapp.Locked}, {StateUnlocked, vaultapp.Unlocked},
	}
	for _, p := range pairs {
		if p[0] != p[1] {
			t.Fatalf("%q is %q in vaultapp", p[0], p[1])
		}
	}
}
