package devicelayer

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// AcceptPeerResolution moves the pin of another account to the branch the server serves when that branch resolves a
// fork of the account's log and the user agrees after seeing the fork with the safety number (03 FR-12,
// sync.Engine.AcceptPeerResolution: its errors, the pin unchanged). In the same step it acknowledges the switch in
// the transparency view (20 TL-7a, sync.Engine.AcknowledgePeerSwitch); a failure there is a notice, not an error:
// the pin moved, and an alarm the fork does not explain stays for the user's check of the tree. Without a
// transparency transport there is nothing to acknowledge.
func (s *Session) AcceptPeerResolution(ctx context.Context, account logs.ID, confirm func(sync.PeerFork) bool) error {
	if err := s.Eng.AcceptPeerResolution(ctx, account, confirm); err != nil {
		return err
	}
	err := s.Eng.AcknowledgePeerSwitch(ctx, account)
	if unacknowledged(err) {
		s.Notice("transparency log after moving the pin: " + s.Describe(err))
	}
	return nil
}

// unacknowledged reports whether acknowledging a switch failed for another reason than a missing transparency
// transport.
func unacknowledged(err error) bool {
	if err == nil {
		return false
	}
	return !errors.Is(err, sync.ErrInvalid)
}
