package vaultapp

import (
	"context"

	"github.com/WayneNani/symbolon/core/text"
)

// Adding a new device to the account from this one (05 §3 steps 3 and 4, PR-10): the app opens the pairing window,
// fetches and verifies the request of the new device's code, shows it, and adds exactly that device after the user
// confirmed. The new device's side is in pairing.go.

// PairingRequestView is a pairing request as this device verified it (05 PR-1): the new device's name, its key
// storage and the id of its authority, which ApprovePairing must name.
type PairingRequestView struct {
	AuthorityID string `json:"authorityId"`
	Name        string `json:"name"`
	Storage     string `json:"storage"` // "hardware" or "software", as the new device states it
}

// ExpectPairing opens the account's pairing window at the server for 10 minutes (05 PR-11): the app calls it when
// the user opens "add device", before the new device shows its code; only then does the server accept the new
// device's request. Opening it again renews it.
func (b *Bindings) ExpectPairing() error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		if err := s.writable(); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, s.eng.OpenPairingWindow(ctx)
	})
	return err
}

// ReceivePairing fetches and verifies the request of a pairing code typed on this device (05 §3 step 3, PR-1) and
// keeps it in the unlocked session until ApprovePairing or DeclinePairing (PR-10); a lock discards it. A code is used
// once on this device (PR-5): a code that failed or was declined cannot be received again.
func (b *Bindings) ReceivePairing(code string) (PairingRequestView, error) {
	return on(b, func(ctx context.Context, s *session) (PairingRequestView, error) {
		return s.receivePairing(ctx, code)
	})
}

// receivePairing replaces a kept request with the request of code.
func (s *session) receivePairing(ctx context.Context, code string) (PairingRequestView, error) {
	s.pairRequest = nil
	if err := s.writable(); err != nil {
		return PairingRequestView{}, err
	}
	r, err := s.eng.ReceivePairing(ctx, s.d, code)
	if err != nil {
		return PairingRequestView{}, err
	}
	s.pairRequest = r
	return PairingRequestView{AuthorityID: r.Authority().String(), Name: text.Display(r.Name), Storage: r.Storage},
		nil
}

// ApprovePairing adds the device of the kept request (05 §3 step 4) if it is the one the user saw (authorityID);
// "not-found" without a kept request, "integrity" for another authority (the request is then discarded).
func (b *Bindings) ApprovePairing(authorityID string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		r := s.pairRequest
		s.pairRequest = nil
		if r == nil {
			return struct{}{}, CodeNotFound
		}
		if r.Authority().String() != authorityID {
			return struct{}{}, CodeIntegrity
		}
		if err := s.writable(); err != nil {
			return struct{}{}, err
		}
		if err := s.eng.CompletePairing(ctx, s.d, r); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, s.save()
	})
	return err
}

// DeclinePairing discards a kept request.
func (b *Bindings) DeclinePairing() error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		s.pairRequest = nil
		return struct{}{}, nil
	})
	return err
}
