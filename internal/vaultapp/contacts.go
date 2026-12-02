package vaultapp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// Contacts of the desktop app (spec/13 AV-7a, 02 PN-1, 01 §11, OI-8): the accounts this device pinned, with the
// safety number to compare, and their verification as `symbolon contact verify` does it. Adding contacts by handle
// and accepting a changed key (PN-3) stay with the CLI.

// ContactView is a pinned account.
type ContactView struct {
	AccountID string `json:"accountId"`
	// Name is the contact name of the CLI's records, else the short account id.
	Name string `json:"name"`
	// Pin is "verified", "tofu" or "seen" (PN-1).
	Pin string `json:"pin"`
	// Verified is the time of the verification; null unless verified.
	Verified *string `json:"verified"`
	// SafetyNumber is the safety number of this account and the contact (12 groups of 5 digits, A11).
	SafetyNumber string `json:"safetyNumber"`
}

// contacts lists the pinned accounts by name.
func (s *session) contacts() []ContactView {
	own := s.d.Log().GenesisKid()
	out := []ContactView{}
	for _, p := range s.eng.State().Peers {
		v := ContactView{AccountID: p.Account.Account.String(), Name: s.accountName(p.Account.Account),
			Pin: pinState(s.eng, p.Account.Account), SafetyNumber: crypto.SafetyNumber(own, p.Account.Genesis)}
		if p.State == sync.PinVerified {
			if p.Verified != nil {
				at := iso(time.Unix(int64(*p.Verified), 0)) //nolint:gosec // G115: clock seconds
				v.Verified = &at
			}
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b ContactView) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.AccountID, b.AccountID)
	})
	return out
}

// verifyContact marks a pinned account verified when typed is its safety number (whitespace ignored); a number
// that differs is CodeInvalid and changes nothing.
func (s *session) verifyContact(ctx context.Context, accountID, typed string) error {
	id, ok := parseID(accountID)
	if !ok {
		return CodeNotFound
	}
	err := s.eng.VerifyContact(ctx, id, typed)
	if errors.Is(err, sync.ErrMismatch) {
		return CodeInvalid
	}
	return err
}

// ListContacts lists the accounts this device pinned with their safety numbers (spec/13 AV-7a).
func (b *Bindings) ListContacts() ([]ContactView, error) {
	return on(b, func(_ context.Context, s *session) ([]ContactView, error) { return s.contacts(), nil })
}

// VerifyContact marks a contact verified after the user compared the safety number with the contact in person or by
// a call and typed the number the contact read out (02 PN-1). "invalid" when the numbers differ, "not-found" for an
// account that is not pinned.
func (b *Bindings) VerifyContact(accountID, safetyNumber string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.verifyContact(ctx, accountID, safetyNumber)
	})
	return err
}
