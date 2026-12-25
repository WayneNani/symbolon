package vaultapp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Contacts of the desktop app (spec/13 AV-7a, 02 PN-1, 01 §11, OI-8): the accounts this device pinned, with the
// safety number to compare, and their verification as `symbolon contact verify` does it; the check of a contact
// against what the server shows (AV-7b): a changed key accepted after comparing the new safety number (PN-3) and a
// fork of the contact's log whose resolution the user accepts (03 FR-12, OI-189). Adding contacts by handle stays
// with the CLI.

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
	return s.recordContact(ctx, id, s.eng.VerifyContact(ctx, id, typed))
}

// recordContact ends a comparison of safety numbers with the result err: a number that differs is CodeInvalid; after
// a match the contact's record names the genesis that was compared, for the other own devices (05 SH-11).
func (s *session) recordContact(ctx context.Context, id logs.ID, err error) error {
	if errors.Is(err, sync.ErrMismatch) {
		return CodeInvalid
	}
	if err != nil {
		return err
	}
	pin, _ := s.eng.Pin(id)
	return s.layer().RecordContact(ctx, "", pin.Account)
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

// Contact check statuses (spec/13 AV-7b).
const (
	// ContactCurrent: the served log holds the pin's position.
	ContactCurrent = "current"
	// ContactKeyChanged: the served log starts with another genesis kid (02 PN-3).
	ContactKeyChanged = "key-changed"
	// ContactForked: the served log does not hold the pin's position (03 FR-12).
	ContactForked = "forked"
	// ContactUncomparable: a fork that this device's copy of the contact's log does not reach (03 FR-12).
	ContactUncomparable = "uncomparable"
)

// ContactCheck is what the server shows for a pinned account, compared with the pin (spec/13 AV-7b).
type ContactCheck struct {
	// Status is "current", "key-changed", "forked" or "uncomparable".
	Status string `json:"status"`
	// ServedSafetyNumber is the safety number of the genesis the server serves, for "key-changed" and
	// "uncomparable" (to compare with the contact before re-pinning); null otherwise.
	ServedSafetyNumber *string `json:"servedSafetyNumber"`
	// Fork is the fork for "forked"; null otherwise.
	Fork *ContactFork `json:"fork"`
}

// ContactFork is a fork of a contact's account log as the device shows it (03 FR-12).
type ContactFork struct {
	// Seq is the first entry at which the served log differs from the pinned branch.
	Seq uint64 `json:"seq"`
	// OwnType is the type of the pinned branch's entry there; ServedType the served one's, null if the served log
	// ends before it.
	OwnType    string  `json:"ownType"`
	ServedType *string `json:"servedType"`
	// OwnHead and ServedHead are the heads of both branches.
	OwnHead    LogPosition `json:"ownHead"`
	ServedHead LogPosition `json:"servedHead"`
	// Resolution is the resolve-fork of the served branch that holds against the pin (03 FR-5), null if there is
	// none. AcceptContactResolution takes its hash.
	Resolution *LogPosition `json:"resolution"`
}

// LogPosition is an entry of a log: its seq and hash (hex).
type LogPosition struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

func position(r logs.LogRef) LogPosition { return LogPosition{Seq: r.Seq, Hash: r.Hash.String()} }

// checkContact compares what the server serves for a pinned account with the pin (sync.Engine.PeerForkOf).
func (s *session) checkContact(ctx context.Context, accountID string) (ContactCheck, error) {
	id, ok := parseID(accountID)
	if !ok {
		return ContactCheck{}, CodeNotFound
	}
	f, err := s.eng.PeerForkOf(ctx, id)
	if err == nil {
		return ContactCheck{Status: ContactForked, Fork: forkView(f)}, nil
	}
	if errors.Is(err, sync.ErrInvalid) {
		return ContactCheck{Status: ContactCurrent}, nil
	}
	status := ContactUncomparable
	if errors.Is(err, crypto.ErrKeyChanged) {
		status = ContactKeyChanged
	} else if !errors.Is(err, sync.ErrNoCopy) {
		return ContactCheck{}, err
	}
	sn, err := s.eng.ServedSafetyNumber(ctx, id)
	if err != nil {
		return ContactCheck{}, err
	}
	return ContactCheck{Status: status, ServedSafetyNumber: &sn}, nil
}

// forkView is the view of a fork for the UI.
func forkView(f sync.PeerFork) *ContactFork {
	v := &ContactFork{Seq: f.Seq, OwnType: f.Own.Type, OwnHead: position(f.OwnHead), ServedHead: position(f.ServedHead)}
	if f.Served != nil {
		v.ServedType = &f.Served.Type
	}
	if f.Resolved() {
		r := position(f.Resolve)
		v.Resolution = &r
	}
	return v
}

// acceptKeyChange re-pins an account after the user compared the safety number of the served genesis with the
// contact (02 PN-3, sync.Engine.AcceptKeyChange; also the explicit re-pin of 03 FR-12): a number that differs is
// CodeInvalid and changes nothing.
func (s *session) acceptKeyChange(ctx context.Context, accountID, typed string) error {
	id, ok := parseID(accountID)
	if !ok {
		return CodeNotFound
	}
	return s.recordContact(ctx, id, s.eng.AcceptKeyChange(ctx, id, typed))
}

// acceptContactResolution moves the pin of an account to the served branch (03 FR-12) when the resolution it
// carries is the one the check showed (its hash): the server cannot swap the resolution between the check and the
// user's yes (CodeInvalid, nothing changes). The engine checks FR-5 against the pin (logs.ErrFork: CodeIntegrity).
func (s *session) acceptContactResolution(ctx context.Context, accountID, resolution string) error {
	id, ok := parseID(accountID)
	if !ok {
		return CodeNotFound
	}
	err := s.layer().AcceptPeerResolution(ctx, id, func(f sync.PeerFork) bool {
		return f.Resolve.Hash.String() == resolution
	})
	if errors.Is(err, sync.ErrDeclined) {
		return CodeInvalid
	}
	return err
}

// CheckContact compares what the server shows for a contact with the pin (spec/13 AV-7b): "current", a changed key
// with the new safety number, a fork of the contact's log with its resolution, or a fork this device cannot
// compare with the served safety number.
func (b *Bindings) CheckContact(accountID string) (ContactCheck, error) {
	return on(b, func(ctx context.Context, s *session) (ContactCheck, error) { return s.checkContact(ctx, accountID) })
}

// AcceptKeyChange re-pins a contact whose key changed (02 PN-3), after the user compared the new safety number with
// the contact in person or by a call and typed the number the contact read out: "invalid" when it differs.
func (b *Bindings) AcceptKeyChange(accountID, safetyNumber string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.acceptKeyChange(ctx, accountID, safetyNumber)
	})
	return err
}

// AcceptContactResolution moves the pin of a contact to the server's branch that resolves a fork of the contact's
// log (03 FR-12), after the user asked the contact: resolution is the hash CheckContact showed ("invalid" when the
// server now serves another one, "integrity" when the branch does not resolve the fork against the pin).
func (b *Bindings) AcceptContactResolution(accountID, resolution string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.acceptContactResolution(ctx, accountID, resolution)
	})
	return err
}
