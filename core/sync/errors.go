package sync

import (
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Error is the type of the sentinel errors of this package. Values are constants; compare them with errors.Is.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Freshness errors (spec 03 FR-2, 04 HD-2, HD-7, 07 HO-1, XC-2).
const (
	// ErrRollback: a server presents state older than the client's high-water mark (a log that ends below the HWM,
	// a head chain that goes backwards, a position named by a handover or gossip that the server does not serve).
	ErrRollback Error = "sync: rollback"
	// ErrFork: a server presents state that diverges from the client's validated copy at the same position.
	ErrFork Error = "sync: fork"
	// ErrMissing: a server withholds a blob or head that an accepted head requires (HD-7, R14).
	ErrMissing Error = "sync: missing blob or head"
)

// Other errors.
const (
	// ErrState: a persisted client state does not open, decode or match this client (holder, account, server).
	ErrState Error = "sync: invalid client state"
	// ErrStateTooLarge: the change would make the client state larger than this client can read again (07 CS-22).
	// Nothing was written; the state stays as it was and usable. For a vault: its accepted items do not fit beside
	// those of the other vaults of this device.
	ErrStateTooLarge Error = "sync: this device's local state would become too large"
	// ErrMalformed: a record received from the server (head record, gossip record, rendezvous message, handover)
	// does not decode strictly or exceeds its size limit.
	ErrMalformed Error = "sync: malformed record"
	// ErrNoKey: no vault key that passed its tk_commit check is known for the vault and epoch.
	ErrNoKey Error = "sync: no vault key"
	// ErrNotReady: a rendezvous response is not available yet; poll again.
	ErrNotReady Error = "sync: rendezvous response not ready"
	// ErrNoPairingWindow: the server refused a pairing request because no existing device of the account opened a
	// pairing window (05 PR-11): start adding a device on an existing device first, then pair within 10 minutes.
	ErrNoPairingWindow Error = "sync: no device of the account expects a pairing"
	// ErrDeclined: the user declined a pairing or confirmation request.
	ErrDeclined Error = "sync: declined by the user"
	// ErrInvalid: invalid input from the caller.
	ErrInvalid Error = "sync: invalid input"
	// ErrMachines: the vault is granted to a machine, and machines read only vaults of their owner account alone
	// (05 MA-6): revoke the machine before sharing the vault with another account.
	ErrMachines Error = "sync: the vault is granted to a machine, which reads only vaults of one account (MA-6)"
	// ErrMismatch: a typed safety number does not match the genesis kids it is checked against (PN-1, PN-3).
	ErrMismatch Error = "sync: safety number does not match"
	// ErrMirror: the change is in the log, but the server already holds a role of the account that comes from a later
	// entry of another admin (05 RV-9). The follow-up stays, and Resume settles it by the log.
	ErrMirror Error = "sync: another admin changed the access of the same account at the same time"
	// ErrPeerLog: the account log of another account (a signer, author or recipient) could not be fetched. The
	// operation that needed it is refused (fail closed); a replay that needed the log reports it as an unauthorised
	// signer (SR-2) as well, with this error and the transport's in front.
	ErrPeerLog Error = "sync: the account log of another account could not be fetched"
	// ErrHeadsLost: a re-upload after a server restore (28 RU-3) reached an entry of a vault that names a head which is
	// not the last one at the server (04 SY-10): the restored server lost item changes. A vault admin goes on from
	// there by resolving the fork of the vault's log (03 VL-10, ResolveLogFork).
	ErrHeadsLost Error = "sync: the server no longer has the item changes that this entry of the vault names"
	// ErrGap: a re-upload after a server restore (28 RU-2) cannot reconnect a log: the client's copy does not reach
	// back to the end of the log the server serves (an org or vault copy keeps only its last entries, 07 CS-16), or
	// the state holds no copy of the own account log (07 CS-13).
	ErrGap Error = "sync: this device's copy does not reach back to the server's end of the log"
)

// peerLogError is a transport failure while fetching another account's log. It matches ErrPeerLog and the
// transport's error.
type peerLogError struct {
	account ID
	err     error
}

func (e *peerLogError) Error() string {
	return fmt.Sprintf("%s (account %x): %s", ErrPeerLog, e.account[:4], e.err)
}

func (e *peerLogError) Unwrap() []error { return []error{ErrPeerLog, e.err} }

// peerStop is a fork, a rollback or a key change of another account's log (03 FR-12, 02 PN-3), as opposed to one of the
// log that is being read.
type peerStop struct{ error }

func (e peerStop) Unwrap() error { return e.error }

// PeerStopped reports whether an operation stopped at the log of another account (03 FR-12, 02 PN-3): the user decides about that
// contact, the log that was being read is not at fault.
func PeerStopped(err error) bool {
	var stop peerStop
	return errors.As(err, &stop)
}

// surface names a failed fetch of another account's log in front of the error of the operation that needed it:
// a log replay wraps the failure of its resolver into "unauthorised signer (SR-2)" and prints only that. The error
// still matches everything it matched before (the operation stays refused).
func surface(err error) error {
	var pe *peerLogError
	if !errors.As(err, &pe) {
		return err
	}
	if strings.Contains(err.Error(), pe.Error()) {
		return err
	}
	return fmt.Errorf("%w: %w", pe, err)
}

// Transport errors. Implementations of Transport return these (wrapped or not) for the server's refusals.
const (
	// ErrConflict: the position or id is already taken (one write per log position, head position, item revision,
	// envelope id, pairing id; SY-3). The client refetches and rebases.
	ErrConflict Error = "sync: position or id already taken"
	// ErrSequence: a write does not continue its chain (gap, wrong prev hash, item revision without predecessor).
	ErrSequence Error = "sync: does not continue the chain"
	// ErrNotFound: the object does not exist or is not visible to the caller.
	ErrNotFound Error = "sync: not found"
	// ErrForbidden: the caller lacks the right for the operation.
	ErrForbidden Error = "sync: forbidden"
	// ErrRateLimited: a server-side rate limit refused the request.
	ErrRateLimited Error = "sync: rate limited"
	// ErrTooLarge: an object exceeds the server's size limit.
	ErrTooLarge Error = "sync: object too large"
)

// standIn maps the freshness errors to the stand-ins core/items used before this package existed, so that
// errors.Is(err, items.ErrRollback) keeps working for errors of this package.
var standIn = map[Error]error{ErrRollback: items.ErrRollback, ErrFork: items.ErrFork, ErrMissing: items.ErrMissing}

// Is reports whether e corresponds to target: ErrRollback, ErrFork and ErrMissing match items.ErrRollback,
// items.ErrFork and items.ErrMissing.
func (e Error) Is(target error) bool { return standIn[e] == target }

// classes maps errors of the log and item layers to the errors they represent, in order: the freshness errors of
// this package, and logs.ErrAnchorPending for the head-level stand-in items.ErrAnchorPending (AN-1).
var classes = []struct {
	from error
	to   error
}{
	{items.ErrRollback, ErrRollback},
	{logs.ErrRollback, ErrRollback},
	{items.ErrFork, ErrFork},
	{logs.ErrFork, ErrFork},
	{items.ErrMissing, ErrMissing},
	{items.ErrAnchorPending, logs.ErrAnchorPending},
}

// classify wraps an error of core/logs or core/items so that it also matches the error of this package (or
// logs.ErrAnchorPending) that it represents. Other errors (and nil) are returned unchanged.
func classify(err error) error {
	for _, c := range classes {
		if errors.Is(err, c.from) {
			return fmt.Errorf("%w: %w", c.to, err)
		}
	}
	return err
}
