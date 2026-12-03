package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Forks of pinned account logs (03 FR-12, OI-189): a served log of a pinned account that does not hold the pin's
// seen position stops the pin (FR-2, fetchPeer). A sync never moves a pin: only the user of this device moves it to
// a served branch that resolves the fork under the conditions of FR-5, checked against the pinned branch A (the
// served entries before the fork point followed by the copy of 07 CS-16), after the fork was shown with the safety
// number (AcceptPeerResolution).

// PeerFork is what a client shows its user before it moves the pin of another account (03 FR-12): the account, the
// first differing seq, both entries there (Served is nil if the served log ends before it) with the authorities of
// the pinned branch that signed them, the heads of both branches, the resolve-fork of the served branch that FR-5
// accepts against the pinned branch and the authorities that signed it (zero and nil when the served branch does not
// resolve the fork), and the safety number of the account and the own one (01 §11).
type PeerFork struct {
	Account        ID
	Seq            uint64
	Own            *logs.Entry
	Served         *logs.Entry
	OwnSigners     []ID
	ServedSigners  []ID
	OwnHead        LogRef
	ServedHead     LogRef
	Resolve        LogRef
	ResolveSigners []ID
	SafetyNumber   string
}

// Resolved reports whether the served branch resolves the fork (FR-5 against the pinned branch).
func (f PeerFork) Resolved() bool { return !isZero(f.Resolve) }

// peerBranch is a compared fork of a pinned account's log: what is shown, and the accepted branch with its
// resolution, or why the served branch does not resolve the fork.
type peerBranch struct {
	view PeerFork
	kept *logs.AccountLog
	res  logs.Resolution
	err  error
}

// peerFork fetches the log of a pinned account from genesis, validates its genesis kid against the pin
// (crypto.ErrKeyChanged, PN-3, before anything else) and the log itself (LV, AL) and compares it with the pin and the
// copy (07 CS-16): ErrInvalid for the own account or when the served log holds the pin's position (no fork),
// ErrNotFound for an account that is not pinned, ErrNoCopy without a copy or for a fork before its first entry. The
// pinned branch A is the served entries before the fork point followed by the copy from there on; the served branch
// resolves the fork when logs.AccountLog.Resolve accepts it against A (FR-5).
func (e *Engine) peerFork(ctx context.Context, w *ClientState, account ID) (peerBranch, error) {
	if account == e.ownAccount() {
		return peerBranch{}, ErrInvalid
	}
	pin, ok := lookup(w.Peers, account[:], pinKey)
	if !ok {
		return peerBranch{}, ErrNotFound
	}
	served, err := e.fetchLog(ctx, accountLog(account), 0)
	if err != nil {
		return peerBranch{}, err
	}
	if err := checkGenesis(account, served, pin, true); err != nil {
		return peerBranch{}, err // a key change comes first (PN-3)
	}
	// The served branch replays before anything of it is shown: its entries and signers are not made up.
	b, err := logs.ReplayAccount(account, served)
	if err != nil {
		return peerBranch{}, classify(err)
	}
	if contains(b, pin.Seen) == nil {
		return peerBranch{}, ErrInvalid
	}
	copied := copyOf(w, accountLog(account))
	if copied == nil {
		return peerBranch{}, ErrNoCopy
	}
	// The copy ends at the pin's position (CS-16), which the served log does not hold: it diverges.
	f, _, err := logs.Divergence(copied, served)
	if err != nil {
		return peerBranch{}, errors.Join(ErrNoCopy, err)
	}
	// The served entries before f are the copy's predecessors (Divergence: the copy chains onto them) and the copy's
	// entries were validated when the pin moved to them.
	a, _ := logs.ReplayAccount(account, slices.Concat(served[:f], copied[f-copied[0].Seq:]))
	own, _ := a.Entry(f)
	pb := peerBranch{view: PeerFork{Account: account, Seq: f, Own: own, OwnSigners: signers(a, own),
		OwnHead: pin.Seen, ServedHead: b.Head(), SafetyNumber: crypto.SafetyNumber(e.ownGenesis(), pin.Account.Genesis)}}
	if en, ok := b.Entry(f); ok { // the served log may end before f (a rollback)
		pb.view.Served = en
		pb.view.ServedSigners = signers(a, en)
	}
	res, err := a.Resolve(served)
	if err != nil {
		pb.err = classify(err)
		return pb, nil
	}
	// a is the served branch now (its entries before f are A's).
	rf, _ := a.Entry(res.Resolve.Seq)
	pb.view.Resolve, pb.view.ResolveSigners = res.Resolve, signers(a, rf)
	pb.kept, pb.res = a, res
	return pb, nil
}

// PeerForkOf shows a fork of a pinned account's log without changing anything (03 FR-12): the errors of peerFork;
// PeerFork.Resolved tells whether the served branch resolves it.
func (e *Engine) PeerForkOf(ctx context.Context, account ID) (PeerFork, error) {
	var out PeerFork
	err := e.run(ctx, func(w *ClientState) error {
		pb, err := e.peerFork(ctx, w, account)
		out = pb.view
		return err
	})
	return out, err
}

// AcceptPeerResolution lets the user of this device move the pin of another account to the branch the server serves
// when that branch resolves a fork of the account's log (03 FR-12): the errors of peerFork; logs.ErrFork (before the
// user is asked) when the served branch does not resolve the fork against the pinned branch under FR-5; confirm is
// asked with the fork and the safety number (ErrDeclined on no). The pin keeps its state; its position and copy move
// to the served head, the switch is recorded (Switch with the account log), the head state of every vault whose
// chain records a position of the account on the abandoned branch is dropped (FR-10) and later syncs drop the
// account's abandoned entries from org and vault logs (FR-9). The transparency side is AcknowledgePeerSwitch.
func (e *Engine) AcceptPeerResolution(ctx context.Context, account ID, confirm func(PeerFork) bool) error {
	return e.run(ctx, func(w *ClientState) error {
		pb, err := e.peerFork(ctx, w, account)
		if err != nil {
			return err
		}
		if pb.err != nil {
			return pb.err
		}
		if !confirm(pb.view) {
			return ErrDeclined
		}
		e.movePin(w, account, pb.kept, pb.res)
		return nil
	})
}

// movePin moves the pin of an account to an accepted branch (FR-12): position, copy, switch record, in-memory copy
// and the head states written on the abandoned branch (FR-10).
func (e *Engine) movePin(w *ClientState, account ID, kept *logs.AccountLog, res logs.Resolution) {
	pin, _ := lookup(w.Peers, account[:], pinKey) // peerFork found it
	pin.Seen = kept.Head()
	w.Peers = upsert(w.Peers, pin, pinKey)
	id := accountLog(account)
	setCopy(w, id, kept.Entries())
	w.Switches = append(w.Switches, Switch{Abandoned: res.Abandoned, Resolve: res.Resolve, At: e.now(), Log: &id})
	e.peers[account] = &LogReplica{l: kept}
	e.dropAbandonedHeads(w, account, res.Abandoned.Seq)
}
