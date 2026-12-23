package logs

import "fmt"

// Error is the type of the sentinel errors of this package. Callers compare with errors.Is.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Sentinel errors (spec/03-logs.md §2, spec/harness.md "Assertions").
const (
	// ErrMalformed: the entry or a body does not decode strictly, violates its schema, or a type-specific rule
	// (LV-1, LV-3, LV-7, LV-8).
	ErrMalformed Error = "logs: malformed entry"
	// ErrChain: seq or prev do not continue the log (LV-2), or a served sequence has a gap.
	ErrChain Error = "logs: broken hash chain"
	// ErrUnauthorised: the signature set is not exactly an authorised signer set, a kid does not resolve to a
	// signer, or signatures are unsorted or duplicated (LV-4, LV-6, SR-1, SR-4, AL-10, OL-4).
	ErrUnauthorised Error = "logs: unauthorised signer"
	// ErrSignature: a signature by an authorised signer does not verify (LV-5).
	ErrSignature Error = "logs: invalid signature"
	// ErrFork: a served entry at a seq the client already validated has a different hash (FR-2), or a referenced
	// position does not match the client's copy (SR-2, CF-2).
	ErrFork Error = "logs: fork detected"
	// ErrRollback: the served log ends below the client's high-water mark, or a referenced position is beyond the
	// client's validated copy (FR-2).
	ErrRollback Error = "logs: rollback detected"
	// ErrBinding: the authority binding tag of a passkey or recovery authority does not match the presented
	// account (AB-2), or a derived authority does not have the recorded kid (PK-4).
	ErrBinding Error = "logs: authority binding mismatch"
	// ErrAnchorPending: an object signed with a superseded identity has not been anchored yet (AN-1). State after
	// that object is not used.
	ErrAnchorPending Error = "logs: anchor pending"
	// ErrStaleIdentity: objects signed with the account's superseded identity appeared after the pre-rotation
	// position (AN-2).
	ErrStaleIdentity Error = "logs: stale identity"
	// ErrEnvelope: an AK or TK envelope is not bound to an authorised entry of the validated log, has the wrong
	// sender, recipient or context, does not open, or carries an AK that does not match ak_commit (AL-3, AK-3,
	// SC-6, VL-6).
	ErrEnvelope Error = "logs: envelope rejected"
	// ErrTKCommit: a TK in an envelope does not match the tk_commit of its epoch (TK-1, VL-6).
	ErrTKCommit Error = "logs: tk_commit mismatch"
	// ErrUnconfirmed: an unconfirmed device attempted a write (AL-12, UC-2).
	ErrUnconfirmed Error = "logs: device unconfirmed"
	// ErrUnsupportedVersion: a format version outside the allow-list or a min_version above it (LV-1, EV-2, AL-7):
	// the client needs an update. It is checked before signatures, so it does not prove an entry authentic.
	ErrUnsupportedVersion Error = "logs: unsupported version"
	// ErrNotSupported: a feature of a later phase (quorum thresholds above 1, policies, CA, org CA certificates).
	ErrNotSupported Error = "logs: not supported in v1"
	// ErrPendingRotation: the operation is not allowed while a rotation is pending (AL-5).
	ErrPendingRotation Error = "logs: rotation pending"
)

// RuleError names the rule that failed and the seq of the offending entry. It unwraps to its sentinel, so
// errors.Is(err, ErrUnauthorised) works.
type RuleError struct {
	Rule string // rule identifier, for example "AL-4"
	Seq  uint64 // seq of the offending entry (0 if not entry-specific)
	Err  Error  // sentinel
	// Cause is an underlying error (for example crypto.ErrPublicKey or crypto.ErrKeyChanged), or nil.
	Cause error
}

// Error implements the error interface.
func (e *RuleError) Error() string { return fmt.Sprintf("%s (%s, seq %d)", e.Err, e.Rule, e.Seq) }

// Unwrap returns the sentinel and the cause.
func (e *RuleError) Unwrap() []error {
	if e.Cause == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.Cause}
}

// BeyondError is the cause of an ErrRollback for a reference: a signed object names a position of Log beyond the
// client's validated copy. Either the copy is older than the object (the log grew after it was fetched) or the server
// withholds the end of the log; fetching the log once more tells them apart (04 SY-8). A served log that ends below a
// copy or a high-water mark (FR-2) has no such cause. A grant with an identity that the copy of the account's log does
// not hold (ErrMalformed, VL-3) has it too: Ref is then the next position, without a hash.
type BeyondError struct {
	Log LogID
	Ref LogRef
}

// Error implements the error interface.
func (e *BeyondError) Error() string {
	return fmt.Sprintf("logs: position %d is beyond the copy of %s log %s", e.Ref.Seq, e.Log.Kind, e.Log.ID)
}

// fail builds a RuleError.
func fail(rule string, seq uint64, err Error) error {
	return &RuleError{Rule: rule, Seq: seq, Err: err}
}
