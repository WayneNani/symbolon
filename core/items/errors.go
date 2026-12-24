package items

// Error is the type of every sentinel error of this package. Values are constants; compare them with errors.Is.
// Messages never contain item content or key material.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrIntegrity reports a failed integrity check of a blob, head, attachment chunk or padding.
	ErrIntegrity Error = "items: integrity check failed"
	// ErrEpoch reports a revision whose epoch differs from the current epoch at its vault-log position (IT-6).
	ErrEpoch Error = "items: revision under a wrong epoch"
	// ErrUnknownFormat reports an object that is not a known v1 format, or a plaintext outside the item schema.
	ErrUnknownFormat Error = "items: unknown format"
	// ErrRollback reports a head chain that goes backwards (HD-2, HD-4, HD-6).
	ErrRollback Error = "items: rollback"
	// ErrFork reports a head that does not extend the last accepted head (HD-2) or contradicts a barrier (HD-11).
	ErrFork Error = "items: fork"
	// ErrMissing reports a blob or head that the server withholds (HD-7, HD-11).
	ErrMissing Error = "items: missing blob or head"
	// ErrAnchorPending reports a head signed by a superseded identity that no later head of the same author in the
	// chain anchors (AN-1). Stand-in for logs.ErrAnchorPending at the head-chain level.
	ErrAnchorPending Error = "items: head by a superseded identity is not anchored"
	// ErrInvalid reports invalid input from the caller when writing.
	ErrInvalid Error = "items: invalid input"
)
