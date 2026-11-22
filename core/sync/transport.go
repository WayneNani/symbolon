package sync

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
)

// Identifiers and positions of the log layer, re-exported for brevity. core/items uses types with the same
// underlying representation; the adapters convert.
type (
	// ID is a random 16-byte identifier.
	ID = logs.ID
	// Hash is a 32-byte hash.
	Hash = logs.Hash
	// LogRef is a log position.
	LogRef = logs.LogRef
)

// Append is one log entry to append (03 §1): seq, the entry hash of seq − 1 (nil for the genesis), the entry hash
// and the canonical encoding. The server stores the hashes as given and enforces only continuity and one entry per
// position.
type Append struct {
	Seq   uint64
	Prev  *Hash
	Hash  Hash
	Bytes []byte
}

// HeadAppend is the next head record of a vault (04 §2, SY-5): seq, the head hash of seq − 1 (nil for the first
// head), the head hash and the encoded HeadRecord.
type HeadAppend struct {
	Seq    uint64
	Prev   *Hash
	Hash   Hash
	Record []byte
}

// BlobRef names an item revision.
type BlobRef struct {
	Item ID
	Rev  uint64
}

// BlobData is a stored item revision.
type BlobData struct {
	Item  ID
	Rev   uint64
	Bytes []byte
}

// Envelope is an SC envelope or a wrap stored under an opaque recipient tag (the recipient authority's kid for SC
// envelopes, "wrap/<kind>" for wraps). LogSeq is the account-log position an envelope names (AK-3), if any. Cursor
// is the server's position of the envelope (set on fetch).
type Envelope struct {
	ID        ID
	Recipient []byte
	LogSeq    *uint64
	Payload   []byte
	Cursor    uint64
}

// RecoveryMaterial is what an unauthenticated recovery client receives (05 §4 step 2): the account id, its log and
// the newest envelope per recovery authority.
type RecoveryMaterial struct {
	Account   ID
	Entries   [][]byte
	Envelopes []Envelope
}

// Transport is the only way a client reaches a server (spec/harness.md). Every payload is opaque bytes; nothing a
// Transport returns is trusted. The Connect client (core/client, contract in api/) and the harness (testing/harness) implement it.
// A Transport is bound to one authenticated session of one account; operations marked public work without one.
// Refusals are the transport errors of this package (ErrConflict, ErrSequence, ErrNotFound, ErrForbidden,
// ErrRateLimited, ErrTooLarge). List results are complete (implementations follow server pages).
type Transport interface {
	// GetLog returns the encoded entries of a log from seq from on (account, org or vault log).
	GetLog(ctx context.Context, log logs.LogID, from uint64) ([][]byte, error)
	// AppendLog appends an entry to the own account log or to a vault log (vault admins).
	AppendLog(ctx context.Context, log logs.LogID, e Append) error

	// CreateVault registers a vault id with the caller as owner.
	CreateVault(ctx context.Context, vault ID) error
	// GetHeads returns the encoded head records of a vault from seq from on.
	GetHeads(ctx context.Context, vault ID, from uint64) ([][]byte, error)
	// PutHead appends the next head record of a vault (writers).
	PutHead(ctx context.Context, vault ID, h HeadAppend) error
	// GetBlobs returns the requested item revisions that exist; a missing one is absent.
	GetBlobs(ctx context.Context, vault ID, refs []BlobRef) ([]BlobData, error)
	// PutBlob stores an item revision (writers): rev 0 starts an item, rev n needs rev n − 1.
	PutBlob(ctx context.Context, vault ID, b BlobData) error

	// PutEnvelope stores an envelope or wrap of the own account and returns its cursor.
	PutEnvelope(ctx context.Context, e Envelope) (uint64, error)
	// GetEnvelopes returns the own account's envelopes for one recipient tag after a cursor.
	GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]Envelope, error)
	// FetchRecovery returns the recovery material of the account with the given handle (public, rate limited).
	FetchRecovery(ctx context.Context, handle string) (RecoveryMaterial, error)

	// CreatePairing stores a pairing request {u, mac} under pid for the account (public; 05 §3 step 2) and returns
	// the poll token.
	CreatePairing(ctx context.Context, pid, account ID, request []byte) ([]byte, error)
	// GetPairingRequest returns an open pairing request of the own account.
	GetPairingRequest(ctx context.Context, pid ID) ([]byte, error)
	// CompletePairing stores the response to a pairing request, once.
	CompletePairing(ctx context.Context, pid ID, response []byte) error
	// TakePairingResponse returns the response once it exists (ready) and deletes the session (public, needs the
	// poll token).
	TakePairingResponse(ctx context.Context, pid ID, poll []byte) (bool, []byte, error)
	// CreateConfirmation stores a head-confirmation request under cid (05 §3.1 step 1) and returns the poll token.
	CreateConfirmation(ctx context.Context, cid ID, request []byte) ([]byte, error)
	// GetConfirmationRequest returns an open confirmation request of the own account.
	GetConfirmationRequest(ctx context.Context, cid ID) ([]byte, error)
	// CompleteConfirmation stores the response to a confirmation request, once.
	CompleteConfirmation(ctx context.Context, cid ID, response []byte) error
	// TakeConfirmationResponse returns the response once it exists and deletes the session.
	TakeConfirmationResponse(ctx context.Context, cid ID, poll []byte) (bool, []byte, error)

	// PutGossip stores a gossip record of the own account (07 §7).
	PutGossip(ctx context.Context, record []byte) error
	// GetGossip returns the gossip records of the own account.
	GetGossip(ctx context.Context) ([][]byte, error)
}
