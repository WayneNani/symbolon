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
// position. Head is the field head of a vault-log entry (03 §5.1; zero: the entry has none): the server stores the entry
// only while the head chain ends exactly there (SY-10, ErrConflict).
type Append struct {
	Seq   uint64
	Prev  *Hash
	Hash  Hash
	Bytes []byte
	Head  logs.HeadBinding
}

// HeadAppend is the next head record of a vault (04 §2, SY-5): seq, the head hash of seq − 1 (nil for the first
// head), the head hash, the encoded HeadRecord and the vault-log position that the head names (vault_log.seq), which the
// server compares with the stored entries that name a head (SY-10, ErrConflict).
type HeadAppend struct {
	Seq    uint64
	LogSeq uint64
	Prev   *Hash
	Hash   Hash
	Record []byte
}

// BlobRef names a stored item revision by its triple (04 SY-6): the server stores blobs by content, so several
// blobs (race losers, SY-3) may share item and revision number; Hash selects one.
type BlobRef struct {
	Item ID
	Rev  uint64
	Hash Hash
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

// Membership is a vault or org in which the server lists the own account, with the server-side role. It is a hint
// for discovery: the client trusts only its validated vault and org logs.
type Membership struct {
	ID   ID
	Role string
}

// OrgInvite is an invitation to an org as the server lists it to the org's admins: its id and, once redeemed, the
// account that redeemed it (zero while open).
type OrgInvite struct {
	ID         ID
	RedeemedBy ID
}

// HeadPage is the answer to GetHeads: the encoded head records in order, and number and hash of the last one as the
// server states them (End, zero without a record). The server compares entries with the values it states (SY-10): they
// were given by the writer of the head and need not be those of the record. A transport that reads a copy instead of a
// server cannot know the end of the chain: it says why in Copy, and no entry may name that end.
type HeadPage struct {
	Records [][]byte
	End     logs.HeadBinding
	Copy    error
}

// end returns the stated end of the chain of a page that reaches it: the empty chain without a record.
func (p HeadPage) end() logs.HeadBinding {
	if len(p.Records) == 0 {
		return logs.NoHead()
	}
	return p.End
}

type againKey struct{}

// Again marks a read that has to reach the server: a transport that holds answers of a sync (SY-11) passes them over.
// The engine uses it wherever a rule fetches something once more (SY-8).
func Again(ctx context.Context) context.Context { return context.WithValue(ctx, againKey{}, true) }

// ReadsAgain reports whether ctx is marked by Again.
func ReadsAgain(ctx context.Context) bool { return ctx.Value(againKey{}) != nil }

// AheadTransport is a transport that can send the reads of a sync (SY-11) or the steps of a change (SY-12) in one request.
type AheadTransport interface {
	Transport
	// Ahead calls plan, whose requests find nothing and are not sent, sends all of them at once and holds the answers
	// for the same requests until end is called. The server does the writes in order, all or none, and then answers the
	// reads. ErrConflict means that it did none because one lost a race. Any other error is a server that cannot be
	// reached: the writes may have been done. If the server refused one for another reason, there is no error, and the
	// requests that follow find out why.
	Ahead(ctx context.Context, plan func(context.Context)) (end func(), err error)
}

// Transport is the only way a client reaches a server (spec/harness.md). Every payload is opaque bytes; nothing a
// Transport returns is trusted. The Connect client (core/client, contract in api/) and the harness (testing/harness) implement it.
// A Transport is bound to one authenticated session of one account; operations marked public work without one.
// Refusals are the transport errors of this package (ErrConflict, ErrSequence, ErrNotFound, ErrForbidden,
// ErrRateLimited, ErrTooLarge). List results are complete (implementations follow server pages).
type Transport interface {
	// GetLog returns the encoded entries of a log from seq from on: the own account log, another account's log
	// (co-members and authors only), an org log (members) or a vault log (members).
	GetLog(ctx context.Context, log logs.LogID, from uint64) ([][]byte, error)
	// AppendLog appends an entry to the own account log, an org log (org admins) or a vault log (vault admins). An entry that
	// the log holds already is a repeated request and no error.
	AppendLog(ctx context.Context, log logs.LogID, e Append) error

	// CreateVault registers a vault id with the caller as owner.
	CreateVault(ctx context.Context, vault ID) error
	// GetHeads returns the head records of a vault from seq from on.
	GetHeads(ctx context.Context, vault ID, from uint64) (HeadPage, error)
	// PutHead appends the next head record of a vault (writers).
	PutHead(ctx context.Context, vault ID, h HeadAppend) error
	// GetBlobs returns the requested item revisions that exist, matched by item, revision and blob hash; a missing
	// one is absent.
	GetBlobs(ctx context.Context, vault ID, refs []BlobRef) ([]BlobData, error)
	// PutBlobs stores item revisions (writers) under their content hashes: rev 0 starts an item, rev n needs a blob at
	// rev n − 1; the same bytes again are ErrConflict (04 SY-6). After an error some of them may be stored.
	PutBlobs(ctx context.Context, vault ID, blobs ...BlobData) error

	// PutEnvelope stores an envelope or wrap of the own account and returns its cursor.
	PutEnvelope(ctx context.Context, e Envelope) (uint64, error)
	// GetEnvelopes returns the own account's envelopes for one recipient tag after a cursor.
	GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]Envelope, error)
	// FetchRecovery returns the recovery material of the account with the given handle (public, rate limited).
	FetchRecovery(ctx context.Context, handle string) (RecoveryMaterial, error)

	// OpenPairingWindow opens the own account's pairing window for 10 minutes (05 PR-11): an existing device calls it
	// when the user starts adding a device, before the new device uploads its request.
	OpenPairingWindow(ctx context.Context) error
	// CreatePairing stores a pairing request {u, mac} under pid for the account (public; 05 §3 step 2) and returns
	// the poll token. Without an open pairing window of the account the server refuses it (ErrForbidden, PR-11).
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

	// Sharing (phase 2, 05 §8, §9). Memberships are the server's access mirror, which clients maintain from the
	// entries they append; the server cannot check them.

	// ListVaults returns the vaults in which the server lists the own account.
	ListVaults(ctx context.Context) ([]Membership, error)
	// SetVaultMember sets an account's server-side role in a vault the caller administers ("" removes it). A new
	// member must share an org with the caller. logSeq is the position in the vault log that the role comes from: the
	// server refuses one beyond the last stored entry and one before the account's last accepted change (RV-9,
	// ErrConflict).
	SetVaultMember(ctx context.Context, vault, account ID, role string, logSeq uint64) error
	// ListVaultMembers returns the server-side roles in a vault the caller administers, by account.
	ListVaultMembers(ctx context.Context, vault ID) ([]Membership, error)
	// PutVaultEnvelope stores a TK envelope for a member account of a vault (vault admins); logSeq is the seq of the
	// grant or rotate it belongs to (a hint).
	PutVaultEnvelope(ctx context.Context, vault, account ID, logSeq uint64, payload []byte) (uint64, error)
	// GetVaultEnvelopes returns the TK envelopes addressed to the own account, in a machine session to the machine, in
	// a vault after a cursor.
	GetVaultEnvelopes(ctx context.Context, vault ID, after uint64) ([]Envelope, error)
	// PutMachineEnvelope stores a TK envelope for a machine granted the vault (vault admins).
	PutMachineEnvelope(ctx context.Context, vault, machine ID, logSeq uint64, payload []byte) (uint64, error)
	// CreateOrg registers an org id with the caller as owner (before the org genesis is appended).
	CreateOrg(ctx context.Context, org ID) error
	// ListOrgs returns the orgs in which the server lists the own account.
	ListOrgs(ctx context.Context) ([]Membership, error)
	// SetOrgMember changes the server-side role of a current org member ("" removes it; org admins).
	SetOrgMember(ctx context.Context, org, account ID, role string) error
	// CreateOrgInvite stores an invitation: the hash H(LABEL("org-invite") ‖ secret) of the secret the inviter
	// hands to the invitee out of band (org admins).
	CreateOrgInvite(ctx context.Context, org, invite ID, tokenHash Hash) error
	// RedeemOrgInvite redeems an invitation with its secret; the own account becomes a server-side org member.
	RedeemOrgInvite(ctx context.Context, org ID, secret []byte) error
	// ListOrgInvites returns the open and recently redeemed invitations of an org (org admins).
	ListOrgInvites(ctx context.Context, org ID) ([]OrgInvite, error)

	// Proposal relay (QU-5, 13 QR-2): proposals and approvals outside the org log, for the org's owners and admins.

	// PutOrgProposal stores an encoded relay proposal under its id; expires is the proposer's expiry (a hint for
	// the server's clean-up).
	PutOrgProposal(ctx context.Context, org, proposal ID, payload []byte, expires uint64) error
	// PutOrgApproval stores the caller's approval of a stored proposal (replacing an earlier one of the caller).
	PutOrgApproval(ctx context.Context, org, proposal ID, payload []byte) error
	// ListOrgProposals returns the stored proposals of an org with their approvals.
	ListOrgProposals(ctx context.Context, org ID) ([]RelayedProposal, error)
	// DeleteOrgProposal removes a stored proposal and its approvals.
	DeleteOrgProposal(ctx context.Context, org, proposal ID) error
}

// RelayedProposal is a proposal as the relay lists it (13 QR-2): nothing in it is trusted (QR-4).
type RelayedProposal struct {
	ID        ID
	Payload   []byte
	Approvals []RelayedApproval
}

// RelayedApproval is an approval as the relay lists it: the account that uploaded it (a hint) and its encoding.
type RelayedApproval struct {
	Account ID
	Payload []byte
}
