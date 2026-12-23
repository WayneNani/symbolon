package sync

import (
	"context"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// EmergencySeen is an emergency request this holder validated as a trustee (07 §2 emergency, spec 12 EA-14): the
// request hash, the owner and emergency authority it names, the first sight on the holder's own clock and whether
// the holder released its share for it. The waiting period counts from Seen; nothing the server says changes it.
type EmergencySeen struct {
	Request   Hash   `cbor:"request"`
	Owner     ID     `cbor:"owner"`
	Authority ID     `cbor:"authority"`
	Seen      uint64 `cbor:"seen"`
	Released  bool   `cbor:"released"`
}

func emergencyKey(s EmergencySeen) []byte { return s.Request[:] }

// PeerLog returns another account's log, fetched and validated against its pin (genesis kid, PN-3; rollback and
// fork against the seen position, FR-2). An account seen for the first time is recorded as seen (PN-1).
func (e *Engine) PeerLog(ctx context.Context, account ID) (*logs.AccountLog, error) {
	if account == e.ownAccount() {
		return nil, ErrInvalid
	}
	var l *logs.AccountLog
	err := e.run(ctx, func(*ClientState) error {
		p, err := e.peer(account)
		l = p
		return err
	})
	return l, err
}

// Identities returns the own account's identities, the current one first and then every superseded one whose wrap
// opens under an AK the device holds (for envelopes sealed to an older identity, 12 EA-8).
func (e *Engine) Identities(ctx context.Context, d *account.Device) ([]*crypto.AuthorityKeys, error) {
	ids := &identities{e: e, d: d, ctx: ctx}
	if err := ids.load(); err != nil {
		return nil, err
	}
	return ids.list, nil
}

// SeeEmergency records the first sight of a validated request (12 EA-14) and returns the record: an existing record
// is returned unchanged (never moved earlier, never reset), a new one gets the holder's clock and is persisted
// before it is returned.
func (e *Engine) SeeEmergency(ctx context.Context, request Hash, owner, authority ID) (EmergencySeen, error) {
	var rec EmergencySeen
	err := e.run(ctx, func(w *ClientState) error {
		if r, ok := lookup(w.Emergency, request[:], emergencyKey); ok {
			rec = r
			return nil
		}
		rec = EmergencySeen{Request: request, Owner: owner, Authority: authority, Seen: e.now()}
		w.Emergency = upsert(w.Emergency, rec, emergencyKey)
		return nil
	})
	return rec, err
}

// EmergencyReleased marks a recorded request as released (12 EA-18). An unknown request is ErrNotFound.
func (e *Engine) EmergencyReleased(ctx context.Context, request Hash) error {
	return e.run(ctx, func(w *ClientState) error {
		r, ok := lookup(w.Emergency, request[:], emergencyKey)
		if !ok {
			return ErrNotFound
		}
		r.Released = true
		w.Emergency = upsert(w.Emergency, r, emergencyKey)
		return nil
	})
}

// Emergency returns the record of a request, if the holder has seen it.
func (e *Engine) Emergency(request Hash) (EmergencySeen, bool) {
	return lookup(e.st.Emergency, request[:], emergencyKey)
}

// EmergencyShareUpload is one trustee's share envelope of a setup (12 EA-7).
type EmergencyShareUpload struct {
	Trustee  ID
	Index    uint64
	Envelope []byte
}

// EmergencySetup is what the owner's client stores at the server for an emergency authority (12 EA-7).
type EmergencySetup struct {
	Authority ID
	Threshold uint64
	Wait      uint64 // seconds
	Shares    []EmergencyShareUpload
}

// EmergencyShare is a share envelope addressed to the caller as a trustee, with the server's copy of the
// parameters (clients use the ones of the validated account log).
type EmergencyShare struct {
	Owner     ID
	Authority ID
	Index     uint64
	Envelope  []byte
	Threshold uint64
	Wait      uint64
}

// EmergencyRequest is a request as the server lists it. Created (Unix seconds) and Vetoed are server claims.
type EmergencyRequest struct {
	ID        ID
	Owner     ID
	Authority ID
	Requester ID
	Request   []byte
	Created   uint64
	Vetoed    bool
	Wait      uint64
}

// EmergencyShareList is a listing of share envelopes. Truncated: the server announced more than the transport reads.
type EmergencyShareList struct {
	Shares    []EmergencyShare
	Truncated bool
}

// EmergencyRequestList is a listing of requests, those against the caller's own setups first. OwnTruncated and
// Truncated: the server announced more requests against the caller's setups, or against setups the caller holds a
// share of, than the transport reads (12 EA-32).
type EmergencyRequestList struct {
	Requests                []EmergencyRequest
	OwnTruncated, Truncated bool
}

// EmergencyRelease is a release envelope of one of the caller's requests.
type EmergencyRelease struct {
	Trustee  ID
	Index    uint64
	Envelope []byte
}

// EmergencyTransport is the server's EmergencyService (12 §8). Everything it returns is untrusted; clients check it
// with core/emergency against validated logs.
type EmergencyTransport interface {
	CreateEmergencySetup(ctx context.Context, s EmergencySetup) error
	DeleteEmergencySetup(ctx context.Context, authority ID) error
	// ListEmergencyShares lists the shares of one owner's setups, or of every owner's (the zero ID).
	ListEmergencyShares(ctx context.Context, owner ID) (EmergencyShareList, error)
	CreateEmergencyRequest(ctx context.Context, id, owner, authority ID, request []byte) (uint64, error)
	ListEmergencyRequests(ctx context.Context) (EmergencyRequestList, error)
	VetoEmergencyRequest(ctx context.Context, id ID) error
	PutEmergencyRelease(ctx context.Context, id ID, envelope []byte) error
	ListEmergencyReleases(ctx context.Context, id ID) ([]EmergencyRelease, error)
}
