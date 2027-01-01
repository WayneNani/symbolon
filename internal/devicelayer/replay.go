package devicelayer

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Replay serves an offline copy to an engine (07 CS-18): the reads answer from the copy, every other call fails with
// ErrOffline, so the engine that runs over it writes nothing to a server. A log, vault or vault list the copy does
// not hold is ErrOffline as well, which the engine treats like an unreachable server for that object; an envelope
// key the copy lacks has no envelopes.
type Replay struct {
	f *offlineFile
}

func (r *Replay) log(id logs.LogID) (*offlineLog, bool) {
	i := slices.IndexFunc(r.f.Logs, func(l offlineLog) bool { return l.Log == id })
	if i < 0 {
		return nil, false
	}
	return &r.f.Logs[i], true
}

func (r *Replay) head(vault logs.ID) (*offlineHead, bool) {
	i := slices.IndexFunc(r.f.Heads, func(h offlineHead) bool { return h.Vault == vault })
	if i < 0 {
		return nil, false
	}
	return &r.f.Heads[i], true
}

// envelopesOf returns the copied envelopes of a key; a key the copy lacks has none (envelopes only add keys: one
// that is missing leaves an object unreadable, as a server that withholds it).
func envelopesOf(list []offlineEnvelopes, key []byte, after uint64) []sync.Envelope {
	i := slices.IndexFunc(list, func(e offlineEnvelopes) bool { return bytes.Equal(e.Key, key) })
	if i < 0 {
		return []sync.Envelope{}
	}
	return servedEnvelopes(list[i].Envelopes, after)
}

// GetLog implements sync.Transport: the copied entries from seq from on.
func (r *Replay) GetLog(_ context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	l, ok := r.log(id)
	if !ok {
		return nil, ErrOffline
	}
	out := [][]byte{}
	for i, b := range l.Entries {
		if uint64(i) >= from {
			out = append(out, slices.Clone(b))
		}
	}
	return out, nil
}

// GetHeads implements sync.Transport: the accepted head record, if it is at or after from. No entry names the end of a copy
// (04 HD-12).
func (r *Replay) GetHeads(_ context.Context, vault logs.ID, from uint64) (sync.HeadPage, error) {
	h, ok := r.head(vault)
	if !ok {
		return sync.HeadPage{}, ErrOffline
	}
	if h.Seq < from {
		return sync.HeadPage{Copy: ErrOffline}, nil
	}
	return sync.HeadPage{Records: [][]byte{slices.Clone(h.Record)}, Copy: ErrOffline}, nil
}

// GetBlobs implements sync.Transport: the copied blobs among refs, by content hash (a blob the copy lacks is
// omitted, as a server omits a missing one; the engine checks item and revision of every blob, HD-7). They are not cloned:
// nobody changes the bytes of a blob.
func (r *Replay) GetBlobs(_ context.Context, vault logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	h, ok := r.head(vault)
	if !ok {
		return nil, ErrOffline
	}
	byHash := map[sync.Hash]offlineBlob{}
	for _, b := range h.Blobs {
		byHash[sync.Hash(crypto.Hash(b.Bytes))] = b
	}
	out := []sync.BlobData{}
	for _, ref := range refs {
		if b, ok := byHash[ref.Hash]; ok {
			out = append(out, sync.BlobData{Item: b.Item, Rev: b.Rev, Bytes: b.Bytes})
		}
	}
	return out, nil
}

// GetEnvelopes implements sync.Transport.
func (r *Replay) GetEnvelopes(_ context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	return envelopesOf(r.f.Envelopes, recipient, after), nil
}

// GetVaultEnvelopes implements sync.Transport.
func (r *Replay) GetVaultEnvelopes(_ context.Context, vault logs.ID, after uint64) ([]sync.Envelope, error) {
	return envelopesOf(r.f.VaultEnvelopes, vault[:], after), nil
}

// ListVaults implements sync.Transport.
func (r *Replay) ListVaults(context.Context) ([]sync.Membership, error) {
	if !r.f.HasVaults {
		return nil, ErrOffline
	}
	out := []sync.Membership{}
	for _, m := range r.f.Vaults {
		out = append(out, sync.Membership{ID: m.ID, Role: m.Role})
	}
	return out, nil
}

// The rest of sync.Transport and sync.RevocationTransport: offline, nothing reaches a server.

// AppendLog implements sync.Transport.
func (*Replay) AppendLog(context.Context, logs.LogID, sync.Append) error { return ErrOffline }

// CreateVault implements sync.Transport.
func (*Replay) CreateVault(context.Context, logs.ID) error { return ErrOffline }

// PutHead implements sync.Transport.
func (*Replay) PutHead(context.Context, logs.ID, sync.HeadAppend) error { return ErrOffline }

// PutBlobs implements sync.Transport.
func (*Replay) PutBlobs(context.Context, logs.ID, ...sync.BlobData) error { return ErrOffline }

// PutEnvelope implements sync.Transport.
func (*Replay) PutEnvelope(context.Context, sync.Envelope) (uint64, error) { return 0, ErrOffline }

// FetchRecovery implements sync.Transport.
func (*Replay) FetchRecovery(context.Context, string) (sync.RecoveryMaterial, error) {
	return sync.RecoveryMaterial{}, ErrOffline
}

// OpenPairingWindow implements sync.Transport.
func (*Replay) OpenPairingWindow(context.Context) error { return ErrOffline }

// CreatePairing implements sync.Transport.
func (*Replay) CreatePairing(context.Context, logs.ID, logs.ID, []byte) ([]byte, error) {
	return nil, ErrOffline
}

// GetPairingRequest implements sync.Transport.
func (*Replay) GetPairingRequest(context.Context, logs.ID) ([]byte, error) { return nil, ErrOffline }

// CompletePairing implements sync.Transport.
func (*Replay) CompletePairing(context.Context, logs.ID, []byte) error { return ErrOffline }

// TakePairingResponse implements sync.Transport.
func (*Replay) TakePairingResponse(context.Context, logs.ID, []byte) (bool, []byte, error) {
	return false, nil, ErrOffline
}

// CreateConfirmation implements sync.Transport.
func (*Replay) CreateConfirmation(context.Context, logs.ID, []byte) ([]byte, error) {
	return nil, ErrOffline
}

// GetConfirmationRequest implements sync.Transport.
func (*Replay) GetConfirmationRequest(context.Context, logs.ID) ([]byte, error) {
	return nil, ErrOffline
}

// CompleteConfirmation implements sync.Transport.
func (*Replay) CompleteConfirmation(context.Context, logs.ID, []byte) error { return ErrOffline }

// TakeConfirmationResponse implements sync.Transport.
func (*Replay) TakeConfirmationResponse(context.Context, logs.ID, []byte) (bool, []byte, error) {
	return false, nil, ErrOffline
}

// PutGossip implements sync.Transport.
func (*Replay) PutGossip(context.Context, []byte) error { return ErrOffline }

// GetGossip implements sync.Transport.
func (*Replay) GetGossip(context.Context) ([][]byte, error) { return nil, ErrOffline }

// ListVaultMembers implements sync.Transport.
func (*Replay) ListVaultMembers(context.Context, logs.ID) ([]sync.Membership, error) {
	return nil, ErrOffline
}

// SetVaultMember implements sync.Transport.
func (*Replay) SetVaultMember(context.Context, logs.ID, logs.ID, string, uint64) error {
	return ErrOffline
}

// PutVaultEnvelope implements sync.Transport.
func (*Replay) PutVaultEnvelope(context.Context, logs.ID, logs.ID, uint64, []byte) (uint64, error) {
	return 0, ErrOffline
}

// PutMachineEnvelope implements sync.Transport.
func (*Replay) PutMachineEnvelope(context.Context, logs.ID, logs.ID, uint64, []byte) (uint64, error) {
	return 0, ErrOffline
}

// CreateOrg implements sync.Transport.
func (*Replay) CreateOrg(context.Context, logs.ID) error { return ErrOffline }

// ListOrgs implements sync.Transport.
func (*Replay) ListOrgs(context.Context) ([]sync.Membership, error) { return nil, ErrOffline }

// SetOrgMember implements sync.Transport.
func (*Replay) SetOrgMember(context.Context, logs.ID, logs.ID, string) error { return ErrOffline }

// CreateOrgInvite implements sync.Transport.
func (*Replay) CreateOrgInvite(context.Context, logs.ID, logs.ID, sync.Hash) error { return ErrOffline }

// RedeemOrgInvite implements sync.Transport.
func (*Replay) RedeemOrgInvite(context.Context, logs.ID, []byte) error { return ErrOffline }

// ListOrgInvites implements sync.Transport.
func (*Replay) ListOrgInvites(context.Context, logs.ID) ([]sync.OrgInvite, error) {
	return nil, ErrOffline
}

// PutOrgProposal implements sync.Transport.
func (*Replay) PutOrgProposal(context.Context, logs.ID, logs.ID, []byte, uint64) error {
	return ErrOffline
}

// PutOrgApproval implements sync.Transport.
func (*Replay) PutOrgApproval(context.Context, logs.ID, logs.ID, []byte) error { return ErrOffline }

// ListOrgProposals implements sync.Transport.
func (*Replay) ListOrgProposals(context.Context, logs.ID) ([]sync.RelayedProposal, error) {
	return nil, ErrOffline
}

// DeleteOrgProposal implements sync.Transport.
func (*Replay) DeleteOrgProposal(context.Context, logs.ID, logs.ID) error { return ErrOffline }

// RevokeAuthority implements sync.RevocationTransport.
func (*Replay) RevokeAuthority(context.Context, logs.ID) error { return ErrOffline }
