package client

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Access requests (spec/15 §4, AccessService). Everything the server returns is untrusted; the engine decodes and
// checks every request against validated logs (AR-3).

var _ sync.AccessTransport = (*Session)(nil)

// maxAccessListed bounds the requests of one listing (the server keeps at most 32 live requests per vault).
const maxAccessListed = 32

// PutAccessRequest implements sync.AccessTransport.
func (s *Session) PutAccessRequest(ctx context.Context, vault, id sync.ID, request []byte, expires uint64) error {
	_, err := unary(ctx, s, s.svc.access.PutAccessRequest, &symbolonv1.PutAccessRequestRequest{VaultId: vault[:],
		RequestId: id[:], Request: request, ExpiresAt: timestamppb.New(time.Unix(int64(min(expires, maxUnix)), 0))})
	return err
}

// ListAccessRequests implements sync.AccessTransport.
func (s *Session) ListAccessRequests(ctx context.Context, vault sync.ID) ([]sync.AccessRecord, error) {
	r, err := unary(ctx, s, s.svc.access.ListAccessRequests, &symbolonv1.ListAccessRequestsRequest{VaultId: vault[:]})
	if err != nil {
		return nil, err
	}
	return accessRecords(r.GetRequests())
}

// ListOwnAccessRequests implements sync.AccessTransport.
func (s *Session) ListOwnAccessRequests(ctx context.Context) ([]sync.AccessRecord, error) {
	r, err := unary(ctx, s, s.svc.access.ListOwnAccessRequests, &symbolonv1.ListOwnAccessRequestsRequest{})
	if err != nil {
		return nil, err
	}
	return accessRecords(r.GetRequests())
}

// accessRecords converts listed requests; more than maxAccessListed or a malformed id is ErrProtocol.
func accessRecords(list []*symbolonv1.AccessRequest) ([]sync.AccessRecord, error) {
	if len(list) > maxAccessListed {
		return nil, ErrProtocol
	}
	out := make([]sync.AccessRecord, 0, len(list))
	for _, r := range list {
		var ids [3]sync.ID
		for i, b := range [][]byte{r.GetRequestId(), r.GetVaultId(), r.GetRequesterId()} {
			id, err := toID(b)
			if err != nil {
				return nil, err
			}
			ids[i] = id
		}
		out = append(out, sync.AccessRecord{ID: ids[0], Vault: ids[1], Requester: ids[2], Request: r.GetRequest(),
			Created: unix(r.GetCreatedAt().AsTime().Unix())})
	}
	return out, nil
}

// DeleteAccessRequest implements sync.AccessTransport.
func (s *Session) DeleteAccessRequest(ctx context.Context, vault, id sync.ID) error {
	_, err := unary(ctx, s, s.svc.access.DeleteAccessRequest, &symbolonv1.DeleteAccessRequestRequest{VaultId: vault[:],
		RequestId: id[:]})
	return err
}
