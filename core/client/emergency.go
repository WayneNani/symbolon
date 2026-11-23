package client

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Emergency access (spec/12 §8, EmergencyService). The client only carries bytes; core/emergency builds and checks
// shares, requests and releases against validated logs.

var _ sync.EmergencyTransport = (*Session)(nil)

// CreateEmergencySetup stores the setup of one of the account's emergency authorities (EA-7).
func (s *Session) CreateEmergencySetup(ctx context.Context, setup sync.EmergencySetup) error {
	r := &symbolonv1.CreateEmergencySetupRequest{AuthorityId: setup.Authority[:], Threshold: uint32(setup.Threshold), //nolint:gosec // G115: 2…16
		WaitSeconds: setup.Wait}
	for _, sh := range setup.Shares {
		r.Shares = append(r.Shares, &symbolonv1.EmergencyShareUpload{TrusteeAccount: sh.Trustee[:],
			Index: uint32(sh.Index), Envelope: sh.Envelope}) //nolint:gosec // G115: 1…16
	}
	_, err := unary(ctx, s, s.svc.emerg.CreateEmergencySetup, r)
	return err
}

// DeleteEmergencySetup deletes a setup of the account (EA-23).
func (s *Session) DeleteEmergencySetup(ctx context.Context, authority sync.ID) error {
	_, err := unary(ctx, s, s.svc.emerg.DeleteEmergencySetup, &symbolonv1.DeleteEmergencySetupRequest{AuthorityId: authority[:]})
	return err
}

// ListEmergencyShares returns the share envelopes addressed to the account as a trustee.
func (s *Session) ListEmergencyShares(ctx context.Context) ([]sync.EmergencyShare, error) {
	res, err := unary(ctx, s, s.svc.emerg.ListEmergencyShares, &symbolonv1.ListEmergencySharesRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]sync.EmergencyShare, 0, len(res.GetShares()))
	for _, sh := range res.GetShares() {
		owner, err := toID(sh.GetOwnerAccount())
		if err != nil {
			return nil, err
		}
		auth, err := toID(sh.GetAuthorityId())
		if err != nil {
			return nil, err
		}
		out = append(out, sync.EmergencyShare{Owner: owner, Authority: auth, Index: uint64(sh.GetIndex()),
			Envelope: sh.GetEnvelope(), Threshold: uint64(sh.GetThreshold()), Wait: sh.GetWaitSeconds()})
	}
	return out, nil
}

// CreateEmergencyRequest stores a request of the account (a trustee) and returns the server's time of it (a claim).
func (s *Session) CreateEmergencyRequest(ctx context.Context, id, owner, authority sync.ID, request []byte) (uint64, error) {
	res, err := unary(ctx, s, s.svc.emerg.CreateEmergencyRequest, &symbolonv1.CreateEmergencyRequestRequest{
		RequestId: id[:], OwnerAccount: owner[:], AuthorityId: authority[:], Request: request})
	if err != nil {
		return 0, err
	}
	return unix(res.GetCreatedAt().AsTime().Unix()), nil
}

// ListEmergencyRequests returns the requests against the account's setups and against setups it holds a share of.
func (s *Session) ListEmergencyRequests(ctx context.Context) ([]sync.EmergencyRequest, error) {
	res, err := unary(ctx, s, s.svc.emerg.ListEmergencyRequests, &symbolonv1.ListEmergencyRequestsRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]sync.EmergencyRequest, 0, len(res.GetRequests()))
	for _, r := range res.GetRequests() {
		var ids [4]sync.ID
		for i, b := range [][]byte{r.GetRequestId(), r.GetOwnerAccount(), r.GetAuthorityId(), r.GetRequesterAccount()} {
			id, err := toID(b)
			if err != nil {
				return nil, err
			}
			ids[i] = id
		}
		out = append(out, sync.EmergencyRequest{ID: ids[0], Owner: ids[1], Authority: ids[2], Requester: ids[3],
			Request: r.GetRequest(), Created: unix(r.GetCreatedAt().AsTime().Unix()), Vetoed: r.GetVetoed(),
			Wait: r.GetWaitSeconds()})
	}
	return out, nil
}

// VetoEmergencyRequest marks a request against the account's setup as vetoed at the server (EA-21).
func (s *Session) VetoEmergencyRequest(ctx context.Context, id sync.ID) error {
	_, err := unary(ctx, s, s.svc.emerg.VetoEmergencyRequest, &symbolonv1.VetoEmergencyRequestRequest{RequestId: id[:]})
	return err
}

// PutEmergencyRelease stores the account's release envelope for a request (EA-19).
func (s *Session) PutEmergencyRelease(ctx context.Context, id sync.ID, envelope []byte) error {
	_, err := unary(ctx, s, s.svc.emerg.PutEmergencyRelease, &symbolonv1.PutEmergencyReleaseRequest{RequestId: id[:],
		Envelope: envelope})
	return err
}

// ListEmergencyReleases returns the releases of one of the account's own requests (EA-24).
func (s *Session) ListEmergencyReleases(ctx context.Context, id sync.ID) ([]sync.EmergencyRelease, error) {
	res, err := unary(ctx, s, s.svc.emerg.ListEmergencyReleases, &symbolonv1.ListEmergencyReleasesRequest{RequestId: id[:]})
	if err != nil {
		return nil, err
	}
	out := make([]sync.EmergencyRelease, 0, len(res.GetReleases()))
	for _, r := range res.GetReleases() {
		t, err := toID(r.GetTrusteeAccount())
		if err != nil {
			return nil, err
		}
		out = append(out, sync.EmergencyRelease{Trustee: t, Index: uint64(r.GetIndex()), Envelope: r.GetEnvelope()})
	}
	return out, nil
}

// unix converts a server time to Unix seconds (times before 1970 are 0).
func unix(t int64) uint64 {
	if t < 0 {
		return 0
	}
	return uint64(t)
}
