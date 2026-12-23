package client

import (
	"bytes"
	"context"
	"slices"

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

// Bounds of the emergency listings (EA-32): anyone connected can name the account as a trustee, so a longer listing is
// cut and marked instead of being read without end.
const (
	emergencyPages       = 16
	emergencySharePage   = 64
	emergencyRequestPage = 256
)

// ListEmergencyShares returns the share envelopes addressed to the account as a trustee, of one owner or of all (the
// zero ID). A server from before the pages lists at most 256 of every owner.
func (s *Session) ListEmergencyShares(ctx context.Context, owner sync.ID) (sync.EmergencyShareList, error) {
	var out sync.EmergencyShareList
	var last [2 * len(sync.ID{})]byte
	req := &symbolonv1.ListEmergencySharesRequest{PageSize: emergencySharePage}
	if owner != (sync.ID{}) {
		req.OwnerAccount = owner[:]
	}
	for range emergencyPages {
		res, err := unary(ctx, s, s.svc.emerg.ListEmergencyShares, req)
		if err != nil {
			return sync.EmergencyShareList{}, err
		}
		from := last
		for _, sh := range res.GetShares() {
			x, err := emergencyShare(sh)
			if err != nil {
				return sync.EmergencyShareList{}, err
			}
			out.Shares = append(out.Shares, x)
			copy(last[:], append(sh.GetOwnerAccount(), sh.GetAuthorityId()...))
		}
		again, err := more(res.GetHasMore(), len(res.GetShares()), bytes.Compare(last[:], from[:]) > 0)
		if err != nil {
			return sync.EmergencyShareList{}, err
		}
		if !again {
			return out, nil
		}
		req.AfterOwnerAccount, req.AfterAuthorityId = bytes.Clone(last[:16]), bytes.Clone(last[16:])
	}
	out.Truncated = true
	return out, nil
}

func emergencyShare(sh *symbolonv1.EmergencyShare) (sync.EmergencyShare, error) {
	owner, err := toID(sh.GetOwnerAccount())
	if err != nil {
		return sync.EmergencyShare{}, err
	}
	auth, err := toID(sh.GetAuthorityId())
	return sync.EmergencyShare{Owner: owner, Authority: auth, Index: uint64(sh.GetIndex()), Envelope: sh.GetEnvelope(),
		Threshold: uint64(sh.GetThreshold()), Wait: sh.GetWaitSeconds()}, err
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

// legacyEmergencyList is the length at which a server from before the scopes cut its one list, without a mark.
const legacyEmergencyList = 256

// ListEmergencyRequests returns the requests against the account's setups, then those against setups it holds a share
// of. A server from before the scopes answers the first question with both kinds; its list may be incomplete when it
// is full.
func (s *Session) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	own, cut, err := s.emergencyRequests(ctx, symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN)
	if err != nil {
		return sync.EmergencyRequestList{}, err
	}
	foreign := func(r sync.EmergencyRequest) bool { return r.Owner != s.account }
	if slices.ContainsFunc(own, foreign) {
		full := len(own) >= legacyEmergencyList
		return sync.EmergencyRequestList{Requests: own, OwnTruncated: full, Truncated: full}, nil
	}
	trustee, tcut, err := s.emergencyRequests(ctx, symbolonv1.EmergencyScope_EMERGENCY_SCOPE_TRUSTEE)
	if err != nil {
		return sync.EmergencyRequestList{}, err
	}
	for _, r := range trustee {
		if foreign(r) { // an older server lists the own ones again
			own = append(own, r)
		}
	}
	return sync.EmergencyRequestList{Requests: own, OwnTruncated: cut, Truncated: tcut}, nil
}

// emergencyRequests reads the pages of one scope and reports whether it stopped before the end.
func (s *Session) emergencyRequests(ctx context.Context, scope symbolonv1.EmergencyScope) ([]sync.EmergencyRequest, bool,
	error) {
	var out []sync.EmergencyRequest
	req := &symbolonv1.ListEmergencyRequestsRequest{Scope: scope, PageSize: emergencyRequestPage}
	for range emergencyPages {
		res, err := unary(ctx, s, s.svc.emerg.ListEmergencyRequests, req)
		if err != nil {
			return nil, false, err
		}
		last := req.GetAfterRequestId()
		for _, r := range res.GetRequests() {
			x, err := emergencyRequest(r)
			if err != nil {
				return nil, false, err
			}
			out = append(out, x)
			last = r.GetRequestId()
		}
		again, err := more(res.GetHasMore(), len(res.GetRequests()), bytes.Compare(last, req.GetAfterRequestId()) > 0)
		if err != nil {
			return nil, false, err
		}
		if !again {
			return out, false, nil
		}
		req.AfterRequestId = last
	}
	return out, true, nil
}

func emergencyRequest(r *symbolonv1.EmergencyRequest) (sync.EmergencyRequest, error) {
	var ids [4]sync.ID
	for i, b := range [][]byte{r.GetRequestId(), r.GetOwnerAccount(), r.GetAuthorityId(), r.GetRequesterAccount()} {
		id, err := toID(b)
		if err != nil {
			return sync.EmergencyRequest{}, err
		}
		ids[i] = id
	}
	return sync.EmergencyRequest{ID: ids[0], Owner: ids[1], Authority: ids[2], Requester: ids[3], Request: r.GetRequest(),
		Created: unix(r.GetCreatedAt().AsTime().Unix()), Vetoed: r.GetVetoed(), Wait: r.GetWaitSeconds()}, nil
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
