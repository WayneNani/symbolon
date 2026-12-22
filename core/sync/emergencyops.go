package sync

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
)

// Emergency access operations (spec/12): the owner's setup, the trustees' requests, approvals and the requester's
// combination. The engine fetches and validates every log it needs (own log, owner's log, trustees' logs, FR-2
// against pins); core/emergency checks every byte the server returns. The waiting period counts from the holder's
// own first sight (SeeEmergency), never from a server time.

// ErrTrustee reports a trustee that is not pinned verified (12 EA-5) or an owner that is not pinned (EA-8).
const ErrTrustee Error = "sync: emergency trustees must be verified contacts and the owner a pinned contact"

// EmergencyParams are the owner's choice for a setup: threshold, waiting period in seconds and trustee accounts.
type EmergencyParams struct {
	Threshold uint64
	Wait      uint64
	Trustees  []ID
}

// SetupEmergency adds an emergency authority (12 §2): every trustee must be pinned verified; the authority is
// appended with its AK envelope, the secret is split and sealed to the trustees' current identities, the setup is
// stored at the server and the secret is wiped. It returns the authority id.
func (e *Engine) SetupEmergency(ctx context.Context, d *account.Device, et EmergencyTransport, p EmergencyParams) (ID,
	error) {
	ts, err := e.emergencyTrustees(ctx, p.Trustees)
	if err != nil {
		return ID{}, err
	}
	refs := make([]logs.AccountRef, len(ts))
	for i, t := range ts {
		refs[i] = t.Ref
	}
	secret, id, out, err := d.AddEmergency(logs.EmergencyParams{Threshold: p.Threshold, Wait: p.Wait, Trustees: refs})
	if err != nil {
		return ID{}, err
	}
	defer secret.Wipe()
	if err := e.Publish(ctx, out); err != nil {
		return ID{}, err
	}
	// The identity is the one in force at the entry just appended and ts is the record's list: no error is possible.
	shares := must(emergency.SealShares(d.Identity(), d.Log(), id, secret, ts))
	setup := EmergencySetup{Authority: id, Threshold: p.Threshold, Wait: p.Wait}
	for _, s := range shares {
		setup.Shares = append(setup.Shares, EmergencyShareUpload{Trustee: s.Trustee.Account, Index: s.Index,
			Envelope: s.Envelope})
	}
	return id, et.CreateEmergencySetup(ctx, setup)
}

// emergencyTrustees resolves the trustees (pinned verified, EA-5) to their AccountRef and current identity, sorted
// by account id as the record requires (AL-13).
func (e *Engine) emergencyTrustees(ctx context.Context, ids []ID) ([]emergency.Trustee, error) {
	out := make([]emergency.Trustee, 0, len(ids))
	for _, id := range ids {
		pin, _ := e.Pin(id) // an unknown account has the zero pin
		if pin.State != PinVerified {
			return nil, ErrTrustee
		}
		l, err := e.gatedLog(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, emergency.Trustee{Ref: l.Ref(), Identity: l.Epoch().Identity})
	}
	slices.SortFunc(out, func(a, b emergency.Trustee) int { return bytes.Compare(a.Ref.Account[:], b.Ref.Account[:]) })
	return out, nil
}

// ownerLog returns the validated log of an owner the holder has pinned (tofu or verified, EA-8).
func (e *Engine) ownerLog(ctx context.Context, owner ID) (*logs.AccountLog, error) {
	pin, _ := e.Pin(owner) // an unknown account has the zero pin
	if !accepted(pin) {
		return nil, ErrTrustee
	}
	return e.PeerLog(ctx, owner)
}

// RequestEmergency requests activation of the owner's active emergency authority as one of its trustees (EA-11)
// and returns the request id at the server.
func (e *Engine) RequestEmergency(ctx context.Context, d *account.Device, et EmergencyTransport, owner ID) (ID, error) {
	ol, err := e.ownerLog(ctx, owner)
	if err != nil {
		return ID{}, err
	}
	a, ok := ol.ActiveEmergency()
	if !ok {
		return ID{}, emergency.ErrSetup
	}
	own := e.cfg.Account.Log()
	_, wire, err := emergency.NewRequest(d.Identity(), own.Ref(), own.Head(), ol, a.ID, e.now())
	if err != nil {
		return ID{}, err
	}
	id := logs.NewID()
	if _, err := et.CreateEmergencyRequest(ctx, id, owner, a.ID, wire); err != nil {
		return ID{}, err
	}
	return id, nil
}

// EmergencyRequestView is a request the server listed, as the holder validated it.
type EmergencyRequestView struct {
	Server    EmergencyRequest
	Request   *emergency.Request // nil if Err is set
	Err       error              // why the request is not valid (a forgery by the server, a revoked setup, …)
	Own       bool               // the holder is the owner of the setup
	Mine      bool               // the holder made the request
	Seen      uint64             // trustee only: own first sight (EA-14)
	ReleaseAt uint64             // trustee only: first sight + waiting period (EA-15)
	Released  bool               // trustee only: the holder released its share
}

// EmergencyRequestViews are the requests the server listed, as the holder validated them, with the marks of an
// incomplete listing (EmergencyRequestList).
type EmergencyRequestViews struct {
	Requests                []EmergencyRequestView
	OwnTruncated, Truncated bool
}

// EmergencyRequests lists the requests against the holder's setups and against setups it holds a share of, each
// verified (EA-12). For valid requests of other trustees it records the holder's first sight (EA-14, EA-20). A
// request that does not verify and an incomplete listing are part of the result: the caller shows both (EA-22).
func (e *Engine) EmergencyRequests(ctx context.Context, et EmergencyTransport) (EmergencyRequestViews, error) {
	list, err := et.ListEmergencyRequests(ctx)
	if err != nil {
		return EmergencyRequestViews{}, err
	}
	out := EmergencyRequestViews{OwnTruncated: list.OwnTruncated, Truncated: list.Truncated}
	for _, r := range list.Requests {
		v, err := e.viewRequest(ctx, r)
		if err != nil {
			return EmergencyRequestViews{}, err
		}
		out.Requests = append(out.Requests, v)
	}
	return out, nil
}

// viewRequest verifies one listed request. Only a failure of the holder's own state store is returned as an error;
// everything about the request itself goes into the view.
func (e *Engine) viewRequest(ctx context.Context, r EmergencyRequest) (EmergencyRequestView, error) {
	me := e.ownAccount()
	v := EmergencyRequestView{Server: r, Own: r.Owner == me, Mine: r.Requester == me}
	req, err := e.verifyRequest(ctx, r)
	if err != nil {
		v.Err = err
		return v, nil
	}
	v.Request = req
	if v.Own {
		return v, nil
	}
	if v.Mine {
		return v, nil
	}
	rec, err := e.SeeEmergency(ctx, req.Hash(), r.Owner, r.Authority)
	if err != nil {
		return v, err
	}
	v.Seen, v.Released = rec.Seen, rec.Released
	ol, _ := e.known(r.Owner)                                 // validated by verifyRequest
	v.ReleaseAt, _ = emergency.ReleaseTime(ol, req, rec.Seen) // verified against this log
	return v, nil
}

// verifyRequest validates a listed request against the owner's log (the own one for the owner) and the requester's
// freshly synced log (EA-12): another account's request must be signed by its current identity (EA-30), the
// holder's own request by any of its identities (VerifyOwnRequest). The request must name the owner and authority
// the server listed it under.
func (e *Engine) verifyRequest(ctx context.Context, r EmergencyRequest) (*emergency.Request, error) {
	ol := e.cfg.Account.Log()
	if r.Owner != e.ownAccount() {
		l, err := e.ownerLog(ctx, r.Owner)
		if err != nil {
			return nil, err
		}
		ol = l
	}
	parsed, err := emergency.ParseRequest(r.Request)
	if err != nil {
		return nil, err
	}
	if parsed.Authority != r.Authority {
		return nil, emergency.ErrRequest
	}
	if parsed.Requester.Account == e.ownAccount() {
		return emergency.VerifyOwnRequest(r.Request, ol, e.cfg.Account.Log())
	}
	rl, err := e.PeerLog(ctx, parsed.Requester.Account)
	if err != nil {
		return nil, err
	}
	return emergency.VerifyRequest(r.Request, ol, rl)
}

// findRequest returns the listed request with the given server id that the holder made (mine) or did not make.
func (e *Engine) findRequest(ctx context.Context, et EmergencyTransport, id ID, mine bool) (EmergencyRequest, error) {
	list, err := et.ListEmergencyRequests(ctx)
	if err != nil {
		return EmergencyRequest{}, err
	}
	for _, r := range list.Requests {
		if r.ID != id {
			continue
		}
		own := r.Requester == e.ownAccount()
		if own != mine {
			continue
		}
		return r, nil
	}
	return EmergencyRequest{}, ErrNotFound
}

// ApproveEmergency releases the holder's share for another trustee's request (EA-15…EA-19): the holder has not
// released for this request_hash before (EA-18, its own record, whatever the server lists); the request verifies
// against freshly synced owner and requester logs; the emergency authority is still active (no veto); the holder's
// own clock passed its first sight plus the waiting period; the share opens; the release is sealed to the
// requester's current identity, which signed the request (EA-30). The caller has shown the request and asked the user (EA-17).
func (e *Engine) ApproveEmergency(ctx context.Context, d *account.Device, et EmergencyTransport, id ID) error {
	r, err := e.findRequest(ctx, et, id, false)
	if err != nil {
		return err
	}
	if r.Owner == e.ownAccount() {
		return emergency.ErrNotTrustee
	}
	req, err := e.verifyRequest(ctx, r)
	if err != nil {
		return err
	}
	rec, err := e.SeeEmergency(ctx, req.Hash(), r.Owner, r.Authority)
	if err != nil {
		return err
	}
	if rec.Released {
		return emergency.ErrReleased // EA-18: also when the server lists the same request again under another id
	}
	ol, _ := e.known(r.Owner) // validated by verifyRequest; the holder is a trustee, never the owner here
	me := e.cfg.Account.Log().Ref()
	if err := emergency.MayRelease(ol, req, me, rec.Seen, e.now()); err != nil {
		return err
	}
	ids, err := e.Identities(ctx, d)
	if err != nil {
		return err
	}
	share, err := e.ownShare(ctx, ids, et, ol, r.Authority)
	if err != nil {
		return err
	}
	rl, _ := e.known(req.Requester.Account) // freshly synced by verifyRequest; the identity at req.Ref is current
	if err := e.gate(ctx, req.Requester.Account, rl); err != nil {
		return err
	}
	env := emergency.SealRelease(d.Identity(), req, share, rl.Epoch().Identity)
	if err := et.PutEmergencyRelease(ctx, id, env); err != nil {
		return err
	}
	return e.EmergencyReleased(ctx, req.Hash())
}

// ownShare opens the holder's share of an owner's emergency authority (EA-8) with one of its identities ids.
func (e *Engine) ownShare(ctx context.Context, ids []*crypto.AuthorityKeys, et EmergencyTransport, ol *logs.AccountLog,
	authority ID) (emergency.Share, error) {
	list, err := et.ListEmergencyShares(ctx, ol.Account())
	if err != nil {
		return emergency.Share{}, err
	}
	me := e.cfg.Account.Log().Ref()
	for _, s := range list.Shares {
		if s.Owner != ol.Account() {
			continue
		}
		if s.Authority != authority {
			continue
		}
		return emergency.OpenShare(ids, ol, authority, me, s.Envelope)
	}
	return emergency.Share{}, ErrNotFound
}

// EmergencyShares returns the owners whose emergency authority the holder holds a valid share of (EA-8), checked
// against the owners' logs; invalid or revoked shares are left out.
func (e *Engine) EmergencyShares(ctx context.Context, d *account.Device, et EmergencyTransport) (EmergencyShareList,
	error) {
	list, err := et.ListEmergencyShares(ctx, ID{})
	if err != nil {
		return EmergencyShareList{}, err
	}
	ids, err := e.Identities(ctx, d)
	if err != nil {
		return EmergencyShareList{}, err
	}
	me := e.cfg.Account.Log().Ref()
	out := EmergencyShareList{Truncated: list.Truncated}
	for _, s := range list.Shares {
		ol, err := e.ownerLog(ctx, s.Owner)
		if err != nil {
			continue
		}
		if _, err := emergency.OpenShare(ids, ol, s.Authority, me, s.Envelope); err != nil {
			continue
		}
		out.Shares = append(out.Shares, s)
	}
	return out, nil
}

// EmergencyActivation is what the requester's client has after the combination: the owner, the emergency
// authority and the reconstructed secret, for account.JoinEmergency (EA-25). The caller wipes Secret.
type EmergencyActivation struct {
	Owner     ID
	Authority ID
	Secret    crypto.Secret
}

// CombineEmergency combines the holder's own share with the releases of its own request (EA-24): each release must
// come from the listed trustee whose index it carries (validated from the record's AccountRef, any of its
// identities) and open with one of the holder's identities; Combine keeps one share per index (its own first) and
// tries the k-subsets until one derives the recorded authority.
func (e *Engine) CombineEmergency(ctx context.Context, d *account.Device, et EmergencyTransport, id ID) (
	*EmergencyActivation, error) {
	r, err := e.findRequest(ctx, et, id, true)
	if err != nil {
		return nil, err
	}
	req, err := e.verifyRequest(ctx, r)
	if err != nil {
		return nil, err
	}
	ol, _ := e.known(r.Owner) // validated by verifyRequest
	ids, err := e.Identities(ctx, d)
	if err != nil {
		return nil, err
	}
	own, err := e.ownShare(ctx, ids, et, ol, r.Authority)
	if err != nil {
		return nil, err
	}
	releases, err := et.ListEmergencyReleases(ctx, id)
	if err != nil {
		return nil, err
	}
	shares := []emergency.Share{own}
	a, _ := ol.Authority(r.Authority) // active: verifyRequest
	for _, rel := range releases {
		s, err := e.openRelease(ctx, ids, req, a.Emergency, rel)
		if err != nil {
			continue
		}
		shares = append(shares, s)
	}
	secret, err := emergency.Combine(ol, req, shares)
	if err != nil {
		return nil, err
	}
	return &EmergencyActivation{Owner: r.Owner, Authority: r.Authority, Secret: secret}, nil
}

// openRelease opens one release: the sender is the listed trustee at the release's index, with an identity of its
// validated log (current or superseded: it may have rotated since it released; PeerLog refuses the holder's own
// account); the recipient is one of the holder's identities ids (it may have rotated since the release, EA-24).
func (e *Engine) openRelease(ctx context.Context, ids []*crypto.AuthorityKeys, req *emergency.Request,
	p *logs.EmergencyParams, rel EmergencyRelease) (emergency.Share, error) {
	if rel.Index == 0 {
		return emergency.Share{}, emergency.ErrEnvelope
	}
	if rel.Index > uint64(len(p.Trustees)) {
		return emergency.Share{}, emergency.ErrEnvelope
	}
	ref := p.Trustees[rel.Index-1]
	tl, err := e.PeerLog(ctx, ref.Account)
	if err != nil {
		return emergency.Share{}, err
	}
	if tl.Ref() != ref {
		return emergency.Share{}, emergency.ErrEnvelope
	}
	senders := make([]*crypto.Bundle, 0, len(tl.Epochs()))
	for _, ep := range tl.Epochs() {
		senders = append(senders, ep.Identity)
	}
	return emergency.OpenRelease(ids, req, rel.Index, senders, rel.Envelope)
}
