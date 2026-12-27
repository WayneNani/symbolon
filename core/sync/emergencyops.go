package sync

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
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

// SetupEmergency adds an emergency authority (12 §2): every trustee must be pinned verified; the secret is split and
// sealed to the trustees' current identities and wiped, the authority is appended with its AK envelope and the setup is
// stored at the server. It returns the authority id. The sealed shares are kept in this device's store before the
// authority reaches the log (EA-7): when the upload breaks off after that, PendingEmergency reports the setup and
// FinishEmergency completes it. Without them nobody could, as the secret is gone.
func (e *Engine) SetupEmergency(ctx context.Context, d *account.Device, et EmergencyTransport, p EmergencyParams) (ID,
	error) {
	ts, err := e.emergencyTrustees(ctx, p.Trustees)
	if err != nil {
		return ID{}, err
	}
	if _, err := e.CurrentIdentity(ctx, d); err != nil { // before anything is uploaded: it seals the shares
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
	// The identity is the one in force at the entry just appended and ts is the record's list: no error is possible.
	shares := must(emergency.SealShares(d.Identity(), d.Log(), id, secret, ts))
	w := emergencyWire{V: stateVersion, Authority: id, Shares: []emergencyShareWire{}, Envelopes: []emergencyEnvWire{}}
	for _, s := range shares {
		w.Shares = append(w.Shares, emergencyShareWire{Trustee: s.Trustee.Account, Index: s.Index, Envelope: s.Envelope})
	}
	for _, env := range out.Envelopes {
		w.Envelopes = append(w.Envelopes, emergencyEnvWire(env))
	}
	if err := e.saveEmergency(w); err != nil {
		return ID{}, err
	}
	if err := e.Publish(ctx, out); err != nil {
		return ID{}, err
	}
	a, _ := d.Log().Authority(id) // published just now
	return id, e.uploadEmergency(ctx, et, w, a.Emergency)
}

// fileEmergency is the file of a setup this device has not finished (EA-7), sealed like the state (CS-2, counter 0) and
// empty when there is none. It holds what goes to the server anyway: ciphertext, never the secret.
const fileEmergency = "emergency-setup"

type emergencyWire struct {
	V         uint64               `cbor:"v"`
	Authority ID                   `cbor:"authority"`
	Shares    []emergencyShareWire `cbor:"shares"`
	Envelopes []emergencyEnvWire   `cbor:"envelopes"` // the AK envelopes of the add-authority entry
}

type emergencyShareWire struct {
	Trustee  ID     `cbor:"trustee"`
	Index    uint64 `cbor:"index"`
	Envelope []byte `cbor:"envelope"`
}

type emergencyEnvWire struct {
	Entry     logs.Hash  `cbor:"entry"`
	Recipient crypto.Kid `cbor:"recipient"`
	Bytes     []byte     `cbor:"bytes"`
}

func (e *Engine) emergencyAD() []byte {
	return must(cbor.Marshal(stateAD{Holder: e.cfg.Holder, File: fileEmergency}))
}

func (e *Engine) saveEmergency(w emergencyWire) error {
	pt := must(cbor.Marshal(w))
	ct := must(crypto.CAEADSeal(e.cfg.StateKey, labelState, e.emergencyAD(), pt)) // the key sealed or opened the state
	return e.cfg.Store.Save(fileEmergency, ct)
}

// pendingEmergency returns the unfinished setup of this device and its authority; nil if there is none, or if its
// authority is not active in the own log: it never got there, or it was revoked. A file that does not open is ErrState.
func (e *Engine) pendingEmergency() (*emergencyWire, *logs.Authority, error) {
	ct, err := e.cfg.Store.Load(fileEmergency)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	if len(ct) == 0 {
		return nil, nil, nil
	}
	pt, err := crypto.CAEADOpen(e.cfg.StateKey, labelState, e.emergencyAD(), ct)
	if err != nil {
		return nil, nil, errors.Join(ErrState, err)
	}
	var w emergencyWire
	if err := cbor.Unmarshal(pt, &w); err != nil {
		return nil, nil, errors.Join(ErrState, err)
	}
	if w.V != stateVersion {
		return nil, nil, ErrState
	}
	a, _ := e.cfg.Account.Log().ActiveEmergency()
	if a == nil {
		return nil, nil, nil
	}
	if a.ID != w.Authority {
		return nil, nil, nil
	}
	return &w, a, nil
}

// PendingEmergency returns the active emergency authority whose setup this device began and did not finish (EA-7), or
// nil: its trustees may hold no shares, so that it is of no use until FinishEmergency stored them. Only the device that
// began the setup knows.
func (e *Engine) PendingEmergency() (*logs.Authority, error) {
	_, a, err := e.pendingEmergency()
	return a, err
}

// FinishEmergency completes the setup that PendingEmergency reports: it stores the AK envelopes and the shares again
// that SetupEmergency sealed. Without such a setup it is ErrNotFound.
func (e *Engine) FinishEmergency(ctx context.Context, et EmergencyTransport) (ID, error) {
	w, a, err := e.pendingEmergency()
	if err != nil {
		return ID{}, err
	}
	if w == nil {
		return ID{}, ErrNotFound
	}
	out := &account.Output{}
	for _, env := range w.Envelopes {
		out.Envelopes = append(out.Envelopes, account.Envelope(env))
	}
	if err := e.Publish(ctx, out); err != nil {
		return ID{}, err
	}
	return a.ID, e.uploadEmergency(ctx, et, *w, a.Emergency)
}

// uploadEmergency stores the shares of a setup at the server and then forgets them.
func (e *Engine) uploadEmergency(ctx context.Context, et EmergencyTransport, w emergencyWire,
	p *logs.EmergencyParams) error {
	setup := EmergencySetup{Authority: w.Authority, Threshold: p.Threshold, Wait: p.Wait}
	for _, s := range w.Shares {
		setup.Shares = append(setup.Shares, EmergencyShareUpload(s))
	}
	err := et.CreateEmergencySetup(ctx, setup)
	if errors.Is(err, ErrConflict) {
		err = replaceEmergency(ctx, et, setup)
	}
	if err != nil {
		return err
	}
	return e.cfg.Store.Save(fileEmergency, nil)
}

// replaceEmergency stores a setup that the server refused because it holds one of the account (EA-33): this one, if the
// answer to an earlier upload was lost, or one whose authority the server does not know to be revoked yet, which stays
// ErrConflict until the revocation arrived (05 RV-5). The server does not tell the owner which. A setup that a request
// names is this one, and deleting it would drop the request; any other is deleted by its id and stored again.
func replaceEmergency(ctx context.Context, et EmergencyTransport, setup EmergencySetup) error {
	list, err := et.ListEmergencyRequests(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(list.Requests, func(r EmergencyRequest) bool { return r.Authority == setup.Authority }) {
		return nil
	}
	err = et.DeleteEmergencySetup(ctx, setup.Authority)
	if errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return et.CreateEmergencySetup(ctx, setup)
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
	identity, err := e.CurrentIdentity(ctx, d)
	if err != nil {
		return ID{}, err
	}
	_, wire, err := emergency.NewRequest(identity, own.Ref(), own.Head(), ol, a.ID, e.now())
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
	Err       error              // why the request is not valid (a forgery, a revoked setup, …); see Unchecked
	Own       bool               // the holder is the owner of the setup
	Mine      bool               // the holder made the request
	Seen      uint64             // trustee only: own first sight (EA-14)
	ReleaseAt uint64             // trustee only: first sight + waiting period (EA-15)
	Released  bool               // trustee only: the holder released its share
}

// Unchecked reports that the request could not be checked, because the log of the owner or requester could not be
// fetched (ErrPeerLog): that says nothing about the request, and the next listing checks it again.
func (v EmergencyRequestView) Unchecked() bool { return errors.Is(v.Err, ErrPeerLog) }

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
// holder's own request by any of its identities (VerifyOwnRequest). The request must name the owner, the authority
// and the requester the server listed it under.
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
	if parsed.Requester.Account != r.Requester { // the client shows the listed requester (EA-17)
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
// requester's current identity, which signed the request (EA-30). The caller has shown the request with the hash shown and
// asked the user (EA-17): another request that the server lists under the id meanwhile is refused.
func (e *Engine) ApproveEmergency(ctx context.Context, d *account.Device, et EmergencyTransport, id ID, shown Hash) error {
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
	if req.Hash() != shown {
		return emergency.ErrRequest
	}
	rec, err := e.SeeEmergency(ctx, shown, r.Owner, r.Authority)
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
	identity, err := e.CurrentIdentity(ctx, d)
	if err != nil {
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
	env := emergency.SealRelease(identity, req, share, rl.Epoch().Identity)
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

// EmergencyShareViews are the valid shares of the holder. Unchecked are the owners of listed shares whose log could not
// be fetched (ErrPeerLog): whether those shares are valid is open.
type EmergencyShareViews struct {
	EmergencyShareList
	Unchecked []ID
}

// EmergencyShares returns the owners whose emergency authority the holder holds a valid share of (EA-8), checked
// against the owners' logs, with the terms from there; invalid or revoked shares are left out.
func (e *Engine) EmergencyShares(ctx context.Context, d *account.Device, et EmergencyTransport) (EmergencyShareViews,
	error) {
	list, err := et.ListEmergencyShares(ctx, ID{})
	if err != nil {
		return EmergencyShareViews{}, err
	}
	ids, err := e.Identities(ctx, d)
	if err != nil {
		return EmergencyShareViews{}, err
	}
	me := e.cfg.Account.Log().Ref()
	out := EmergencyShareViews{EmergencyShareList: EmergencyShareList{Truncated: list.Truncated}}
	for _, s := range list.Shares {
		ol, err := e.ownerLog(ctx, s.Owner)
		if errors.Is(err, ErrPeerLog) {
			out.Unchecked = append(out.Unchecked, s.Owner)
			continue
		}
		if err != nil {
			continue
		}
		if _, err := emergency.OpenShare(ids, ol, s.Authority, me, s.Envelope); err != nil {
			continue
		}
		a, _ := ol.Authority(s.Authority) // OpenShare checked that it is there
		s.Threshold, s.Wait = a.Emergency.Threshold, a.Emergency.Wait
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
// tries the k-subsets until one derives the recorded authority. If it fails and the log of a trustee could not be
// fetched, the error names that as well (ErrPeerLog): its release was not even tried.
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
	var unread []error
	for _, rel := range releases {
		s, err := e.openRelease(ctx, ids, req, a.Emergency, rel)
		if errors.Is(err, ErrPeerLog) {
			unread = append(unread, err)
			continue
		}
		if err != nil {
			continue
		}
		shares = append(shares, s)
	}
	secret, err := emergency.Combine(ol, req, shares)
	if err != nil {
		return nil, errors.Join(append([]error{err}, unread...)...)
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
