package sync

import (
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
)

// Rendezvous message limits (the server's limits for requests and responses, api/ pairing contract).
const (
	MaxRendezvousRequest  = 16 << 10
	MaxRendezvousResponse = 384 << 10
)

// rendezvousRequest is the stored request of a pairing ({U, mac_u}) or confirmation ({Q, mac_q}).
type rendezvousRequest struct {
	Msg []byte `cbor:"msg"`
	MAC []byte `cbor:"mac"`
}

// rendezvousResponse is the stored response of a pairing ({env, mac_c, head}) or confirmation ({env, mac_r,
// head_D}).
type rendezvousResponse struct {
	Envelope []byte `cbor:"env"`
	MAC      []byte `cbor:"mac"`
	Head     LogRef `cbor:"head"`
}

func decodeRequest(b []byte) (*rendezvousRequest, error) {
	if len(b) > MaxRendezvousRequest {
		return nil, ErrMalformed
	}
	var r rendezvousRequest
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, ErrMalformed
	}
	return &r, nil
}

func decodeResponse(b []byte) (*rendezvousResponse, error) {
	if len(b) > MaxRendezvousResponse {
		return nil, ErrMalformed
	}
	var r rendezvousResponse
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, ErrMalformed
	}
	return &r, nil
}

// PairingID derives the pairing id pid from a typed pairing code (05 §3); see account.PairingID.
func PairingID(code string) (ID, error) { return account.PairingID(code) }

// ConfirmationID derives the confirmation id cid from a typed confirmation code (05 §3.1); see
// account.ConfirmationID.
func ConfirmationID(code string) (ID, error) { return account.ConfirmationID(code) }

// StartPairing uploads the new device's U and mac_u under its pairing id (05 §3 step 2, PR-5: before the code is
// shown) and returns the poll token. A refusal because no existing device opened the account's pairing window
// (PR-11) is ErrNoPairingWindow (it also matches ErrForbidden).
func StartPairing(ctx context.Context, t Transport, n *account.NewDevice, acct ID) ([]byte, error) {
	u, mac := n.Upload()
	poll, err := t.CreatePairing(ctx, n.PairingID(), acct, must(cbor.Marshal(rendezvousRequest{Msg: u, MAC: mac})))
	if errors.Is(err, ErrForbidden) {
		return nil, fmt.Errorf("%w: %w", ErrNoPairingWindow, err)
	}
	return poll, err
}

// OpenPairingWindow opens the account's pairing window at the server for 10 minutes (05 PR-11). The existing
// device calls it when the user starts adding a device, before the new device uploads its request (StartPairing);
// completing a pairing closes the window.
func (e *Engine) OpenPairingWindow(ctx context.Context) error {
	return e.cfg.Transport.OpenPairingWindow(ctx)
}

// ApprovePairing runs the existing device's side (05 §3 steps 3–4): it fetches U for the typed code, verifies it
// (PR-1), asks confirm, appends the add-authority, publishes it with the AK envelope and uploads {env, mac_c, head}
// with this engine's handover.
func (e *Engine) ApprovePairing(ctx context.Context, d *account.Device, code string,
	confirm func(*account.PairingRequest) bool) error {
	req, err := e.ReceivePairing(ctx, d, code)
	if err != nil {
		return err
	}
	if !confirm(req) {
		return ErrDeclined
	}
	return e.CompletePairing(ctx, d, req)
}

// ReceivePairing is the first half of ApprovePairing (05 §3 step 3, PR-10): it fetches U for the typed code and
// verifies it (PR-1, which also marks the pairing id used on d). The caller shows the request and, after the user
// confirmed exactly this request, passes it to CompletePairing; nothing is fetched again in between.
func (e *Engine) ReceivePairing(ctx context.Context, d *account.Device, code string) (*account.PairingRequest, error) {
	pid, err := PairingID(code)
	if err != nil {
		return nil, err
	}
	raw, err := e.cfg.Transport.GetPairingRequest(ctx, pid)
	if err != nil {
		return nil, err
	}
	r, err := decodeRequest(raw)
	if err != nil {
		return nil, err
	}
	return d.ReceivePairing(code, r.Msg, r.MAC)
}

// CompletePairing is the second half of ApprovePairing (05 §3 step 4): it appends the add-authority for a request
// of ReceivePairing, publishes it with the AK envelope and uploads {env, mac_c, head} with this engine's handover.
func (e *Engine) CompletePairing(ctx context.Context, d *account.Device, req *account.PairingRequest) error {
	resp, out, err := d.ApprovePairing(req, e.Handover())
	if err != nil {
		return err
	}
	if err := e.Publish(ctx, out); err != nil {
		return err
	}
	return e.cfg.Transport.CompletePairing(ctx, req.PairingID(), must(cbor.Marshal(rendezvousResponse{
		Envelope: resp.Envelope, MAC: resp.MAC, Head: resp.Head})))
}

// FinishPairing runs the new device's side (05 §3 steps 5–7) over one transport that serves both the rendezvous
// and the account log (TakePairing, then FinishPairingAs). Over the network the new device takes the response
// anonymously and signs in with its own authority first (OI-33).
func FinishPairing(ctx context.Context, t Transport, n *account.NewDevice, acct ID, poll []byte) (*account.Device,
	[]byte, error) {
	resp, err := TakePairing(ctx, t, n, poll)
	if err != nil {
		return nil, nil, err
	}
	return FinishPairingAs(ctx, t, n, acct, resp)
}

// TakePairing takes the pairing response with the poll token over the anonymous transport (05 §3 step 5, PR-5:
// the server deletes the session once it is taken; ErrNotReady while there is none). The response is not checked
// yet: FinishPairingAs verifies it. After a successful take the existing device has registered the new device's
// authority, so the new device can sign in with account.NewDevice.Signer.
func TakePairing(ctx context.Context, anon Transport, n *account.NewDevice, poll []byte) (account.PairingResponse,
	error) {
	resp, err := take(ctx, anon.TakePairingResponse, n.PairingID(), poll)
	if err != nil {
		return account.PairingResponse{}, err
	}
	return account.PairingResponse{Envelope: resp.Envelope, MAC: resp.MAC, Head: resp.Head}, nil
}

// FinishPairingAs completes a pairing with a taken response (05 §3 steps 5–7): it fetches the account log through
// the new device's own session (signed in with account.NewDevice.Signer, 05 §17) and checks PR-2…PR-4. It returns
// the confirmed device and the handover, which the caller merges into the new device's engine (MergeHandover).
func FinishPairingAs(ctx context.Context, session Transport, n *account.NewDevice, acct ID,
	resp account.PairingResponse) (*account.Device, []byte, error) {
	served, err := fetchAll(ctx, session, acct)
	if err != nil {
		return nil, nil, err
	}
	return n.Finish(resp, served)
}

// take fetches and decodes a rendezvous response.
func take(ctx context.Context, fn func(context.Context, ID, []byte) (bool, []byte, error), id ID,
	poll []byte) (*rendezvousResponse, error) {
	ready, raw, err := fn(ctx, id, poll)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, ErrNotReady
	}
	return decodeResponse(raw)
}

// fetchAll fetches and decodes an account log from genesis.
func fetchAll(ctx context.Context, t Transport, acct ID) ([]*logs.Entry, error) {
	e := &Engine{cfg: Config{Transport: t}}
	return e.fetchLog(ctx, accountLog(acct), 0)
}

// StartConfirmation uploads Q and mac_q of an unconfirmed device (05 §3.1 step 1) and returns the poll token.
func StartConfirmation(ctx context.Context, t Transport, s *account.ConfirmSession) ([]byte, error) {
	q, mac := s.Upload()
	return t.CreateConfirmation(ctx, s.ID(), must(cbor.Marshal(rendezvousRequest{Msg: q, MAC: mac})))
}

// ApproveConfirmation runs the confirming device's side (05 §3.1 steps 2–3): it fetches Q for the typed code, syncs
// the account log, verifies Q (CF-1, CF-2: a head or entry that is not in this device's synced log is a fork alarm,
// logs.ErrFork or logs.ErrRollback), asks confirm and uploads {env, mac_r, head_D} with this engine's handover.
func (e *Engine) ApproveConfirmation(ctx context.Context, d *account.Device, code string,
	confirm func(*account.ConfirmRequest) bool) error {
	cid, err := ConfirmationID(code)
	if err != nil {
		return err
	}
	t := e.cfg.Transport
	raw, err := t.GetConfirmationRequest(ctx, cid)
	if err != nil {
		return err
	}
	// CF-2 compares Q with this device's log: bring it up to date first, so that a device that is merely behind
	// does not raise a false rollback alarm.
	if _, err := e.SyncAccount(ctx); err != nil {
		return err
	}
	r, err := decodeRequest(raw)
	if err != nil {
		return err
	}
	req, err := d.ReceiveConfirmation(code, r.Msg, r.MAC)
	if err != nil {
		return classify(err)
	}
	if !confirm(req) {
		return ErrDeclined
	}
	resp, err := d.ApproveConfirmation(req, e.Handover())
	if err != nil {
		return err
	}
	return t.CompleteConfirmation(ctx, cid, must(cbor.Marshal(rendezvousResponse{Envelope: resp.Envelope,
		MAC: resp.MAC, Head: resp.Head})))
}

// FinishConfirmation runs the unconfirmed device's side (05 §3.1 step 4, CF-3): it takes the response, completes
// the confirmation with the served account log (which must extend the device's copy), records the status
// "confirmed" and merges the handover. The engine's account replica must be the session's device. It returns the
// key conflicts of the handover (MergeHandover).
func (e *Engine) FinishConfirmation(ctx context.Context, s *account.ConfirmSession, poll []byte) ([]ID, error) {
	t := e.cfg.Transport
	resp, err := take(ctx, t.TakeConfirmationResponse, s.ID(), poll)
	if err != nil {
		return nil, err
	}
	served, err := fetchAll(ctx, t, e.cfg.Account.Log().Account())
	if err != nil {
		return nil, err
	}
	handover, err := s.Finish(account.ConfirmResponse{Envelope: resp.Envelope, MAC: resp.MAC, Head: resp.Head}, served)
	if err != nil {
		return nil, classify(err)
	}
	if err := e.SetStatus(StatusConfirmed); err != nil {
		return nil, err
	}
	if handover == nil {
		return nil, nil
	}
	return e.MergeHandover(ctx, handover)
}
