package account

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// confirmQuery is Q (05 §3.1 step 1).
type confirmQuery struct {
	Confirm   logs.ID     `cbor:"confirm"`
	Account   logs.ID     `cbor:"account"`
	Authority crypto.Kid  `cbor:"authority"`
	Entry     logs.Hash   `cbor:"entry"`
	Head      logs.LogRef `cbor:"head"`
}

// confirmReply is the message of mac_r (05 §3.1 step 3).
type confirmReply struct {
	Confirm   logs.ID     `cbor:"confirm"`
	Account   logs.ID     `cbor:"account"`
	Authority crypto.Kid  `cbor:"authority"`
	Sender    crypto.Kid  `cbor:"sender"`
	Head      logs.LogRef `cbor:"head"`
	Envelope  logs.Hash   `cbor:"envelope"`
}

// confirmContext is the ctx of a confirmation envelope (02 §10, op "confirm").
type confirmContext struct {
	Op      string    `cbor:"op"`
	Account logs.ID   `cbor:"account"`
	Entry   logs.Hash `cbor:"entry"`
}

// confirmPayload is the payload of a confirmation envelope.
type confirmPayload struct {
	Head     logs.LogRef   `cbor:"head"`
	Handover *logs.RawCBOR `cbor:"handover,omitempty"`
}

// ConfirmSession is the unconfirmed device's side of a head confirmation (05 §3.1).
type ConfirmSession struct {
	d     *Device
	code  crypto.Secret
	kc    crypto.Secret
	cid   logs.ID
	query []byte
	mac   []byte
}

// StartConfirmation creates Q and mac_q for an unconfirmed device (05 §3.1 step 1). The caller uploads them and
// then shows Code.
func (d *Device) StartConfirmation() (*ConfirmSession, error) {
	if d.status != StatusUnconfirmed {
		return nil, ErrState
	}
	self, _ := d.log.Authority(d.authority)
	s := &ConfirmSession{d: d, code: crypto.GenerateCode()}
	s.kc, s.cid = deriveCode(s.code, "confirm")
	s.query = mustCBOR(confirmQuery{Confirm: s.cid, Account: d.log.Account(), Authority: d.keys.Kid(),
		Entry: self.AddedEntry, Head: d.log.Head()})
	s.mac = must(crypto.MAC(s.kc, "confirm-request", s.query))
	return s, nil
}

// Upload returns Q and mac_q.
func (s *ConfirmSession) Upload() (q, mac []byte) { return s.query, s.mac }

// ID returns the rendezvous id cid.
func (s *ConfirmSession) ID() logs.ID { return s.cid }

// Code returns the confirmation code to show on the unconfirmed device.
func (s *ConfirmSession) Code() string { return must(crypto.FormatCode(s.code)) }

// Continue moves the session to d, the same unconfirmed device restored again: while the user carries the code to the
// other device, another process of this device may have changed its state (07 CS-4a). Another device is ErrState.
func (s *ConfirmSession) Continue(d *Device) error {
	if d.authority != s.d.authority || d.status != StatusUnconfirmed {
		return ErrState
	}
	s.d = d
	return nil
}

// ConfirmRequest is a verified Q on the confirming device, waiting for the user.
type ConfirmRequest struct {
	Device  *logs.Authority // the unconfirmed device authority
	AddedBy *logs.Authority // the authority that added it (shown to the user)
	q       confirmQuery
	kc      crypto.Secret
}

// ReceiveConfirmation verifies Q on the confirming device (CF-1, CF-2): mac_q, own account, Q.entry is the
// add-authority of a device with kid Q.authority in this device's validated log, and Q.head is a position of that
// log. A head or entry that is not in the log means the other device sees a fork or an old state: logs.ErrFork or
// logs.ErrRollback (fork alarm).
func (d *Device) ReceiveConfirmation(code string, q, mac []byte) (*ConfirmRequest, error) {
	c, err := crypto.ParseCode(code)
	if err != nil {
		return nil, wrapErr(ErrConfirm, err)
	}
	kc, cid := deriveCode(c, "confirm")
	if len(q) > MaxUpload {
		return nil, ErrConfirm
	}
	if err := crypto.VerifyMAC(kc, "confirm-request", q, mac); err != nil {
		return nil, wrapErr(ErrConfirm, err)
	}
	var cq confirmQuery
	if err := cbor.Unmarshal(q, &cq); err != nil {
		return nil, wrapErr(ErrConfirm, err)
	}
	if cq.Confirm != cid {
		return nil, ErrConfirm
	}
	if cq.Account != d.log.Account() {
		return nil, ErrConfirm
	}
	if err := d.log.Contains(cq.Head); err != nil {
		return nil, err
	}
	seq, ok := d.log.Find(cq.Entry)
	if !ok {
		return nil, logs.ErrFork
	}
	u, ok := d.log.ActiveAt(cq.Authority, logs.AuthorityDevice, seq)
	if !ok {
		return nil, ErrConfirm
	}
	if u.Added != seq {
		return nil, ErrConfirm
	}
	by, _ := d.log.Authority(u.AddedBy)
	return &ConfirmRequest{Device: u, AddedBy: by, q: cq, kc: kc}, nil
}

// ConfirmResponse is D's answer {env, mac_r, head_D}. The head travels in clear so that U can verify mac_r before
// opening the envelope (CF-3); it is also inside the envelope.
type ConfirmResponse struct {
	Envelope []byte
	MAC      []byte
	Head     logs.LogRef
}

// ApproveConfirmation answers a verified request after the user confirmed (05 §3.1 step 3): an SC envelope from
// this device to U with ctx {op: "confirm", account, entry} carrying D's head and the handover, and mac_r.
func (d *Device) ApproveConfirmation(r *ConfirmRequest, handover []byte) (*ConfirmResponse, error) {
	if err := d.writable(); err != nil {
		return nil, err
	}
	if err := checkHandover(handover); err != nil {
		return nil, err
	}
	head := d.log.Head()
	ctx := mustCBOR(confirmContext{Op: "confirm", Account: d.log.Account(), Entry: r.q.Entry})
	env := must(crypto.SCSeal(d.keys, r.Device.Bundle.B, ctx, mustCBOR(confirmPayload{Head: head, Handover: logs.OptionalRaw(handover)})))
	mac := must(crypto.MAC(r.kc, "confirm-response", mustCBOR(confirmReply{Confirm: r.q.Confirm,
		Account: r.q.Account, Authority: r.q.Authority, Sender: d.keys.Kid(), Head: head,
		Envelope: logs.HashOf(env)})))
	return &ConfirmResponse{Envelope: env, MAC: mac, Head: head}, nil
}

// Finish completes the confirmation on U (CF-3): it verifies mac_r, syncs the served log (which must extend U's
// copy, FR-2), requires head_D in it, the sender to be an active device authority at head_D, opens the envelope and
// checks that it carries head_D. U becomes confirmed; the raw handover is returned.
func (s *ConfirmSession) Finish(resp ConfirmResponse, served []*logs.Entry) ([]byte, error) {
	d := s.d
	sender, ok := envelopeSender(resp.Envelope)
	if !ok {
		return nil, ErrConfirm
	}
	msg := mustCBOR(confirmReply{Confirm: s.cid, Account: d.log.Account(), Authority: d.keys.Kid(), Sender: sender,
		Head: resp.Head, Envelope: logs.HashOf(resp.Envelope)})
	if err := crypto.VerifyMAC(s.kc, "confirm-response", msg, resp.MAC); err != nil {
		return nil, wrapErr(ErrConfirm, err)
	}
	if err := d.Sync(served); err != nil {
		return nil, err
	}
	if err := d.log.Contains(resp.Head); err != nil {
		return nil, err
	}
	by, ok := d.log.ActiveAt(sender, logs.AuthorityDevice, resp.Head.Seq)
	if !ok {
		return nil, logs.ErrUnauthorised
	}
	self, _ := d.log.Authority(d.authority)
	ctx := mustCBOR(confirmContext{Op: "confirm", Account: d.log.Account(), Entry: self.AddedEntry})
	pt, err := crypto.SCOpen(d.keys, by.Bundle.B, ctx, resp.Envelope)
	if err != nil {
		return nil, wrapErr(logs.ErrEnvelope, err)
	}
	var p confirmPayload
	if err := cbor.Unmarshal(pt, &p); err != nil {
		return nil, wrapErr(logs.ErrEnvelope, err)
	}
	if p.Head != resp.Head {
		return nil, ErrConfirm
	}
	d.status = StatusConfirmed
	if p.Handover == nil {
		return nil, nil
	}
	return *p.Handover, nil
}
