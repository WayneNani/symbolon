package account

import (
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Message limits.
const (
	// MaxUpload bounds a pairing upload U or a confirmation request Q before decoding.
	MaxUpload = 8 << 10
	// MaxHandover bounds the handover a device puts into a pairing or confirmation envelope.
	MaxHandover = 64 << 10
)

// pairingUpload is U (05 §3 step 2).
type pairingUpload struct {
	Pairing   logs.ID  `cbor:"pairing"`
	Account   logs.ID  `cbor:"account"`
	Authority logs.ID  `cbor:"authority"`
	Bundle    logs.Key `cbor:"bundle"`
	Storage   string   `cbor:"storage"`
	Name      []byte   `cbor:"name"`
	Created   uint64   `cbor:"created"`
}

// pairingConfirm is the message of mac_c (05 §3 step 4).
type pairingConfirm struct {
	Pairing   logs.ID     `cbor:"pairing"`
	Account   logs.ID     `cbor:"account"`
	Authority logs.ID     `cbor:"authority"`
	Bundle    crypto.Kid  `cbor:"bundle"`
	Sender    crypto.Kid  `cbor:"sender"`
	Head      logs.LogRef `cbor:"head"`
	Envelope  logs.Hash   `cbor:"envelope"`
}

type pairingNameAD struct {
	Pairing logs.ID `cbor:"pairing"`
}

// envHeader reads the clear part of an SC envelope (01 §9) to learn its sender before the MAC check.
type envHeader struct {
	G         uint64     `cbor:"g"`
	Sender    crypto.Kid `cbor:"sender"`
	Recipient crypto.Kid `cbor:"recipient"`
	Ctx       []byte     `cbor:"ctx"`
	Enc       []byte     `cbor:"enc"`
	Ct        []byte     `cbor:"ct"`
}

// envelopeSender decodes an envelope header strictly.
func envelopeSender(env []byte) (crypto.Kid, bool) {
	if len(env) > crypto.MaxEnvelopeSize {
		return crypto.Kid{}, false
	}
	var h envHeader
	if err := cbor.Unmarshal(env, &h); err != nil {
		return crypto.Kid{}, false
	}
	return h.Sender, true
}

// deriveCode returns K = HKDF(code, empty, LABEL(label), 32) and id = HKDF(code, empty, LABEL(label-id), 16)
// (05 §3 step 1, §3.1 step 1).
func deriveCode(code crypto.Secret, label string) (crypto.Secret, logs.ID) {
	k := must(crypto.HKDF(code, nil, crypto.Label(label), crypto.KeySize))
	id := must(crypto.HKDF(code, nil, crypto.Label(label+"-id"), logs.IDSize))
	return k, logs.ID(id)
}

// PairingID derives the pairing id pid from a typed pairing code (05 §3 step 1, PR-7):
// HKDF(ikm = code, salt = empty, info = LABEL("pairing-id"), L = 16). A code that does not parse fails with the
// error of crypto.ParseCode (CD-1…CD-4).
func PairingID(code string) (logs.ID, error) { return codeID(code, "pairing") }

// ConfirmationID derives the confirmation id cid from a typed confirmation code (05 §3.1 step 1):
// HKDF(ikm = code, salt = empty, info = LABEL("confirm-id"), L = 16).
func ConfirmationID(code string) (logs.ID, error) { return codeID(code, "confirm") }

// codeID parses a typed code and derives its rendezvous id.
func codeID(code, label string) (logs.ID, error) {
	c, err := crypto.ParseCode(code)
	if err != nil {
		return logs.ID{}, err
	}
	_, id := deriveCode(c, label)
	return id, nil
}

// NewDevice is the new device N of a pairing (05 §3).
type NewDevice struct {
	account   logs.ID
	code      crypto.Secret
	kp        crypto.Secret
	pid       logs.ID
	keys      *crypto.AuthorityKeys
	authority logs.ID
	upload    []byte
	mac       []byte
	opts      Options
}

// StartPairing creates N's device authority, the pairing code and the upload U with mac_u (05 §3 steps 1–2). The
// caller uploads U and mac_u first and only then shows Code (PR-5).
func StartPairing(account logs.ID, o Options) (*NewDevice, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	n := &NewDevice{account: account, code: crypto.GenerateCode(),
		keys: must(crypto.GenerateAuthorityKeysOf(o.generation())), authority: o.authority(), opts: o}
	n.kp, n.pid = deriveCode(n.code, "pairing")
	name := must(crypto.CAEADSeal(n.kp, "pairing-name", mustCBOR(pairingNameAD{n.pid}), []byte(o.Name)))
	n.upload = mustCBOR(pairingUpload{Pairing: n.pid, Account: account, Authority: n.authority,
		Bundle: logs.KeyOf(n.keys.Bundle()), Storage: o.Storage, Name: name, Created: o.now()})
	n.mac = must(crypto.MAC(n.kp, "pairing-upload", n.upload))
	return n, nil
}

// Upload returns U and mac_u.
func (n *NewDevice) Upload() (u, mac []byte) { return n.upload, n.mac }

// Authority returns the id of the new device's authority (the id in U).
func (n *NewDevice) Authority() logs.ID { return n.authority }

// Signer returns the new device's authority keys, so that it can sign in to the server with them (05 §17 SV-2)
// once the existing device registered the authority (PR-5), before Finish fetches the account log.
func (n *NewDevice) Signer() *crypto.AuthorityKeys { return n.keys }

// PairingID returns the rendezvous id pid.
func (n *NewDevice) PairingID() logs.ID { return n.pid }

// Code returns the pairing code text to show on N's screen (PR-6).
func (n *NewDevice) Code() string { return must(crypto.FormatCode(n.code)) }

// PairingRequest is a verified upload on the existing device E, waiting for the user's confirmation.
type PairingRequest struct {
	Name    string
	Storage string
	up      pairingUpload
	kp      crypto.Secret
	pid     logs.ID
}

// ReceivePairing verifies a pairing upload on the existing device E with the code the user typed (PR-1): mac_u,
// U.pairing = pid, U.account = own account, N's bundle (BV-1…BV-5), the encrypted name, and that the pid was not
// used before on E. Every failure is ErrPairing.
func (d *Device) ReceivePairing(code string, u, mac []byte) (*PairingRequest, error) {
	c, err := crypto.ParseCode(code)
	if err != nil {
		return nil, wrapErr(ErrPairing, err)
	}
	kp, pid := deriveCode(c, "pairing")
	if d.used[pid] {
		return nil, ErrPairing
	}
	d.used[pid] = true // E discards a typed code after one use (PR-5)
	if len(u) > MaxUpload {
		return nil, ErrPairing
	}
	if err := crypto.VerifyMAC(kp, "pairing-upload", u, mac); err != nil {
		return nil, wrapErr(ErrPairing, err)
	}
	var up pairingUpload
	if err := cbor.Unmarshal(u, &up); err != nil {
		return nil, wrapErr(ErrPairing, err)
	}
	if up.Pairing != pid {
		return nil, ErrPairing
	}
	if up.Account != d.log.Account() {
		return nil, ErrPairing
	}
	name, err := crypto.CAEADOpen(kp, "pairing-name", mustCBOR(pairingNameAD{pid}), up.Name)
	if err != nil {
		return nil, wrapErr(ErrPairing, err)
	}
	if !validName(name) {
		return nil, ErrPairing
	}
	return &PairingRequest{Name: string(name), Storage: up.Storage, up: up, kp: kp, pid: pid}, nil
}

// validName checks a received name: valid UTF-8 within MaxName. (NFC is the writer's duty, EN-4; see the report.)
func validName(n []byte) bool {
	if len(n) > MaxName {
		return false
	}
	return utf8.Valid(n)
}

// checkHandover accepts an absent handover or canonical CBOR of at most MaxHandover bytes.
func checkHandover(h []byte) error {
	if len(h) == 0 {
		return nil
	}
	if len(h) > MaxHandover {
		return ErrOptions
	}
	var v any
	if err := cbor.Unmarshal(h, &v); err != nil {
		return wrapErr(ErrOptions, err)
	}
	return nil
}

// PairingResponse is E's answer {env, mac_c, head} (05 §3 step 4).
type PairingResponse struct {
	Envelope []byte
	MAC      []byte
	Head     logs.LogRef
}

// ApprovePairing appends add-authority for N after the user confirmed (05 §3 step 4) and returns the AK envelope
// (with pairing id and handover) and mac_c over N's bundle, E's kid, the head and H(env).
func (d *Device) ApprovePairing(r *PairingRequest, handover []byte) (*PairingResponse, *Output, error) {
	if err := d.writableNoPending(); err != nil {
		return nil, nil, err
	}
	if err := checkHandover(handover); err != nil {
		return nil, nil, err
	}
	l := d.log
	rec := logs.AuthorityRecord{
		ID: r.up.Authority, Kind: logs.AuthorityDevice, Bundle: r.up.Bundle,
		Name: encryptName(d.ak, l.Account(), r.up.Authority, l.Epoch().Epoch, r.Name), Storage: r.up.Storage,
	}
	b := newBuilder(l, d.opts.now())
	e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rec}, d.keys)
	if err := d.commit(b.out); err != nil {
		return nil, nil, err
	}
	head := e.Ref()
	env := sealAK(l.Account(), d.keys, r.up.Bundle.B, head.Hash, &r.pid, logs.AKPayload{AK: d.ak, Handover: logs.OptionalRaw(handover)})
	mac := must(crypto.MAC(r.kp, "pairing-confirm", mustCBOR(pairingConfirm{
		Pairing: r.pid, Account: l.Account(), Authority: r.up.Authority, Bundle: r.up.Bundle.B.Kid(),
		Sender: d.keys.Kid(), Head: head, Envelope: logs.HashOf(env.Bytes),
	})))
	return &PairingResponse{Envelope: env.Bytes, MAC: mac, Head: head}, &Output{Account: b.out,
		Envelopes: []Envelope{env}}, nil
}

// Finish completes the pairing on N (05 §3 steps 5–7): PR-2 (mac_c with own account, authority and bundle and the
// response's sender, head and H(env)), PR-3 (the served log contains head, which is N's add-authority signed by the
// envelope's sender), PR-4 (open the envelope with E's bundle from the log and check ak_commit). The device is
// confirmed (UC-1). It returns the device and the raw handover. Failures are ErrPairing (wrapping the cause).
func (n *NewDevice) Finish(resp PairingResponse, served []*logs.Entry) (*Device, []byte, error) {
	sender, ok := envelopeSender(resp.Envelope)
	if !ok {
		return nil, nil, ErrPairing
	}
	msg := mustCBOR(pairingConfirm{Pairing: n.pid, Account: n.account, Authority: n.authority, Bundle: n.keys.Kid(),
		Sender: sender, Head: resp.Head, Envelope: logs.HashOf(resp.Envelope)})
	if err := crypto.VerifyMAC(n.kp, "pairing-confirm", msg, resp.MAC); err != nil {
		return nil, nil, wrapErr(ErrPairing, err)
	}
	l, err := logs.ReplayAccount(n.account, served)
	if err != nil {
		return nil, nil, wrapErr(ErrPairing, err)
	}
	if err := l.Contains(resp.Head); err != nil {
		return nil, nil, wrapErr(ErrPairing, err)
	}
	if err := checkPairedEntry(l, n, resp.Head, sender); err != nil {
		return nil, nil, err
	}
	ak, handover, err := l.OpenAK(n.keys, resp.Head.Hash, &n.pid, resp.Envelope)
	if err != nil {
		return nil, nil, wrapErr(ErrPairing, err)
	}
	d := newDevice(l, n.keys, n.authority, ak, l.EpochAt(resp.Head.Seq).Epoch, StatusConfirmed, JoinedPairing, n.opts)
	return d, handover, nil
}

// LocalKeys returns the device-local wraps of a device (DV-1, AK-5), for example after pairing.
func (d *Device) LocalKeys() *Local { return d.local() }

// checkPairedEntry checks PR-3: the entry at head is N's add-authority and was signed by sender.
func checkPairedEntry(l *logs.AccountLog, n *NewDevice, head logs.LogRef, sender crypto.Kid) error {
	a, ok := l.Authority(n.authority)
	if !ok {
		return ErrPairing
	}
	if a.Added != head.Seq {
		return ErrPairing
	}
	if a.Kid() != n.keys.Kid() {
		return ErrPairing
	}
	by, _ := l.Authority(a.AddedBy)
	if by.Kid() != sender {
		return ErrPairing
	}
	return nil
}
