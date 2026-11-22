// Package account implements the client-side protocol steps of spec/05-protocols.md §1–§7 that produce and consume
// account-log entries and AK envelopes: account creation, adding authorities (devices, PRF passkeys, recovery
// codes), pairing (C2), head confirmation (05 §3.1, F1), recovery with a code, fork resolution, removal and
// compromise rotation. Transport is out of scope: functions take the values a server returned and return the
// values to store with it (Output). Every produced entry is validated by core/logs before it is returned.
//
// Errors: ErrPairing (PR-1, PR-2, PR-3), ErrConfirm (CF-1, CF-3), ErrCode (no recovery authority matches),
// ErrIdentity (identity wrap does not match the log), ErrState (operation not possible in the device's state),
// ErrOptions (invalid options); and from core/logs logs.ErrUnconfirmed (AL-12, UC-2, UC-4), logs.ErrFork (FR-4:
// writes stopped), logs.ErrPendingRotation (AL-5), logs.ErrBinding (AB-2, PK-4), logs.ErrEnvelope (AK-3) and the
// replay errors. Errors that wrap a cause keep it in the chain (errors.Is works for both).
package account

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Error is the type of the sentinel errors of this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Sentinel errors.
const (
	// ErrPairing: a pairing message failed PR-1…PR-4 (MAC, account, bundle, used pairing id, head, envelope).
	ErrPairing Error = "account: pairing failed"
	// ErrConfirm: a head-confirmation message failed CF-1 or CF-3.
	ErrConfirm Error = "account: head confirmation failed"
	// ErrCode: the recovery code matches no active recovery authority of the presented account.
	ErrCode Error = "account: code not valid for this account"
	// ErrIdentity: an identity wrap does not open or does not match the identity in the log.
	ErrIdentity Error = "account: identity does not match the account log"
	// ErrState: the operation is not possible in the device's current state.
	ErrState Error = "account: operation not possible in this state"
	// ErrOptions: invalid options (KEK size, storage class).
	ErrOptions Error = "account: invalid options"
)

// wrapErr returns an error that matches both sentinel and cause.
func wrapErr(sentinel, cause error) error { return fmt.Errorf("%w: %w", sentinel, cause) }

// Status is the confirmation status of a device (07 §4).
type Status string

// Statuses.
const (
	StatusConfirmed   Status = "confirmed"
	StatusUnconfirmed Status = "unconfirmed"
)

// Joined records how a device joined the account (07 §2).
type Joined string

// Ways to join.
const (
	JoinedGenesis  Joined = "genesis"
	JoinedPairing  Joined = "pairing"
	JoinedPasskey  Joined = "passkey"
	JoinedRecovery Joined = "recovery"
)

// MaxName is the longest device or authority name in bytes (its ciphertext must fit logs.MaxNameCiphertext).
const MaxName = logs.MaxNameCiphertext - crypto.Overhead

// Options are the device-local parameters of operations that create a device authority.
type Options struct {
	KEK     crypto.Secret // device KEK (02 §7), 32 bytes, from the platform module
	Storage string        // logs.StorageHardware or logs.StorageSoftware (DV-2)
	Name    string        // device name, already NFC-normalised by the caller (EN-4)
	Now     func() uint64 // clock for the informational entry time; nil means 0
}

func (o Options) check() error {
	if len(o.KEK) != crypto.KeySize {
		return ErrOptions
	}
	if len(o.Name) > MaxName {
		return ErrOptions
	}
	switch o.Storage {
	case logs.StorageHardware, logs.StorageSoftware:
		return nil
	default:
		return ErrOptions
	}
}

func (o Options) now() uint64 {
	if o.Now == nil {
		return 0
	}
	return o.Now()
}

// Envelope is an AK envelope to store with the server, addressed to an authority for an entry (AK-3).
type Envelope struct {
	Entry     logs.Hash
	Recipient crypto.Kid
	Bytes     []byte
}

// EnvelopeKey selects the envelope for an entry and a recipient.
type EnvelopeKey struct {
	Entry     logs.Hash
	Recipient crypto.Kid
}

// Envelopes are the AK envelopes a server returned, by entry and recipient.
type Envelopes map[EnvelopeKey][]byte

// Blob kinds stored with the server and referenced by hash.
const (
	BlobIdentity = "identity" // Wrap(AK_e, "identity", …) (ID-K1)
	BlobAKPrev   = "ak-prev"  // Wrap(AK_{e+1}, "ak-prev", …) (AK-4)
	BlobKeyring  = "keyring"  // Wrap(AK_e, "tk", …) (TK-2)
)

// Blob is a wrap stored with the server.
type Blob struct {
	Kind  string
	Ref   logs.Hash // H(Bytes)
	Bytes []byte
	Vault logs.ID // keyring wraps: the vault
	Epoch uint64  // identity: account epoch; keyring: TK epoch
}

// Local is device-only key material (DV-1, AK-5); it never leaves the device.
type Local struct {
	AuthorityWrap []byte // Wrap(KEK_dev, "authority", {authority}, seed)
	AKWrap        []byte // Wrap(KEK_dev, "ak", {account, authority, epoch}, AK_e)
	AKEpoch       uint64
}

// Output is everything an operation asks the caller to store: account-log and personal-vault entries (in order),
// AK envelopes, wraps, and device-local keys.
type Output struct {
	Account   []*logs.Entry
	Vault     []*logs.Entry
	Envelopes []Envelope
	Blobs     []Blob
	Local     *Local
}

// AddTo adds the output's envelopes to m.
func (o *Output) AddTo(m Envelopes) {
	for _, e := range o.Envelopes {
		m[EnvelopeKey{Entry: e.Entry, Recipient: e.Recipient}] = e.Bytes
	}
}

// Device is the client state of one device authority of an account.
type Device struct {
	log       *logs.AccountLog
	keys      *crypto.AuthorityKeys
	authority logs.ID
	ak        crypto.Secret
	identity  *crypto.AuthorityKeys // nil until created, rotated or loaded
	status    Status
	joined    Joined
	recovery  *logs.ID // recovery authority used to join (UC-4)
	forked    bool
	opts      Options
	history   bool // confirmed by CF-5
	used      map[logs.ID]bool
}

// Log returns the device's validated copy of the account log.
func (d *Device) Log() *logs.AccountLog { return d.log }

// Authority returns the device authority id.
func (d *Device) Authority() logs.ID { return d.authority }

// Kid returns the device authority kid.
func (d *Device) Kid() crypto.Kid { return d.keys.Kid() }

// Status returns the confirmation status (07 §4).
func (d *Device) Status() Status { return d.status }

// Joined returns how the device joined.
func (d *Device) Joined() Joined { return d.joined }

// ConfirmedByHistory reports whether the device was confirmed by CF-5 instead of another device.
func (d *Device) ConfirmedByHistory() bool { return d.history }

// Forked reports whether a fork stopped all writes (FR-4).
func (d *Device) Forked() bool { return d.forked }

// AK returns a copy of the current account key.
func (d *Device) AK() crypto.Secret { return append(crypto.Secret{}, d.ak...) }

// Identity returns the identity keys of the current epoch, or nil if they are not loaded.
func (d *Device) Identity() *crypto.AuthorityKeys { return d.identity }

// Sync validates the account log the server served (FR-1, FR-2, FR-5). A fork stops all writes (FR-4) until
// ResolveFork; a branch switch by a valid resolve-fork is reported by switched. After a switch the device's AK may
// be outdated; the caller reopens the newest envelope.
func (d *Device) Sync(served []*logs.Entry) (switched bool, err error) {
	switched, err = d.log.Sync(served)
	if isFork(err) {
		d.forked = true
	}
	return switched, err
}

func isFork(err error) bool { return errors.Is(err, logs.ErrFork) }

// writable checks the gates every write passes: no fork (FR-4), confirmed (AL-12, UC-2).
func (d *Device) writable() error {
	if d.forked {
		return logs.ErrFork
	}
	if d.status != StatusConfirmed {
		return logs.ErrUnconfirmed
	}
	return nil
}

// writableNoPending additionally refuses everything but removals and rotations while a rotation is pending (AL-5).
func (d *Device) writableNoPending() error {
	if err := d.writable(); err != nil {
		return err
	}
	if d.log.PendingRotation() {
		return logs.ErrPendingRotation
	}
	return nil
}

// builder chains new account-log entries after a log head.
type builder struct {
	account logs.ID
	next    uint64
	prev    *logs.Hash
	now     uint64
	out     []*logs.Entry
}

func newBuilder(l *logs.AccountLog, now uint64) *builder {
	b := &builder{account: l.Account(), next: l.Len(), now: now}
	if l.Len() > 0 {
		h := l.Head().Hash
		b.prev = &h
	}
	return b
}

// add builds, signs and records the next entry.
func (b *builder) add(typ string, body any, signers ...*crypto.AuthorityKeys) *logs.Entry {
	e := must(logs.NewEntry(logs.Draft{
		Log: logs.LogID{Kind: logs.KindAccount, ID: b.account}, Seq: b.next, Prev: b.prev, Time: b.now,
		Type: typ, Body: body,
	})).Sign(signers...)
	h := e.Hash()
	b.prev = &h
	b.next++
	b.out = append(b.out, e)
	return e
}

// commit validates the new entries on top of the device's log (by replay, so a failure leaves the device
// unchanged) and installs the result.
func (d *Device) commit(entries []*logs.Entry) error {
	l, err := logs.ReplayAccount(d.log.Account(), append(d.log.Entries(), entries...))
	if err != nil {
		return err
	}
	d.log = l
	return nil
}

// sealAK returns the AK envelope from sender to the authority with bundle to for the entry (AK-3, AL-3, AL-6).
func sealAK(account logs.ID, sender *crypto.AuthorityKeys, to *crypto.Bundle, entry logs.Hash, pairing *logs.ID,
	payload logs.AKPayload) Envelope {
	env := must(crypto.SCSeal(sender, to, logs.AKContextBytes(account, entry, pairing), mustCBOR(payload)))
	return Envelope{Entry: entry, Recipient: to.Kid(), Bytes: env}
}

// AD and message structures (02 §3.4, §11).
type nameAD struct {
	Account   logs.ID `cbor:"account"`
	Authority logs.ID `cbor:"authority"`
	Epoch     uint64  `cbor:"epoch"`
}

type identityAD struct {
	Account  logs.ID    `cbor:"account"`
	Epoch    uint64     `cbor:"epoch"`
	Identity crypto.Kid `cbor:"identity"`
}

type keyringAD struct {
	Account logs.ID `cbor:"account"`
	AKEpoch uint64  `cbor:"ak_epoch"`
	Vault   logs.ID `cbor:"vault"`
	Epoch   uint64  `cbor:"epoch"`
}

type akPrevAD struct {
	Account logs.ID `cbor:"account"`
	Epoch   uint64  `cbor:"epoch"`
}

type authorityAD struct {
	Authority logs.ID `cbor:"authority"`
}

// bindMsg is the message of the authority binding tag. Per formal finding F2 it binds the genesis entry hash, not
// only the genesis kid: a removed authority knows the identity-0 key and could build another genesis with that kid.
type bindMsg struct {
	Account   logs.ID            `cbor:"account"`
	Genesis   logs.Hash          `cbor:"genesis"` // entry_hash of the account-log genesis (03 §1)
	Authority logs.ID            `cbor:"authority"`
	Kind      logs.AuthorityKind `cbor:"kind"`
}

// encryptName returns CAEAD(AK_e, "authority-name", {account, authority, epoch}, name) (02 §3).
func encryptName(ak crypto.Secret, account, authority logs.ID, epoch uint64, name string) []byte {
	return must(crypto.CAEADSeal(ak, "authority-name", mustCBOR(nameAD{account, authority, epoch}), []byte(name)))
}

// DecryptName opens an authority name with the AK of the epoch it was written under.
func DecryptName(ak crypto.Secret, account logs.ID, a *logs.Authority, epoch uint64) (string, error) {
	pt, err := crypto.CAEADOpen(ak, "authority-name", mustCBOR(nameAD{account, a.ID, epoch}), a.Name)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// BindTag returns the authority binding tag (02 §3.4 as amended by formal finding F2):
// MAC(K_bind, "authority-bind", {account: id, genesis: entry_hash of the genesis, authority: id, kind: text}) with
// K_bind = HKDF(secret, salt = authority, info = LABEL("authority-bind"), 32).
func BindTag(secret crypto.Secret, account logs.ID, genesis logs.Hash, authority logs.ID,
	kind logs.AuthorityKind) logs.Hash {
	kb := must(crypto.HKDF(secret, authority[:], crypto.Label("authority-bind"), crypto.KeySize))
	return logs.Hash(must(crypto.MAC(kb, "authority-bind", mustCBOR(bindMsg{account, genesis, authority, kind}))))
}

// PRFInput returns the WebAuthn PRF input of a passkey authority: LABEL("prf") ‖ account ‖ authority (02 §3.2).
func PRFInput(account, authority logs.ID) []byte {
	return append(append(crypto.Label("prf"), account[:]...), authority[:]...)
}

// wrapKey wraps a key under a KEK of the right size.
func wrapKey(kek crypto.Secret, label string, ad any, key crypto.Secret) []byte {
	return must(crypto.Wrap(kek, label, mustCBOR(ad), key))
}

// local returns the device-local wraps of the authority seed and the AK cache.
func (d *Device) local() *Local {
	ep := d.log.Epoch().Epoch
	return &Local{
		AuthorityWrap: wrapKey(d.opts.KEK, "authority", authorityAD{d.authority}, d.keys.Seed()),
		AKWrap:        wrapKey(d.opts.KEK, "ak", nameAD{d.log.Account(), d.authority, ep}, d.ak),
		AKEpoch:       ep,
	}
}

func randomKey() crypto.Secret {
	k := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(k) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	return k
}

func mustCBOR(v any) []byte { return must(cbor.Marshal(v)) }

// must panics on errors that checked inputs cannot produce (fixed structures, keys of checked size, bounded
// payloads). Untrusted input never reaches it unchecked.
func must[T any](v T, err error) T {
	if err != nil {
		panic("account: internal invariant violated")
	}
	return v
}
