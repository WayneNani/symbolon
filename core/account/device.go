// Package account implements the client-side protocol steps of spec/05-protocols.md §1–§7 that produce and consume
// account-log entries and AK envelopes: account creation, adding authorities (devices, PRF passkeys, recovery
// codes), pairing (C2), head confirmation (05 §3.1, F1), recovery with a code, fork resolution, removal and
// compromise rotation. Transport is out of scope: functions take the values a server returned and return the
// values to store with it (Output). Every produced entry is validated by core/logs before it is returned.
//
// Errors: ErrPairing (PR-1, PR-2, PR-3), ErrConfirm (CF-1, CF-3), ErrCode (no recovery authority matches),
// ErrIdentity (identity wrap does not match the log), ErrState (operation not possible in the device's state),
// ErrOptions (invalid options), ErrAK (an AK or ak-prev wrap does not match the log), ErrAKOutdated (another device
// rotated; AdoptRotation first), ErrUnacknowledged (pending entries lost a race, 05 §18), ErrPersonalVault (the
// personal vault log given to a rotation is not ready), ErrSaved (a saved device state is rejected); and from
// core/logs logs.ErrUnconfirmed (AL-12, UC-2, UC-4), logs.ErrFork (FR-4:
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
	// ErrAK: an account key does not match ak_commit of its epoch in the validated log (AK-2), or an ak-prev wrap
	// of the history chain is missing or does not open (AK-4).
	ErrAK Error = "account: account key does not match the account log"
	// ErrAKOutdated: the account log moved to an epoch whose AK the device does not hold yet (another device
	// rotated); writes are refused until AdoptRotation or SetAK installs it.
	ErrAKOutdated Error = "account: account key outdated"
	// ErrUnacknowledged: the server holds other entries where this device's unacknowledged local entries were to
	// go (a lost race with another device); Discard them, sync and run the operation again (05 §18, RB-3).
	ErrUnacknowledged Error = "account: local entries conflict with the served log"
	// ErrPersonalVault: the personal vault log passed to a rotation is missing, belongs to another vault or is not
	// at the account's personal epoch (sync it, or complete a pending personal rotation first, 05 §6 step 4).
	ErrPersonalVault Error = "account: personal vault log not ready"
	// ErrSaved: a saved device state does not decode or does not match the account log or the KEK.
	ErrSaved Error = "account: saved device state rejected"
	// ErrAuthorityLimit: the operation would make more authorities active than the account log allows (AL-2,
	// logs.MaxActiveAuthorities); remove unused authorities first.
	ErrAuthorityLimit Error = "account: too many active authorities"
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

// MinPlatformSecret is the shortest platform secret (02 §7: at least 32 bytes).
const MinPlatformSecret = 32

// Options are the device-local parameters of operations that create a device authority.
type Options struct {
	// Platform is the platform secret from which the device KEK is derived per authority id (02 §7, DeviceKEK),
	// at least MinPlatformSecret bytes, from the platform module.
	Platform crypto.Secret
	Storage  string        // logs.StorageHardware or logs.StorageSoftware (DV-2)
	Name     string        // device name, already NFC-normalised by the caller (EN-4)
	Now      func() uint64 // clock for the informational entry time; nil means 0
	// Authority is the device authority id of a new device (Create, StartPairing, Recover, UnlockWithPasskey) when
	// the caller chose it before the device exists (05 §1.1 step 3, §3, §4: security keys are anchored to it first);
	// the zero id means a fresh one.
	Authority logs.ID
	// Generation is the generation of the keys of a new account (Create) or of a new device before it knows the
	// account log (StartPairing); 0 means generation 1 (crypto.Generation). A device that knows the account log
	// creates new key holders in the account's generation instead (Device.Generation, 28 CM-19). A generation this
	// build does not implement is ErrOptions.
	Generation uint64
}

// generation returns the generation of Options: Generation, or generation 1 for 0.
func (o Options) generation() uint64 {
	if o.Generation == 0 {
		return crypto.Generation
	}
	return o.Generation
}

// authority returns the chosen device authority id, or a fresh one.
func (o Options) authority() logs.ID {
	if o.Authority != (logs.ID{}) {
		return o.Authority
	}
	return logs.NewID()
}

// DeviceKEK returns KEK_dev = HKDF(ikm = platform_secret, salt = authority id, info = LABEL("device-kek"), L = 32)
// (02 §7). The device-local wraps (DV-1, AK-5) and the client-state key wrap (07 §2.2) are under it. A platform
// secret shorter than MinPlatformSecret is ErrOptions.
func DeviceKEK(platform crypto.Secret, authority logs.ID) (crypto.Secret, error) {
	if len(platform) < MinPlatformSecret {
		return nil, ErrOptions
	}
	return crypto.HKDF(platform, authority[:], crypto.Label("device-kek"), crypto.KeySize)
}

// kek returns the device KEK of an authority under the options' platform secret (checked by check).
func (o Options) kek(authority logs.ID) crypto.Secret { return must(DeviceKEK(o.Platform, authority)) }

func (o Options) check() error {
	if len(o.Platform) < MinPlatformSecret {
		return ErrOptions
	}
	if len(o.Name) > MaxName {
		return ErrOptions
	}
	if crypto.CheckGeneration(o.generation()) != nil {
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
	akEpoch   uint64                   // the epoch of ak (behind the log's epoch after another device rotated)
	prev      map[uint64]crypto.Secret // older AKs (AK-4); checked against ak_commit whenever used
	identity  *crypto.AuthorityKeys    // nil until created, rotated or loaded
	status    Status
	joined    Joined
	recovery  *logs.ID              // recovery authority used to join (UC-4)
	recKeys   *crypto.AuthorityKeys // its keys while this process holds them (Recover); not saved
	forked    bool
	opts      Options
	history   bool // confirmed by CF-5
	used      map[logs.ID]bool
	acked     uint64              // leading entries of log the server is known to hold (05 §18)
	distrust  map[crypto.Kid]bool // authorities removed in a branch this device abandoned (AcceptResolution)
	base      *snapshot           // the device before its first unacknowledged entry; nil when nothing is pending
}

// snapshot is the part of a device that a discarded operation restores (05 §18).
type snapshot struct {
	log       *logs.AccountLog
	acked     uint64
	ak        crypto.Secret
	akEpoch   uint64
	identity  *crypto.AuthorityKeys
	recovery  *logs.ID
	forked    bool
	wholesale bool // restore log and acked as they were even after a partial acknowledgement (fork resolution)
}

// newDevice returns a device over a validated log whose entries the server holds.
func newDevice(l *logs.AccountLog, keys *crypto.AuthorityKeys, authority logs.ID, ak crypto.Secret, akEpoch uint64,
	status Status, joined Joined, o Options) *Device {
	return &Device{log: l, keys: keys, authority: authority, ak: ak, akEpoch: akEpoch, prev: map[uint64]crypto.Secret{},
		status: status, joined: joined, opts: o, used: map[logs.ID]bool{}, acked: l.Len(), distrust: map[crypto.Kid]bool{}}
}

// Log returns the device's validated copy of the account log.
func (d *Device) Log() *logs.AccountLog { return d.log }

// Authority returns the device authority id.
func (d *Device) Authority() logs.ID { return d.authority }

// Kid returns the device authority kid.
func (d *Device) Kid() crypto.Kid { return d.keys.Kid() }

// Keys returns the device authority keys: the signer for the device's server sign-in (05 §17 SV-2) and the
// recipient keys of its own AK envelopes (sync.Engine.OpenAK).
func (d *Device) Keys() *crypto.AuthorityKeys { return d.keys }

// RecoveryAuthority returns the id of the recovery authority the device joined with, until CompleteRecovery removed
// it (UC-4); also after Restore.
func (d *Device) RecoveryAuthority() (logs.ID, bool) {
	if d.recovery == nil {
		return logs.ID{}, false
	}
	return *d.recovery, true
}

// RecoverySigner returns the keys of the recovery authority the device joined with, for the sign-in that certifies
// the new device's session key (05 §4 step 7, §17 SV-2). It is nil after CompleteRecovery and in a process that
// did not run Recover (the code is not saved).
func (d *Device) RecoverySigner() *crypto.AuthorityKeys {
	if d.recovery == nil {
		return nil
	}
	return d.recKeys
}

// Status returns the confirmation status (07 §4).
func (d *Device) Status() Status { return d.status }

// Joined returns how the device joined.
func (d *Device) Joined() Joined { return d.joined }

// ConfirmedByHistory reports whether the device was confirmed by CF-5 instead of another device.
func (d *Device) ConfirmedByHistory() bool { return d.history }

// Forked reports whether a fork stopped all writes (FR-4).
func (d *Device) Forked() bool { return d.forked }

// AK returns a copy of the newest account key the device holds (see AKEpoch).
func (d *Device) AK() crypto.Secret { return append(crypto.Secret{}, d.ak...) }

// AKEpoch returns the epoch of the newest account key the device holds. It is behind the log's epoch after another
// device rotated, until AdoptRotation or SetAK.
func (d *Device) AKEpoch() uint64 { return d.akEpoch }

// AKOf returns a copy of the account key of an epoch if the device holds it (the current AK or an older one loaded
// through the ak-prev chain, LoadAKChain) and it matches ak_commit of that epoch in the validated log (AK-2). It
// opens names and wraps written under older epochs (02 §3: authority names use the epoch of their record).
func (d *Device) AKOf(epoch uint64) (crypto.Secret, bool) {
	ak, ok := d.heldAK(epoch)
	if !ok {
		return nil, false
	}
	return append(crypto.Secret{}, ak...), true
}

// Identity returns the identity keys of the current epoch, or nil if they are not loaded.
func (d *Device) Identity() *crypto.AuthorityKeys { return d.identity }

// Sync validates the account log the server served (FR-1, FR-2). A fork stops all writes (FR-4, logs.ErrFork)
// until the user resolves it on this device (AcceptResolution, or ResolveFork with a recovery code); Sync never
// switches to another branch, even one that carries a resolve-fork.
//
// Entries this device committed but the server has not acknowledged yet (Pending) are compared separately (05
// §18): served entries are validated against the acknowledged prefix only. Served copies of pending entries
// acknowledge them; a served log that ends before them leaves them pending (upload them again); other entries
// where pending ones were to go are a lost race, not a fork: Sync returns ErrUnacknowledged and changes nothing
// but the acknowledged position, and the caller Discards and runs the operation again.
func (d *Device) Sync(served []*logs.Entry) error {
	if err := d.checkDistrust(served); err != nil {
		return err
	}
	if d.base == nil {
		return d.syncAcked(served)
	}
	return d.syncPending(served)
}

// checkDistrust refuses served entries beyond the acknowledged copy that an authority this device distrusts signed
// (removed on a branch it abandoned, FR-5): a re-added kid of such an authority is not accepted again (formal
// finding F3, defence in depth beyond AL-2, which forbids only active kids).
func (d *Device) checkDistrust(served []*logs.Entry) error {
	for _, e := range served {
		if e.Seq < d.acked {
			continue
		}
		for _, s := range e.Sigs {
			if d.distrust[s.Kid] {
				return fmt.Errorf("%w: entry %d signed by an authority removed on an abandoned branch (FR-5)",
					logs.ErrUnauthorised, e.Seq)
			}
		}
	}
	return nil
}

// syncAcked syncs a log without pending entries; every entry it keeps came from the server.
func (d *Device) syncAcked(served []*logs.Entry) error {
	err := d.log.Sync(served)
	d.acked = d.log.Len()
	if isFork(err) {
		d.forked = true
	}
	return err
}

// AcceptResolution switches the device to a served branch that resolves a fork of its account log, after the user
// on this device compared both branches and chose the served one (FR-5, 05 §5; the conditions are those of
// logs.AccountLog.Resolve, checked against the acknowledged copy). Pending entries are dropped together with the
// keys of the operations that made them (05 §18). Every authority the abandoned copy lists as removed stays
// distrusted: later rotations of this device seal no AK to it even if the accepted branch lists it as active. The
// device's AK may be outdated afterwards (AdoptRotation). A rejected branch leaves the device unchanged (ErrFork).
func (d *Device) AcceptResolution(served []*logs.Entry) (logs.Resolution, error) {
	acked := must(logs.ReplayAccount(d.log.Account(), d.log.Entries()[:d.acked])) // a prefix of a validated log
	res, err := acked.Resolve(served)
	if err != nil {
		return logs.Resolution{}, err
	}
	for _, k := range d.log.RemovedKids() {
		d.distrust[k] = true
	}
	if d.base != nil {
		d.dropPending()
	}
	d.log, d.acked, d.forked = acked, acked.Len(), false
	return res, nil
}

// syncPending validates served against the acknowledged prefix and then compares it with the pending entries.
// served may start inside the pending entries (a caller that fetches from its log's length): a first entry equal
// to the own entry at that seq shows that the server holds the own entries before it; a different one, or an
// empty served log, cannot be told apart from a lost race and is reported as ErrUnacknowledged.
func (d *Device) syncPending(served []*logs.Entry) error {
	if len(served) == 0 {
		return ErrUnacknowledged
	}
	if s := served[0].Seq; s > d.acked {
		if mine, ok := d.log.Entry(s); ok {
			if mine.Hash() != served[0].Hash() {
				return ErrUnacknowledged
			}
			d.acked = s
		}
	}
	acked := must(logs.ReplayAccount(d.log.Account(), d.log.Entries()[:d.acked])) // a prefix of a validated log
	err := acked.Sync(served)
	if isFork(err) {
		d.forked = true
	}
	if err != nil {
		return err
	}
	match := d.acked
	for ; match < d.log.Len(); match++ {
		e, ok := acked.Entry(match)
		if !ok {
			break
		}
		mine, _ := d.log.Entry(match)
		if e.Hash() != mine.Hash() {
			break
		}
	}
	d.acked = match
	if match == d.log.Len() {
		d.log, d.acked, d.base = acked, acked.Len(), nil
		return nil
	}
	if match < acked.Len() {
		return ErrUnacknowledged
	}
	return nil
}

// dropPending forgets the pending entries and restores the keys held before them (a branch switch dropped them);
// the caller installs the served branch.
func (d *Device) dropPending() {
	s := d.base
	d.base = nil
	d.ak, d.akEpoch, d.identity, d.recovery = s.ak, s.akEpoch, s.identity, s.recovery
}

// Pending returns the entries this device committed that the server has not acknowledged yet, in order.
func (d *Device) Pending() []*logs.Entry { return d.log.Entries()[d.acked:] }

// Acknowledge records that the server holds the log up to head, for example after a successful upload (Sync also
// acknowledges served copies of pending entries). head must be a position of the device's log.
func (d *Device) Acknowledge(head logs.LogRef) error {
	if err := d.log.Contains(head); err != nil {
		return err
	}
	if head.Seq < d.acked {
		return nil
	}
	d.acked = head.Seq + 1
	if d.acked == d.log.Len() {
		d.base = nil
	}
	return nil
}

// Discard drops every pending entry and returns the device to the last acknowledged position: the log prefix the
// server holds and the AK, identity and recovery marker the device held before the discarded operation (05 §18).
// After a discarded fork resolution the device is back in the state before its first pending entry (its forked
// state if it had none, RB-5). It fails with ErrState for an
// account whose genesis the server never acknowledged (upload it again instead).
func (d *Device) Discard() error {
	s := d.base
	if s == nil {
		return nil
	}
	if s.log.Len() == 0 {
		return ErrState
	}
	d.ak, d.akEpoch, d.identity, d.recovery, d.forked = s.ak, s.akEpoch, s.identity, s.recovery, s.forked
	d.base = nil
	if s.wholesale {
		d.log, d.acked = s.log, s.acked
		return nil
	}
	if d.acked > s.acked {
		d.log = must(logs.ReplayAccount(d.log.Account(), d.log.Entries()[:d.acked]))
		return nil
	}
	d.log, d.acked = s.log, s.acked
	return nil
}

// snap returns the restorable part of the device.
func (d *Device) snap() *snapshot {
	return &snapshot{log: d.log, acked: d.acked, ak: d.ak, akEpoch: d.akEpoch, identity: d.identity,
		recovery: d.recovery, forked: d.forked}
}

func isFork(err error) bool { return errors.Is(err, logs.ErrFork) }

// writable checks the gates every write passes: no fork (FR-4), confirmed (AL-12, UC-2), the AK of the log's
// current epoch.
func (d *Device) writable() error {
	if d.forked {
		return logs.ErrFork
	}
	if d.status != StatusConfirmed {
		return logs.ErrUnconfirmed
	}
	if !d.akCurrent() {
		return ErrAKOutdated
	}
	return nil
}

// AKCurrent reports whether the device holds the AK of the log's current epoch (AK-2 checked); false after another
// device rotated until AdoptRotation or SetAK installs the new AK.
func (d *Device) AKCurrent() bool { return d.akCurrent() }

// akCurrent reports whether the device holds the AK of the log's current epoch.
func (d *Device) akCurrent() bool {
	if d.akEpoch != d.log.Epoch().Epoch {
		return false
	}
	return d.holds(d.akEpoch, d.ak)
}

// holds reports whether ak matches ak_commit of epoch in the validated log (AK-2).
func (d *Device) holds(epoch uint64, ak crypto.Secret) bool {
	ep, ok := d.log.EpochOf(epoch)
	if !ok {
		return false
	}
	return logs.SameCommit(logs.AKCommit(d.log.Account(), epoch, ak), ep.AKCommit)
}

// heldAK returns the AK of epoch if the device holds it (current or history) and it matches ak_commit.
func (d *Device) heldAK(epoch uint64) (crypto.Secret, bool) {
	ak := d.prev[epoch]
	if epoch == d.akEpoch {
		ak = d.ak
	}
	if !d.holds(epoch, ak) {
		return nil, false
	}
	return ak, true
}

// SetAK installs an account key of the given epoch after checking ak_commit of that epoch in the device's
// validated log (AK-2): it becomes the device's current AK if it is at least as new as the one held or the one held
// no longer matches the log (after a branch switch); otherwise it joins the history (AK-4). Installing a newer
// epoch unloads the identity (LoadIdentity loads the new one). Saved and LocalKeys reflect the new AK.
func (d *Device) SetAK(epoch uint64, ak crypto.Secret) error {
	if !d.holds(epoch, ak) {
		return ErrAK
	}
	ak = append(crypto.Secret{}, ak...)
	if epoch < d.akEpoch {
		if d.holds(d.akEpoch, d.ak) {
			d.prev[epoch] = ak
			return nil
		}
	}
	if epoch != d.akEpoch {
		d.prev[d.akEpoch] = d.ak
		d.identity = nil
	}
	d.ak, d.akEpoch = ak, epoch
	return nil
}

// AdoptRotation installs the AK of a rotation another device appended (AL-6, AK-3) after the device synced the
// account log: it opens the envelope of the newest entry that delivers an AK to this device (from the authority
// that signed exactly that entry, naming that entry, with the AK matching ak_commit) and returns the new
// device-local wraps (AK-5). It returns nil, nil if the device already holds the current AK, ErrState if the log
// lists no delivery to this device (it is not an active authority), logs.ErrEnvelope for an envelope that fails
// AK-2/AK-3, and ErrAKOutdated if the newest delivery is still older than the current epoch (the device's own
// rotation whose AK it lost). The identity of the new epoch is loaded afterwards (LoadIdentity).
func (d *Device) AdoptRotation(envs Envelopes) (*Local, error) {
	if d.akCurrent() {
		return nil, nil
	}
	dl, ok := d.log.LatestAKDelivery(d.Kid())
	if !ok {
		return nil, ErrState
	}
	de, _ := d.log.Entry(dl.Entry.Seq) // a position of the validated log
	for _, s := range de.Sigs {
		if d.distrust[s.Kid] {
			return nil, fmt.Errorf("%w: AK delivered by an authority removed on an abandoned branch (FR-5)", logs.ErrEnvelope)
		}
	}
	ak, _, err := d.log.OpenAK(d.keys, dl.Entry.Hash, nil, envs[EnvelopeKey{Entry: dl.Entry.Hash, Recipient: d.Kid()}])
	if err != nil {
		return nil, err
	}
	must(0, d.SetAK(dl.Epoch, ak)) // OpenAK checked ak_commit of that epoch
	if !d.akCurrent() {
		return nil, ErrAKOutdated
	}
	return d.local(), nil
}

// LoadAKChain walks the ak-prev chain (AK-4) from the device's current AK back to epoch 0 with the ak-prev wraps
// the server returned: each step takes the wrap whose hash the rotate entry of that epoch references, opens it and
// checks ak_commit of the older epoch. Epochs already held are skipped. It returns the number of AKs added; a
// missing or wrong wrap stops the walk with ErrAK (the AKs found so far are kept).
func (d *Device) LoadAKChain(wraps [][]byte) (int, error) {
	byRef := make(map[logs.Hash][]byte, len(wraps))
	for _, w := range wraps {
		byRef[logs.HashOf(w)] = w
	}
	n := 0
	for i := d.akEpoch; i > 0; i-- {
		if _, ok := d.heldAK(i - 1); ok {
			continue
		}
		cur, ok := d.heldAK(i)
		if !ok {
			return n, ErrAK
		}
		ep, _ := d.log.EpochOf(i) // held, so in the log
		w, ok := byRef[ep.AKPrev]
		if !ok {
			return n, ErrAK
		}
		old, err := crypto.Unwrap(cur, "ak-prev", mustCBOR(akPrevAD{d.log.Account(), i - 1}), w)
		if err != nil {
			return n, wrapErr(ErrAK, err)
		}
		if err := d.SetAK(i-1, old); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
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

// at returns the position the next entry extends, {seq − 1, prev} (the at of a binding tag, 02 §3.4). The builder
// of a device always continues a log with a genesis.
func (b *builder) at() logs.LogRef { return logs.LogRef{Seq: b.next - 1, Hash: *b.prev} }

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
// unchanged) and installs the result. The entries are pending until the server acknowledges them (05 §18); the
// first pending entry records the device as it was before (Discard).
func (d *Device) commit(entries []*logs.Entry) error {
	l, err := logs.ReplayAccount(d.log.Account(), append(d.log.Entries(), entries...))
	if err != nil {
		return err
	}
	if d.base == nil {
		d.base = d.snap()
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
// at binds the history up to the record (02 §3.4): the position the adding entry extends.
type bindMsg struct {
	Account   logs.ID            `cbor:"account"`
	Genesis   logs.Hash          `cbor:"genesis"` // entry_hash of the account-log genesis (03 §1)
	Authority logs.ID            `cbor:"authority"`
	Kind      logs.AuthorityKind `cbor:"kind"`
	At        logs.LogRef        `cbor:"at"` // {seq − 1, prev} of the add-authority entry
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

// BindKey returns K_bind = HKDF(secret, salt = authority, info = LABEL("authority-bind"), 32) (02 §3.4) of
// generation 1. The tag is computed only over a head the writer has validated and K_bind is wiped right after; a
// writer that loses the append race runs the whole operation again (RB-3: a passkey needs a new assertion), it never
// keeps K_bind.
func BindKey(secret crypto.Secret, authority logs.ID) crypto.Secret {
	return bindKeyOf(crypto.Generation, secret, authority)
}

// bindKeyOf is BindKey of the generation g of the record's bundle, with that generation's label (01 GN-7). g is the
// generation of a parsed bundle or of the account, so the build implements it.
func bindKeyOf(g uint64, secret crypto.Secret, authority logs.ID) crypto.Secret {
	return must(crypto.HKDF(secret, authority[:], must(crypto.LabelOf(g, "authority-bind")), crypto.KeySize))
}

// bindLabel is the MAC label of the binding tag (02 §3.4).
const bindLabel = "authority-bind"

// BindTag returns the authority binding tag (02 §3.4, formal finding F2): MAC(K_bind, "authority-bind", {account:
// id, genesis: entry_hash of the genesis, authority: id, kind: text, at: LogRef}), where at = {seq − 1, prev} of the
// add-authority entry that carries the record and kb = BindKey(secret, authority). Verifiers compare it in constant
// time (crypto.VerifyMAC, 01 §2).
func BindTag(kb crypto.Secret, account logs.ID, genesis logs.Hash, authority logs.ID, kind logs.AuthorityKind,
	at logs.LogRef) logs.Hash {
	return logs.Hash(must(crypto.MAC(kb, bindLabel, mustCBOR(bindMsg{account, genesis, authority, kind, at}))))
}

// PRFInput returns the WebAuthn PRF input of a passkey authority of generation 1: LABEL("prf") ‖ account ‖
// authority (02 §3.2).
func PRFInput(account, authority logs.ID) []byte {
	return must(PRFInputOf(crypto.Generation, account, authority))
}

// PRFInputOf returns the PRF input of a passkey authority of generation g, with that generation's label (01 GN-7):
// a PRF output of one generation gives nothing in another. The caller takes g from the passkey's record (an existing
// passkey) or from Device.Generation (a new one). A generation this build does not implement is
// crypto.ErrGeneration.
func PRFInputOf(g uint64, account, authority logs.ID) ([]byte, error) {
	l, err := crypto.LabelOf(g, "prf")
	if err != nil {
		return nil, err
	}
	return append(append(l, account[:]...), authority[:]...), nil
}

// Generation returns the generation in which the device creates new key holders of the account (28 CM-19): the
// generation of the account's current identity. New devices, passkeys, recovery codes, emergency authorities and
// the identity of a rotation get it.
func (d *Device) Generation() uint64 { return accountGeneration(d.log) }

// accountGeneration returns the generation of the current identity of l (CM-19).
func accountGeneration(l *logs.AccountLog) uint64 { return l.Epoch().Identity.Generation() }

// recordGeneration returns the generation of an authority's recorded bundle: the generation in which its secret
// derives its keys and its binding key (GN-7).
func recordGeneration(a *logs.Authority) uint64 { return a.Bundle.B.Generation() }

// wrapKey wraps a key under a KEK of the right size.
func wrapKey(kek crypto.Secret, label string, ad any, key crypto.Secret) []byte {
	return must(crypto.Wrap(kek, label, mustCBOR(ad), key))
}

// local returns the device-local wraps of the authority seed and the AK cache.
func (d *Device) local() *Local {
	ep := d.akEpoch
	return &Local{
		AuthorityWrap: must(crypto.WrapAuthority(d.opts.kek(d.authority), "authority", mustCBOR(authorityAD{d.authority}),
			d.keys)),
		AKWrap:  wrapKey(d.opts.kek(d.authority), "ak", nameAD{d.log.Account(), d.authority, ep}, d.ak),
		AKEpoch: ep,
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
