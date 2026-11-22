package account

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Limits of a saved device state.
const (
	// MaxSaved bounds an encoded Saved before it is decoded.
	MaxSaved = 96 << 10
	// MaxDistrust bounds the number of distrusted authority kids in a Saved.
	MaxDistrust = 1024
	// MaxUsed bounds the number of used pairing ids in a Saved.
	MaxUsed      = 4096
	savedVersion = 1
)

// Saved is the device-local state from which a process rebuilds a Device (Restore): everything except the account
// log (kept as validated entries next to it, replayed with logs.ReplayAccount) and the KEK (from the platform
// module). The wraps in Local are under KEK_dev (DV-1, AK-5); the AK history (AK-4) and pending entries (05 §18)
// are not saved: the history is reloaded with LoadAKChain, and a process persists the account log only with
// entries the server acknowledged.
type Saved struct {
	Authority logs.ID
	Status    Status
	Joined    Joined
	Recovery  *logs.ID     // recovery authority used to join, until CompleteRecovery (UC-4)
	History   bool         // confirmed by CF-5
	Used      []logs.ID    // pairing ids used on this device (PR-5), sorted
	Distrust  []crypto.Kid // authorities removed in a branch this device abandoned (AcceptResolution), sorted
	Local     Local        // AuthorityWrap, AKWrap, AKEpoch
}

// savedWire is the CBOR form of Saved.
type savedWire struct {
	V             uint64       `cbor:"v"`
	Authority     logs.ID      `cbor:"authority"`
	Status        Status       `cbor:"status"`
	Joined        Joined       `cbor:"joined"`
	Recovery      *logs.ID     `cbor:"recovery,omitempty"`
	History       bool         `cbor:"history"`
	Used          []logs.ID    `cbor:"used"`
	AuthorityWrap []byte       `cbor:"authority_wrap"`
	AKWrap        []byte       `cbor:"ak_wrap"`
	AKEpoch       uint64       `cbor:"ak_epoch"`
	Distrust      []crypto.Kid `cbor:"distrust,omitempty"`
}

// Saved returns the device's saved state with fresh wraps of its seed and newest AK under the KEK of its options.
func (d *Device) Saved() *Saved {
	used := make([]logs.ID, 0, len(d.used))
	for id := range d.used {
		used = append(used, id)
	}
	slices.SortFunc(used, compareID)
	var rec *logs.ID
	if d.recovery != nil {
		r := *d.recovery
		rec = &r
	}
	var distrust []crypto.Kid
	for k := range d.distrust {
		distrust = append(distrust, k)
	}
	slices.SortFunc(distrust, compareKid)
	return &Saved{Authority: d.authority, Status: d.status, Joined: d.joined, Recovery: rec, History: d.history,
		Used: used, Distrust: distrust, Local: *d.local()}
}

func compareID(a, b logs.ID) int { return bytes.Compare(a[:], b[:]) }

func compareKid(a, b crypto.Kid) int { return bytes.Compare(a[:], b[:]) }

// Encode returns the canonical CBOR encoding of the saved state.
func (s *Saved) Encode() []byte {
	used := s.Used
	if used == nil {
		used = []logs.ID{}
	}
	return mustCBOR(savedWire{V: savedVersion, Authority: s.Authority, Status: s.Status, Joined: s.Joined,
		Recovery: s.Recovery, History: s.History, Used: used, AuthorityWrap: s.Local.AuthorityWrap,
		AKWrap: s.Local.AKWrap, AKEpoch: s.Local.AKEpoch, Distrust: s.Distrust})
}

// DecodeSaved decodes a saved state strictly: size limit before decoding, canonical CBOR without unknown keys,
// version 1, a known status and way of joining, at most MaxUsed pairing ids and at most MaxDistrust distrusted kids,
// each in strictly ascending order. Every
// failure is ErrSaved. Whether it matches an account log and a KEK is checked by Restore.
func DecodeSaved(b []byte) (*Saved, error) {
	if len(b) > MaxSaved {
		return nil, ErrSaved
	}
	var w savedWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, wrapErr(ErrSaved, err)
	}
	if w.V != savedVersion {
		return nil, ErrSaved
	}
	if !validStatus(w.Status) {
		return nil, ErrSaved
	}
	if !validJoined(w.Joined) {
		return nil, ErrSaved
	}
	if w.Used == nil {
		return nil, ErrSaved
	}
	if len(w.Used) > MaxUsed {
		return nil, ErrSaved
	}
	for i := 1; i < len(w.Used); i++ {
		if compareID(w.Used[i-1], w.Used[i]) >= 0 {
			return nil, ErrSaved
		}
	}
	if len(w.Distrust) > MaxDistrust {
		return nil, ErrSaved
	}
	for i := 1; i < len(w.Distrust); i++ {
		if compareKid(w.Distrust[i-1], w.Distrust[i]) >= 0 {
			return nil, ErrSaved
		}
	}
	return &Saved{Authority: w.Authority, Status: w.Status, Joined: w.Joined, Recovery: w.Recovery,
		History: w.History, Used: w.Used, Distrust: w.Distrust,
		Local: Local{AuthorityWrap: w.AuthorityWrap, AKWrap: w.AKWrap, AKEpoch: w.AKEpoch}}, nil
}

func validStatus(s Status) bool {
	switch s {
	case StatusConfirmed, StatusUnconfirmed:
		return true
	default:
		return false
	}
}

func validJoined(j Joined) bool {
	switch j {
	case JoinedGenesis, JoinedPairing, JoinedPasskey, JoinedRecovery:
		return true
	default:
		return false
	}
}

// Restore rebuilds a device from its saved state and its validated account log (logs.ReplayAccount over the
// locally cached entries): it unwraps the authority seed and the AK with the device KEK of the saved authority
// (DeviceKEK over o.Platform, DV-1, AK-5), requires the
// authority to be an active device authority of l with the derived kid, and checks the AK against ak_commit of
// Local.AKEpoch in l (AK-2). Every mismatch is ErrSaved (wrapping the cause). The AK may be older than l's current
// epoch (another device rotated meanwhile): writes then fail with ErrAKOutdated until AdoptRotation or SetAK. The
// identity is loaded afterwards (LoadIdentity), older AKs with LoadAKChain. The device starts with every entry of l
// acknowledged and without a fork stop (the next Sync detects a fork again).
func Restore(l *logs.AccountLog, s *Saved, o Options) (*Device, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	if !validStatus(s.Status) {
		return nil, ErrSaved
	}
	if !validJoined(s.Joined) {
		return nil, ErrSaved
	}
	kek := o.kek(s.Authority)
	seed, err := crypto.Unwrap(kek, "authority", mustCBOR(authorityAD{s.Authority}), s.Local.AuthorityWrap)
	if err != nil {
		return nil, wrapErr(ErrSaved, err)
	}
	keys, err := crypto.AuthorityKeysFromSeed(seed)
	if err != nil {
		return nil, wrapErr(ErrSaved, err)
	}
	a, ok := l.ActiveByKid(keys.Kid())
	if !ok {
		return nil, ErrSaved
	}
	if a.ID != s.Authority {
		return nil, ErrSaved
	}
	if a.Kind != logs.AuthorityDevice {
		return nil, ErrSaved
	}
	ak, err := crypto.Unwrap(kek, "ak", mustCBOR(nameAD{l.Account(), s.Authority, s.Local.AKEpoch}), s.Local.AKWrap)
	if err != nil {
		return nil, wrapErr(ErrSaved, err)
	}
	d := newDevice(l, keys, s.Authority, ak, s.Local.AKEpoch, s.Status, s.Joined, o)
	if !d.holds(d.akEpoch, ak) {
		return nil, wrapErr(ErrSaved, ErrAK)
	}
	if s.Recovery != nil {
		r := *s.Recovery
		d.recovery = &r
	}
	d.history = s.History
	for _, id := range s.Used {
		d.used[id] = true
	}
	for _, k := range s.Distrust {
		d.distrust[k] = true
	}
	return d, nil
}
