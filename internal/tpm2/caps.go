package tpm2

import (
	"encoding/binary"
	"strings"

	gotpm "github.com/google/go-tpm/tpm2"
)

// TPM properties (Part 2 §6.13, §8.6) that the key store reads: the manufacturer, the owner-password and lockout
// flags, and the dictionary-attack parameters (07 KS-21, KS-22).
const (
	ptManufacturer   = 0x105
	ptPermanent      = 0x200
	ptLockoutCounter = 0x20E
	ptMaxAuthFail    = 0x20F
	ptLockoutIntv    = 0x210
	ptLockoutRecov   = 0x211

	permOwnerAuthSet   = 1 << 0
	permLockoutAuthSet = 1 << 2
	permInLockout      = 1 << 9

	// maxProperties bounds the list of one GetCapability response.
	maxProperties = 64
)

// Properties are what the key store needs to know about a TPM. They come without integrity protection: they serve
// the user's information and the refusal of a misconfigured TPM (KS-21), not a security decision against an
// attacker on the bus.
type Properties struct {
	// Manufacturer is TPM_PT_MANUFACTURER as printable ASCII without padding, such as "IFX", "STM", "NTC", "INTC",
	// "AMD", "MSFT", or "IBM" for the reference implementation that swtpm runs.
	Manufacturer string
	// OwnerAuthSet, LockoutAuthSet and InLockout are flags of TPM_PT_PERMANENT. Without LockoutAuthSet everyone who
	// can send commands to the TPM may reset the count of authorization failures.
	OwnerAuthSet, LockoutAuthSet, InLockout bool
	// LockoutCounter is the number of authorization failures the TPM currently counts, MaxAuthFail the number at
	// which it locks out, LockoutInterval the seconds after which one failure is forgotten (0: the TPM has no
	// dictionary-attack protection), LockoutRecovery the seconds of a lockout of the lockout hierarchy.
	LockoutCounter, MaxAuthFail, LockoutInterval, LockoutRecovery uint32
}

// ReadProperties reads the properties of the TPM.
func ReadProperties(t Transport) (*Properties, error) {
	m, err := property(t, ptManufacturer)
	if err != nil {
		return nil, err
	}
	vars, err := properties(t, ptPermanent, ptLockoutRecov-ptPermanent+1)
	if err != nil {
		return nil, err
	}
	for _, p := range []uint32{ptPermanent, ptLockoutCounter, ptMaxAuthFail, ptLockoutIntv, ptLockoutRecov} {
		if _, ok := vars[p]; !ok {
			return nil, ErrMalformed
		}
	}
	perm := vars[ptPermanent]
	return &Properties{
		Manufacturer:    vendor(m),
		OwnerAuthSet:    perm&permOwnerAuthSet != 0,
		LockoutAuthSet:  perm&permLockoutAuthSet != 0,
		InLockout:       perm&permInLockout != 0,
		LockoutCounter:  vars[ptLockoutCounter],
		MaxAuthFail:     vars[ptMaxAuthFail],
		LockoutInterval: vars[ptLockoutIntv],
		LockoutRecovery: vars[ptLockoutRecov],
	}, nil
}

// vendor returns the four bytes of a vendor id as printable ASCII: other bytes become spaces, trailing spaces are
// removed ("IBM\x00" is "IBM").
func vendor(v uint32) string {
	b := binary.BigEndian.AppendUint32(nil, v)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = ' '
		}
	}
	return strings.TrimRight(string(b), " ")
}

// property reads one property; a TPM that does not report it answers ErrMalformed.
func property(t Transport, p uint32) (uint32, error) {
	m, err := properties(t, p, 1)
	if err != nil {
		return 0, err
	}
	v, ok := m[p]
	if !ok {
		return 0, ErrMalformed
	}
	return v, nil
}

// properties reads up to count properties starting at first (one GetCapability; the TPM may return fewer).
func properties(t Transport, first, count uint32) (map[uint32]uint32, error) {
	cmd := gotpm.GetCapability{Capability: gotpm.TPMCapTPMProperties, Property: first, PropertyCount: count}
	r, err := do(cmd.Command(), func(c conn) (*gotpm.GetCapabilityResponse, error) { return cmd.Execute(c) }, t)
	if err != nil {
		return nil, err
	}
	l, err := r.CapabilityData.Data.TPMProperties()
	if err != nil || len(l.TPMProperty) > maxProperties {
		return nil, ErrMalformed
	}
	m := map[uint32]uint32{}
	for _, p := range l.TPMProperty {
		m[uint32(p.Property)] = p.Value
	}
	return m, nil
}
