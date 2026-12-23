package store_test

import (
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestGenerationLimits (migration 00029, spec/28 CM-20): bundles of authorities and machines and emergency request
// wires of up to 8192 bytes are stored, one byte more is refused. A key bundle of a later generation is larger than
// the 4 KiB that hard-wired generation 1 (the test generation's is about 4.3 KiB).
func TestGenerationLimits(t *testing.T) {
	w := newWorld(t)
	owner, a, b := w.signUp("owner"), w.signUp("trustee-a"), w.signUp("trustee-b")
	is(t, "authority bundle of 8192 bytes", w.st.RegisterAuthority(w.ctx, owner.full, rid(), "passkey", rnd(32),
		rnd(8192)), nil)
	is(t, "authority bundle of 8193 bytes", w.st.RegisterAuthority(w.ctx, owner.full, rid(), "passkey", rnd(32),
		rnd(8193)), store.ErrInvalid)
	is(t, "machine bundle of 8192 bytes", w.st.RegisterMachine(w.ctx, owner.full, rid(), rnd(32), rnd(8192)), nil)
	is(t, "machine bundle of 8193 bytes", w.st.RegisterMachine(w.ctx, owner.full, rid(), rnd(32), rnd(8193)),
		store.ErrInvalid)
	auth, _ := w.emergencyAuthority(owner)
	w.knows(owner, a, b)
	is(t, "setup", w.st.CreateEmergencySetup(w.ctx, owner.full, setup(auth, a, b)), nil)
	_, err := w.st.CreateEmergencyRequest(w.ctx, a.full, rid(), owner.id, auth, rnd(8192))
	is(t, "emergency request of 8192 bytes", err, nil)
	_, err = w.st.CreateEmergencyRequest(w.ctx, b.full, rid(), owner.id, auth, rnd(8193))
	is(t, "emergency request of 8193 bytes", err, store.ErrInvalid)
}
