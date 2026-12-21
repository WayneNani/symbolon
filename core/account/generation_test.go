package account

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestOptionsGeneration: Options.Generation chooses the generation of a new account and of a new device before it
// knows the log; 0 is generation 1, a generation the build does not implement is ErrOptions (28 CM-19).
func TestOptionsGeneration(t *testing.T) {
	o := opts("x")
	o.Generation = 2
	_, _, err := Create(o)
	bare(t, err, ErrOptions)
	_, err = StartPairing(logs.NewID(), o)
	bare(t, err, ErrOptions)
	o.Generation = 0
	if o.generation() != crypto.Generation {
		t.Fatal("generation 0 is not generation 1")
	}
	o.Generation = crypto.Generation
	d, _, err := Create(o)
	ok(t, err)
	if d.Generation() != crypto.Generation || d.Keys().Generation() != crypto.Generation {
		t.Fatal("generation of an explicit generation-1 account")
	}
	_, d = newWorld(t)
	if g := opts("").generation(); d.Generation() != g || d.Keys().Generation() != g || d.Identity().Generation() != g {
		t.Fatal("the account's keys are not of the tests' generation")
	}
}

// TestPRFInputOf: the PRF input of generation 1 is PRFInput; an unknown generation is crypto.ErrGeneration.
func TestPRFInputOf(t *testing.T) {
	a, id := logs.NewID(), logs.NewID()
	in, err := PRFInputOf(crypto.Generation, a, id)
	ok(t, err)
	if !bytes.Equal(in, PRFInput(a, id)) {
		t.Fatal("PRFInputOf(1) differs from PRFInput")
	}
	_, err = PRFInputOf(2, a, id)
	bare(t, err, crypto.ErrGeneration)
}

// TestSeedWrapsNameTheGeneration: the identity wrap and the device's authority wrap carry the generation of the seed
// inside (CM-19), so that a device rebuilds its keys before it knows the log.
func TestSeedWrapsNameTheGeneration(t *testing.T) {
	w, d := newWorld(t)
	g := byte(opts("").generation())
	if w.kinds[BlobIdentity][0][0] != g {
		t.Fatal("identity wrap of another generation")
	}
	if d.Saved().Local.AuthorityWrap[0] != g {
		t.Fatal("authority wrap of another generation")
	}
}
