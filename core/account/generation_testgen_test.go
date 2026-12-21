//go:build symbolon_testgen

package account

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestMixedGenerations (28 CM-17, CM-19): an account of the test generation with a device of generation 1. The new
// device keeps its own generation (it chose it before it knew the log); every key holder it creates afterwards gets
// the account's generation, the generation of the current identity, also the identity of its rotation. Signatures
// and envelopes of both generations meet in one log.
func TestMixedGenerations(t *testing.T) {
	w, d := newWorld(t)
	if d.Generation() != crypto.GenerationTest {
		t.Fatal("account generation")
	}
	o := opts("old phone")
	o.Generation = crypto.Generation
	n, err := StartPairing(w.account, o)
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, out, err := d.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	e, _, err := n.Finish(*resp, w.served())
	ok(t, err)
	if e.Keys().Generation() != crypto.Generation || e.Generation() != crypto.GenerationTest {
		t.Fatal("paired device: own keys of generation 1, account of the test generation")
	}
	if e.Saved().Local.AuthorityWrap[0] != crypto.Generation {
		t.Fatal("the device's wrap does not name its generation")
	}
	// The generation-1 device adds a passkey: the passkey is of the account's generation.
	pk := logs.NewID()
	out, err = e.AddPasskey(prf(4), pk, []byte("cred-4"), true, "key")
	ok(t, err)
	w.store(out)
	a, _ := e.Log().Authority(pk)
	if a.Bundle.B.Generation() != crypto.GenerationTest {
		t.Fatal("passkey of another generation than the account")
	}
	in, err := PRFInputOf(crypto.GenerationTest, w.account, pk)
	ok(t, err)
	if bytes.Equal(in, PRFInput(w.account, pk)) {
		t.Fatal("same PRF input in two generations (GN-7)")
	}
	// The generation-1 device rotates: the new identity is of the account's generation, sealed to both
	// generations' bundles.
	ok(t, d.Sync(w.served()))
	out, err = e.RemoveAndRotate(logs.ReasonRemoval, w.personal())
	ok(t, err)
	w.store(out)
	if e.Identity().Generation() != crypto.GenerationTest {
		t.Fatal("rotated identity of another generation")
	}
	ok(t, d.Sync(w.served()))
	// Both devices restore from their saved state; a fresh client unlocks with the passkey.
	_, err = Restore(e.Log(), e.Saved(), opts("old phone"))
	ok(t, err)
	_, err = Restore(d.Log(), d.Saved(), opts("laptop"))
	ok(t, err)
	p, _, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(4)}, opts("new"))
	ok(t, err)
	if p.Keys().Generation() != crypto.GenerationTest {
		t.Fatal("device joined by passkey: not of the account's generation")
	}
}
