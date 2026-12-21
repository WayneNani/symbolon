package account

// Named tests of rules that other tests covered without naming them (review note H2 of 2026-12-21).

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// PR-4: N stores its seed under KEK_dev only after all checks passed. A NewDevice offers nothing to store; only the
// Device that Finish returns after PR-2, PR-3 and the AK check holds the wraps, and a failed Finish returns none.
func TestRule_PR4_SeedStoredAfterChecks(t *testing.T) {
	local, saved := reflect.TypeFor[*Local](), reflect.TypeFor[*Saved]()
	nd := reflect.TypeFor[*NewDevice]()
	for i := range nd.NumMethod() {
		m := nd.Method(i).Type
		for j := range m.NumOut() {
			if out := m.Out(j); out == local || out == saved || out == reflect.TypeFor[Local]() {
				t.Fatalf("NewDevice.%s returns storable keys", nd.Method(i).Name)
			}
		}
	}

	w, e := newWorld(t)
	n, err := StartPairing(w.account, opts("tablet"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := e.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, out, err := e.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	bad := *resp
	bad.MAC = bytes.Clone(resp.MAC)
	bad.MAC[0] ^= 1
	if d, h, err := n.Finish(bad, w.served()); d != nil || h != nil || err == nil {
		t.Fatal("a failed Finish returned a device")
	}
	d, _, err := n.Finish(*resp, w.served())
	ok(t, err)
	kek, err := DeviceKEK(opts("tablet").Platform, d.Authority())
	ok(t, err)
	seed, err := crypto.Unwrap(kek, "authority", mustCBOR(authorityAD{d.Authority()}), d.LocalKeys().AuthorityWrap)
	ok(t, err)
	if !bytes.Equal(seed, n.keys.Seed()) {
		t.Fatal("the stored seed is not N's")
	}
}
