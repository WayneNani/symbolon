package harness_test

// Attack-matrix row of the per-deployment RP ID (spec/02 §13, 07 RI-1…RI-5): the RP ID is pinned per account in
// the client state and travels to new devices only inside the authenticated pairing handover; the server's options
// are compared with it, never adopted.

import (
	"encoding/json"
	"testing"

	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// TestRule_RI_PinnedRPID: a server that advertises another RP ID (the default, or a domain it controls) in its
// WebAuthn options or in GetRelyingParty (RI-8) is refused before the security key is touched or an RP ID is
// pinned, and the account's pinned RP ID stays; a device
// paired from a device with a pinned RP ID gets it from the pairing handover, whatever it was started with. The
// handover travels inside the pairing envelope, so a server that rewrites it fails mac_c (TestRule_C2_Pairing, M1).
func TestRule_RI_PinnedRPID(t *testing.T) {
	const own = "passkey.example.org"
	n := newNet(t)
	alice := n.create("alice-laptop")
	alice.store, alice.rpid = sync.NewMemStore(), own
	alice.reopen()
	_, err := alice.e.SyncAccount(n.ctx)
	noErr(t, err)
	if alice.e.RPID() != own {
		t.Fatalf("pinned %q", alice.e.RPID())
	}

	// The server's options name another RP ID: refused before the key is touched, the pin stays.
	rp, err := ctap.NewRP(alice.e.RPID())
	noErr(t, err)
	key := ctaptest.New(ctaptest.Config{PIN: "4711"})
	for _, served := range []string{rpid.Default, "login.evil.example"} {
		opts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{"challenge": b64u(prfOut(1)),
			"rpId": served, "allowCredentials": []map[string]string{{"type": "public-key", "id": b64u(prfOut(2))}}}})
		_, err = ctap.ParseRequestOptions(opts, rp)
		want(t, err, ctap.ErrRPID)
		copts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{"rp": map[string]string{"id": served}}})
		_, err = ctap.ParseCreationOptions(copts, rp)
		want(t, err, ctap.ErrRPID)
	}
	if len(key.Calls()) != 0 {
		t.Fatal("the security key was touched")
	}
	// GetRelyingParty (RI-8) reports another RP ID, or junk: the comparison a client makes before it pins an RP ID
	// refuses it, naming both only for a valid value; nothing adopts it.
	for _, served := range []string{rpid.Default, "login.evil.example", "evil\n<script>"} {
		n.back.SetRPID(served)
		got, err := n.back.Session(alice.d.Log().Account()).RelyingParty(n.ctx)
		noErr(t, err)
		err = rpid.MatchServer(own, got)
		if rpid.Check(served) == nil {
			want(t, err, rpid.ErrMismatch)
		} else {
			want(t, err, rpid.ErrInvalid)
		}
	}
	_, err = alice.e.Sync(n.ctx)
	noErr(t, err)
	alice.reopen()
	if alice.e.RPID() != own {
		t.Fatalf("after sync and restart %q", alice.e.RPID())
	}

	// A paired device takes the pinned RP ID from the handover (HO-5), not from what it was started with.
	phone := alice.pair("alice-phone")
	if phone.e.RPID() != own {
		t.Fatalf("paired device %q", phone.e.RPID())
	}
	// Its handover carries it on to the next device.
	tablet := phone.pair("alice-tablet")
	if tablet.e.RPID() != own {
		t.Fatalf("second-generation device %q", tablet.e.RPID())
	}
}
