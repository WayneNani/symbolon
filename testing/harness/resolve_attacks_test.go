package harness_test

// Attack-matrix row "Writing a fork resolution" (OI-66, 05 §5 steps 2–4): what the server serves to a device that
// writes a resolution with a recovery code.

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// codeAuthority returns the recovery authority of l that a code derives.
func codeAuthority(t *testing.T, l *logs.AccountLog, code string) logs.ID {
	t.Helper()
	secret, err := crypto.ParseCode(code)
	noErr(t, err)
	for _, a := range l.Authorities() {
		k, err := crypto.DeriveAuthorityKeys(secret, a.ID[:])
		noErr(t, err)
		if a.Kind == logs.AuthorityRecovery && k.Kid() == a.Kid() {
			return a.ID
		}
	}
	t.Fatal("no recovery authority for the code")
	return logs.ID{}
}

// TestRule_FR_WriteResolution: the phone removed codes[1] on its branch, which the server then withheld and forked
// with the laptop's removal of codes[2]. The server substitutes the recovery envelopes, corrupts the served branch,
// or the user types the code its branch removed: the phone stops before it signs or uploads anything. The honest
// resolution then works.
func TestRule_FR_WriteResolution(t *testing.T) {
	n := newNet(t)
	laptop := n.create("laptop")
	codes, out, err := laptop.d.AddRecoveryCodes()
	noErr(t, err)
	noErr(t, laptop.e.Publish(n.ctx, out))
	phone := laptop.pair("phone")
	offline, err := phone.d.RemoveAndRotate(logs.ReasonRemoval, phone.e.VaultLog(phone.vault),
		codeAuthority(t, phone.d.Log(), codes[1]))
	noErr(t, err)
	noErr(t, phone.d.Acknowledge(offline.Account[len(offline.Account)-1].Ref()))
	out, err = laptop.d.RemoveAndRotate(logs.ReasonRemoval, laptop.e.VaultLog(laptop.vault),
		codeAuthority(t, laptop.d.Log(), codes[2]))
	noErr(t, err)
	noErr(t, laptop.e.Publish(n.ctx, out))
	_, err = phone.e.SyncAccount(n.ctx)
	wantAny(t, "fork", err, sync.ErrFork)
	served := laptop.d.Log().Len()
	head := phone.d.Log().Head()

	// 1. Substituted recovery envelopes: the AK does not open or fails ak_commit (AK-2, AK-3).
	n.srv.Add(harness.Mutation{Name: "junk envelopes", Sel: harness.Sel{Clients: []string{"phone"},
		Op: harness.OpGetEnvelopes}, Edit: func(_ harness.Call, p *harness.Payload) {
		for i := range p.Envelopes {
			p.Envelopes[i].Payload = []byte("not an envelope")
		}
	}})
	r, err := phone.e.PrepareResolution(n.ctx, phone.d, nil)
	noErr(t, err)
	_, err = phone.d.ResolveFork(r.Params(codes[3], nil))
	wantAny(t, "substituted envelopes", err, logs.ErrEnvelope, account.ErrAK)
	n.srv.Reset()

	// 2. A corrupted served branch: refused before anything is shown.
	n.srv.Add(harness.Mutation{Name: "corrupt branch", Sel: harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetLog,
		Kind: logs.KindAccount}, Edit: func(_ harness.Call, p *harness.Payload) {
		if len(p.Bytes) > 3 {
			p.Bytes = append(p.Bytes[:2], p.Bytes[3:]...)
		}
	}})
	_, err = phone.e.PrepareResolution(n.ctx, phone.d, nil)
	wantAny(t, "corrupted branch", err, logs.ErrChain, logs.ErrMalformed)
	n.srv.Reset()

	// 3. The code the phone's own branch removed: refused before signing (FR-5 would refuse the resolution).
	r, err = phone.e.PrepareResolution(n.ctx, phone.d, nil)
	noErr(t, err)
	_, err = phone.d.ResolveFork(r.Params(codes[1], nil))
	wantAny(t, "removed code", err, logs.ErrUnauthorised)
	if phone.d.Log().Head() != head || laptop.d.Log().Len() != served {
		t.Fatal("a refused resolution changed the device or reached the server")
	}

	// 4. The honest resolution: the phone switches, the laptop adopts the rotation and sees codes[1] removed.
	out, err = phone.d.ResolveFork(r.Params(codes[3], nil))
	noErr(t, err)
	noErr(t, phone.e.PublishResolution(n.ctx, r, out))
	_, err = laptop.e.Sync(n.ctx)
	noErr(t, err)
	if a, _ := laptop.d.Log().Authority(codeAuthority(t, laptop.d.Log(), codes[1])); !a.Removed {
		t.Fatal("the removal of the abandoned branch was not carried over")
	}
}
