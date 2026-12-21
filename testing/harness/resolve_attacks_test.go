package harness_test

// Attack-matrix row "Writing a fork resolution" (OI-66, 05 §5 steps 2–4): what the server serves to a device that
// writes a resolution with a recovery code.

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness"
)

// codeAuthority returns the recovery authority of l that a code derives.
func codeAuthority(t *testing.T, l *logs.AccountLog, code string) logs.ID {
	t.Helper()
	secret, err := crypto.ParseCode(code)
	noErr(t, err)
	for _, a := range l.Authorities() {
		k, err := crypto.DeriveAuthorityKeysOf(testGen(), secret, a.ID[:])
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

// failingSaves is a store that refuses state writes while on is set (a process that stops before the write).
type failingSaves struct {
	sync.Store
	on bool
}

func (s *failingSaves) Save(name string, b []byte) error {
	if s.on {
		return errStop
	}
	return s.Store.Save(name, b)
}

var errStop = errors.New("the process stopped")

// TestRule_FR_ResolutionPositions (05 §5, 03 AN-2, RB-4, OI-271): the phone resolves a fork from its abandoned
// branch. Its positions of the kept branch are taken before the resolution exists: a head that the kept branch's
// identity signs after them (the laptop writes late, or a removed authority that knows the old AK forges one) is not
// anchored by the phone. The process stops after the resolution reached the server and before the state write of
// the switch; on the next run a server that withholds the resolution leaves the phone on its fork (the journal is
// kept, RB-4); served honestly, the switch is recorded from the state's kept positions and the phone works on.
func TestRule_FR_ResolutionPositions(t *testing.T) {
	n := newNet(t)
	laptop := n.create("laptop")
	codes, out, err := laptop.d.AddRecoveryCodes()
	noErr(t, err)
	noErr(t, laptop.e.Publish(n.ctx, out))
	phone := laptop.pair("phone")
	phone.write(logs.NewID(), loginItem("before"))
	offline, err := phone.d.RemoveAndRotate(logs.ReasonRemoval, phone.e.VaultLog(phone.vault),
		codeAuthority(t, phone.d.Log(), codes[1]))
	noErr(t, err)
	noErr(t, phone.d.Acknowledge(offline.Account[len(offline.Account)-1].Ref()))
	noErr(t, laptop.sync())
	out, err = laptop.d.RemoveAndRotate(logs.ReasonRemoval, laptop.e.VaultLog(laptop.vault),
		codeAuthority(t, laptop.d.Log(), codes[2]))
	noErr(t, err)
	noErr(t, laptop.e.Publish(n.ctx, out))
	_, err = laptop.e.LoadKeyring(n.ctx, laptop.d)
	noErr(t, err)
	laptop.write(logs.NewID(), loginItem("after")) // the laptop re-anchors its heads (AN-2)
	_, err = phone.e.SyncAccount(n.ctx)
	wantAny(t, "fork", err, sync.ErrFork)

	r, err := phone.e.PrepareResolution(n.ctx, phone.d, nil)
	noErr(t, err)
	laptop.write(logs.NewID(), loginItem("late")) // after the phone's positions
	out, err = phone.d.ResolveFork(r.Params(codes[3], nil))
	noErr(t, err)
	saved := phone.d.Saved()
	store := &failingSaves{Store: phone.store, on: true}
	e, err := sync.Open(sync.Config{Transport: phone.transport(), Store: store, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: phone.d, Holder: phone.d.Authority(), Server: origin, Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: func() uint64 { return n.clock }})
	noErr(t, err)
	wantAny(t, "stop", e.PublishResolution(n.ctx, r, out), errStop)

	// The next run chooses the account log with the journal (devicelayer.ResolutionLog): a server that withholds the
	// resolution leaves the device on its fork with the journal kept; served honestly, the device is restored from
	// the journal's state on the served log.
	j := &devicelayer.Journal{}
	for _, en := range out.Account {
		j.Account = append(j.Account, en.Encode())
	}
	acct := phone.d.Log().Account()
	n.srv.Add(harness.Drop(accountSel(phone.d), func(i int, _ []byte) bool { return uint64(i) >= r.Seq }))
	if _, ok, err := devicelayer.ResolutionLog(n.ctx, phone.transport(), acct, phone.e.State(), j); ok || err != nil {
		t.Fatalf("withheld resolution: %v %v", ok, err)
	}
	n.srv.Reset()
	l, ok, err := devicelayer.ResolutionLog(n.ctx, phone.transport(), acct, phone.e.State(), j)
	if !ok || err != nil {
		t.Fatalf("served resolution: %v %v", ok, err)
	}
	phone.d, err = account.Restore(l, saved, logsOpts("phone"))
	noErr(t, err)
	phone.reopen()
	noErr(t, phone.e.RecoverResolution(n.ctx, out.Account))
	noErr(t, phone.e.Publish(n.ctx, &account.Output{Envelopes: out.Envelopes, Blobs: out.Blobs, Vault: out.Vault}))
	noErr(t, phone.e.LoadIdentity(n.ctx, phone.d))
	_, err = phone.e.LoadKeyring(n.ctx, phone.d)
	noErr(t, err)
	_, err = phone.e.SyncVault(n.ctx, phone.vault)
	wantAny(t, "late head", err, logs.ErrAnchorPending) // accepted up to the kept head mark only
	// The laptop adopts the rotation; its next write anchors its late head, and the phone works on.
	_, err = laptop.e.SyncAccount(n.ctx)
	noErr(t, err)
	_, err = laptop.e.LoadKeyring(n.ctx, laptop.d)
	noErr(t, err)
	laptop.write(logs.NewID(), loginItem("anchor"))
	_, err = phone.e.SyncVault(n.ctx, phone.vault)
	noErr(t, err)
	phone.write(logs.NewID(), loginItem("phone after"))
}
