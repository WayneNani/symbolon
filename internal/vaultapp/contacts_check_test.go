package vaultapp

import (
	"bytes"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// forkBob forks bob's account log for the desktop (03 FR-12): a copy of bob's device appends n entries that the
// server shows only to the desktop, whose pin of bob moves there; then bob writes at the fork point on the main
// branch. It returns the copy of bob's device.
func forkBob(tm *team, n int) *account.Device {
	t, w, x, bob := tm.w.t, tm.w, tm.x, tm.bob
	ghost, err := account.Restore(bob.d.Log(), bob.d.Saved(), account.Options{Platform: bytes.Repeat([]byte{7}, 32),
		Storage: logs.StorageSoftware, Name: "bob-phone", Now: w.now})
	must(t, err)
	branch := w.srv.Clone()
	id := logs.LogID{Kind: logs.KindAccount, ID: bob.acct()}
	for range n {
		out, err := ghost.AddCredential([]byte{byte(ghost.Log().Len())}, "ghost")
		must(t, err)
		en := out.Account[0]
		must(t, branch.Session(bob.acct()).AppendLog(w.ctx, id, sync.Append{Seq: en.Seq, Prev: en.Prev,
			Hash: en.Hash(), Bytes: en.Encode()}))
		must(t, ghost.Acknowledge(en.Ref()))
	}
	conn := x.app.s.conn.(*memConn)
	main := conn.Session
	conn.Session = branch.DeviceSession(x.app.s.d.Log().Account(), x.app.s.d.Authority())
	_, err = x.app.s.eng.Contact(w.ctx, bob.acct())
	must(t, err)
	conn.Session = main
	out, err := bob.d.AddCredential([]byte("main"), "main")
	must(t, err)
	must(t, bob.eng.Publish(w.ctx, out))
	return ghost
}

// TestCheckContactFork (spec/13 AV-7b, 03 FR-12): the check shows a fork of bob's log; without a resolution, or
// with another one than the check showed, the pin does not move; bob's resolution moves it, and the check is
// current again.
func TestCheckContactFork(t *testing.T) {
	tm := newTeam(t)
	x, bob, ctx := tm.x, tm.bob, tm.w.ctx
	id := bob.acct().String()
	c, err := x.b.CheckContact(id)
	must(t, err)
	if c.Status != ContactCurrent || c.Fork != nil || c.ServedSafetyNumber != nil {
		t.Fatalf("before the fork %+v", c)
	}
	ghost := forkBob(tm, 1)
	c, err = x.b.CheckContact(id)
	must(t, err)
	if c.Status != ContactForked || c.Fork == nil || c.Fork.Resolution != nil || c.Fork.ServedType == nil ||
		c.Fork.OwnType != logs.TypeAddCredential || c.Fork.ServedHead.Seq != bob.d.Log().Head().Seq {
		t.Fatalf("fork %+v", c.Fork)
	}
	wantCode(t, x.b.AcceptContactResolution(id, ""), CodeIntegrity)

	r, err := bob.eng.PrepareResolution(ctx, bob.d, ghost.Log().Entries())
	must(t, err)
	out, err := bob.d.ResolveFork(r.Params(bob.codes[0], nil))
	must(t, err)
	must(t, bob.eng.PublishResolution(ctx, r, out))
	c, err = x.b.CheckContact(id)
	must(t, err)
	if c.Fork == nil || c.Fork.Resolution == nil {
		t.Fatalf("resolution %+v", c.Fork)
	}
	wantCode(t, x.b.AcceptContactResolution(id, logs.Hash{1}.String()), CodeInvalid)
	must(t, x.b.AcceptContactResolution(id, c.Fork.Resolution.Hash))
	c, err = x.b.CheckContact(id)
	must(t, err)
	if c.Status != ContactCurrent {
		t.Fatalf("after the move %+v", c)
	}
	for _, f := range []func(string) error{
		func(a string) error { _, err := x.b.CheckContact(a); return err },
		func(a string) error { return x.b.AcceptKeyChange(a, "1") },
		func(a string) error { return x.b.AcceptContactResolution(a, "") },
	} {
		wantCode(t, f("zz"), CodeNotFound)
	}
}

// fakeLog returns the genesis of an account with the id of another (a server that swaps the key, 02 PN-3).
func fakeLog(t *testing.T, id logs.ID) [][]byte {
	t.Helper()
	idk, dk := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: id}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: id, Identity: logs.KeyOf(idk.Bundle()),
			Authority: logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dk.Bundle()),
				Name: bytes.Repeat([]byte{1}, 100), Storage: logs.StorageHardware}, MinVersion: 1}})
	must(t, err)
	return [][]byte{g.Sign(idk, dk).Encode()}
}

// TestCheckContactKey (spec/13 AV-7b, 02 PN-3, 03 FR-12): a fork before the desktop's copy of bob's log cannot be
// compared; the check shows the served safety number and only the explicit re-pin with that number moves the pin.
// A changed key shows the new number; the re-pin needs exactly that number.
func TestCheckContactKey(t *testing.T) {
	tm := newTeam(t)
	x, bob := tm.x, tm.bob
	id := bob.acct().String()
	forkBob(tm, sync.CopyTail+1)
	c, err := x.b.CheckContact(id)
	must(t, err)
	sn := crypto.SafetyNumber(tm.w.phone.d.Log().GenesisKid(), bob.d.Log().GenesisKid())
	if c.Status != ContactUncomparable || c.ServedSafetyNumber == nil || *c.ServedSafetyNumber != sn {
		t.Fatalf("uncomparable %+v", c)
	}
	must(t, x.b.AcceptKeyChange(id, sn))
	c, err = x.b.CheckContact(id)
	must(t, err)
	if c.Status != ContactCurrent {
		t.Fatalf("after the re-pin %+v", c)
	}

	fake := fakeLog(t, bob.acct())
	tm.w.net.logTamper = func([][]byte) [][]byte { return fake }
	c, err = x.b.CheckContact(id)
	must(t, err)
	if c.Status != ContactKeyChanged || c.ServedSafetyNumber == nil || *c.ServedSafetyNumber == sn {
		t.Fatalf("key change %+v", c)
	}
	wantCode(t, x.b.AcceptKeyChange(id, sn), CodeInvalid)
	// The record of the contact follows the accepted key, or a new own device would accept the old one (05 SH-11).
	served := 0
	tm.w.net.logTamper = func(raw [][]byte) [][]byte {
		if served++; served == 1 {
			return fake
		}
		return raw
	}
	must(t, x.b.AcceptKeyChange(id, *c.ServedSafetyNumber))
	tm.w.net.logTamper = nil
	pin, _ := x.app.s.eng.Pin(bob.acct())
	if got := devicelayer.Contacts(plains(x.app.s.read(x.app.s.personal()))); pin.Account == bob.d.Log().Ref() ||
		!slices.Equal(got, []logs.AccountRef{pin.Account}) {
		t.Fatalf("recorded contacts %+v, pin %+v", got, pin)
	}

	// The server serves another key, then a log that does not decode: the check fails.
	calls := 0
	tm.w.net.logTamper = func([][]byte) [][]byte {
		calls++
		if calls == 1 {
			return fakeLog(t, bob.acct())
		}
		return [][]byte{{0xff}}
	}
	_, err = x.b.CheckContact(id)
	wantCode(t, err, CodeIntegrity)
	tm.w.net.logTamper = nil
	// The server refuses the log: the check fails with the server's error.
	tm.w.net.hideLog = bob.acct()
	_, err = x.b.CheckContact(id)
	wantCode(t, err, CodeNotFound)
	tm.w.net.hideLog = logs.ID{}
}
