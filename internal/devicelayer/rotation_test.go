package devicelayer

import (
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// ownVault returns a shared vault of the phone with n items in which bob has role r and which bob has read.
func (w *world) ownVault(r logs.Role, n int) logs.ID {
	w.t.Helper()
	v, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultShared, nil)
	must(w.t, err)
	_, err = w.eng.SyncVault(w.ctx, v)
	must(w.t, err)
	for i := range n {
		w.put(v, fmt.Sprintf("item %d", i))
	}
	must(w.t, w.eng.Grant(w.ctx, w.d, v, []sync.Share{{Account: w.bob, Role: r}}))
	w.bobReads(v)
	return v
}

func (w *world) bobReads(v logs.ID) {
	w.t.Helper()
	_, err := w.bobEng.LoadVaultKeys(w.ctx, w.bobD, v)
	must(w.t, err)
	_, err = w.bobEng.SyncVault(w.ctx, v)
	must(w.t, err)
}

// nth fails the n-th call (1-based) of op.
func nth(op string, n int) func(string) error {
	return func(m string) error {
		if m != op {
			return nil
		}
		n--
		if n == 0 {
			return errInjected
		}
		return nil
	}
}

// once runs fn before the first call of op.
func once(op string, fn func()) func(string) error {
	done := false
	return func(m string) error {
		if m == op && !done {
			done = true
			fn()
		}
		return nil
	}
}

// closed fails the test unless the accepted head lies at or after the last removal or rotation, which an old client
// appended without a head.
func (w *world) closed(e *sync.Engine, v logs.ID) {
	w.t.Helper()
	snap, ok := e.VaultState(v).Snapshot()
	if at := e.VaultLog(v).ClosingPosition(); !ok || at == 0 || snap.Head.VaultLog.Seq < at {
		w.t.Fatalf("head at log position %d (has %v), closing position %d", snap.Head.VaultLog.Seq, ok, at)
	}
}

// bound fails the test unless the last removal, rotation or release in v names the last head at the server and settling
// the vault writes no closing head (04 HD-10, HD-12).
func (w *world) bound(s *Session, v logs.ID) {
	w.t.Helper()
	must(w.t, s.SyncVault(w.ctx, v))
	var want logs.HeadBinding
	heads := w.srv.Heads(v)
	if len(heads) == 0 {
		want = logs.NoHead()
	} else {
		rec, err := sync.DecodeHeadRecord(heads[len(heads)-1])
		must(w.t, err)
		h, err := items.DecodeSignedHead(rec.Head)
		must(w.t, err)
		want = logs.BindHead(logs.HeadRef{Seq: h.Head.Seq, Hash: logs.Hash(h.HeadHash)})
	}
	if bs := s.Eng.VaultLog(v).Barriers(); len(bs) == 0 || bs[len(bs)-1].Head != want {
		w.t.Fatalf("barriers %+v, last head %+v", bs, want)
	}
	must(w.t, s.SettleVault(w.ctx, v))
	if len(w.srv.Heads(v)) != len(heads) {
		w.t.Fatal("a closing head after an entry that names a head")
	}
}

// oldRemoval returns a vault of bob that the phone administers, in which an old client of his took the right to write
// from a member (returned) without naming a head.
func (w *world) oldRemoval() (v, member logs.ID) {
	w.t.Helper()
	v, member = w.bobVault(logs.RoleAdmin), w.memberID()
	must(w.t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: member, Role: logs.RoleWrite}}))
	w.bobSetsRole(v, member, logs.RoleRead)
	_, err := w.eng.SyncVault(w.ctx, v)
	must(w.t, err)
	return v, member
}

// oldRevision seals a revision and head by bob at his current position in v, as a client that keeps them back would.
func (w *world) oldRevision(v logs.ID, title string) func() error {
	w.t.Helper()
	st := w.bobEng.VaultState(v)
	item := items.ID(logs.NewID())
	pos, epoch := w.bobEng.Position(v)
	tk, err := w.bobEng.Keys().TK(items.ID(v), epoch)
	must(w.t, err)
	s, err := items.Seal(st.NextRevisionKey(item), tk, w.bobD.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: w.bobEng.Author()}, &items.Plain{Type: items.TypeNote, Title: title})
	must(w.t, err)
	step, err := st.NextHead(w.bobD.Identity(), pos, w.bobEng.Author(), []*items.Sealed{s})
	must(w.t, err)
	return func() error {
		w.srv.SetRole(v, w.bob, "write") // the server goes along
		_, err := w.bobEng.WriteHead(w.ctx, v, step, []*items.Sealed{s})
		return err
	}
}

// TestRevokeBinds (04 HD-10, HD-12): a removal names the last head, also in a vault that has none, and no head follows it;
// a head the removed member signed for the old position has no place in the chain any more.
func TestRevokeBinds(t *testing.T) {
	for _, n := range []int{0, 2} {
		w := newWorld(t)
		s := w.session()
		v := w.ownVault(logs.RoleWrite, n)
		late := w.oldRevision(v, "late")
		changed, err := s.RevokeFrom(w.ctx, v, []logs.ID{w.bob})
		must(t, err)
		if len(changed) != n || len(w.notices) != 0 || len(w.srv.Heads(v)) != n {
			t.Fatalf("%d items to change, want %d; %d heads, notices %v", len(changed), n, len(w.srv.Heads(v)), w.notices)
		}
		if err := late(); !errors.Is(err, sync.ErrConflict) {
			t.Fatalf("a head for the old position: %v", err)
		}
		w.bound(s, v)
		if got := len(w.eng.VaultState(v).Triples()); got != n {
			t.Fatalf("%d items, want %d", got, n)
		}
	}
}

// TestRevokeFromFails: a removal that fails is an error and writes no head.
func TestRevokeFromFails(t *testing.T) {
	w := newWorld(t)
	v := w.ownVault(logs.RoleWrite, 1)
	heads := len(w.srv.Heads(v))
	w.tr.fail["AppendLog"] = errInjected
	if _, err := w.session().RevokeFrom(w.ctx, v, []logs.ID{w.bob}); !errors.Is(err, errInjected) {
		t.Fatalf("revoke: %v", err)
	}
	if len(w.srv.Heads(v)) != heads {
		t.Fatal("wrote a head")
	}
}

// TestClosingHeadOwed (HD-10): the closing head after a removal by an old client is written by the next sync that can
// write it, also after a restart (it follows from the log and the head).
func TestClosingHeadOwed(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v, _ := w.oldRemoval()
	w.tr.fail["PutHead"] = errInjected
	if err := s.SettleVault(w.ctx, v); !errors.Is(err, errInjected) || !s.owesClosing(v) {
		t.Fatalf("settle: %v", err)
	}
	delete(w.tr.fail, "PutHead")
	w.reopen()
	s = w.session()
	must(t, s.SyncVault(w.ctx, v))
	must(t, s.SettleVault(w.ctx, v))
	w.closed(w.eng, v)
	heads := len(w.srv.Heads(v))
	must(t, s.SettleVault(w.ctx, v))
	if len(w.srv.Heads(v)) != heads {
		t.Fatal("a second closing head")
	}
}

// TestClosingByAnotherWriter: an account that gave up its own right to write, or never had it, writes no closing head;
// the next writer's sync does. An entry that takes no right to write away owes none.
func TestClosingByAnotherWriter(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.bobVault(logs.RoleAdmin)
	if s.owesClosing(v) {
		t.Fatal("a grant asks for a closing head")
	}
	w.bobSetsRole(v, w.bob, logs.RoleRead)
	bob := w.session()
	bob.Eng, bob.D = w.bobEng, w.bobD
	heads := len(w.srv.Heads(v))
	must(t, bob.SettleVault(w.ctx, v))
	if len(w.srv.Heads(v)) != heads {
		t.Fatal("a reader wrote a head")
	}
	must(t, s.SyncVault(w.ctx, v))
	s.Writable = func() error { return errInjected }
	must(t, s.SettleVault(w.ctx, v))
	if len(w.srv.Heads(v)) != heads {
		t.Fatal("a device that may not write wrote a head")
	}
	s.Writable = func() error { return nil }
	must(t, s.SettleVault(w.ctx, v))
	w.closed(w.eng, v)
	if s.owesClosing(w.personal()) {
		t.Fatal("the personal vault owes a closing head")
	}
}

// TestClosingRace: another writer's head wins the position of the closing head. A head that already closes the vault leaves
// nothing to write; a failed sync is reported.
func TestClosingRace(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v, carol := w.oldRemoval()
	w.tr.hook = once("PutHead", func() { w.putWith(w.bobEng, w.bobD, v, "by bob, after the removal") })
	heads := len(w.srv.Heads(v))
	must(t, s.CloseVault(w.ctx, v))
	if len(w.srv.Heads(v)) != heads+1 {
		t.Fatal("a closing head after a head that closes the vault")
	}

	w.bobSetsRole(v, carol, logs.RoleWrite)
	w.bobSetsRole(v, carol, logs.RoleRead)
	must(t, w.eng.SyncVaultLog(w.ctx, v))
	w.tr.hook = once("PutHead", func() {
		w.putWith(w.bobEng, w.bobD, v, "again")
		w.tr.fail["GetLog:vault"] = errInjected
	})
	if err := s.CloseVault(w.ctx, v); !errors.Is(err, errInjected) {
		t.Fatalf("sync after the race: %v", err)
	}
}

// TestRevokeRace (05 RV-9): a head from before the removal arrives first, honest or not. The removal starts over and
// names it.
func TestRevokeRace(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.ownVault(logs.RoleWrite, 1)
	late := w.oldRevision(v, "honest, but late")
	w.tr.hook = once("AppendLog", func() { must(t, late()) })
	_, err := s.RevokeFrom(w.ctx, v, []logs.ID{w.bob})
	must(t, err)
	w.bound(s, v)
	if n := len(w.eng.VaultState(v).Triples()); n != 2 || len(w.notices) != 0 {
		t.Fatalf("%d items, notices %v", n, w.notices)
	}
}

// TestInterruptedRevoke (05 RV-7): a removal broke off before its rotate. The next sync, or the next write, of an admin's
// device rotates first; while the rotation fails, the write is refused with sync.ErrRotationPending.
func TestInterruptedRevoke(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.ownVault(logs.RoleWrite, 1)
	w.tr.hook = nth("AppendLog", 2)
	if _, err := s.RevokeFrom(w.ctx, v, []logs.ID{w.bob}); !errors.Is(err, errInjected) {
		t.Fatalf("revoke: %v", err)
	}
	w.tr.hook = nil
	must(t, s.SyncVault(w.ctx, v))
	w.tr.fail["AppendLog"] = errInjected
	for _, err := range []error{s.PrepareWrite(w.ctx, v), s.SettleVault(w.ctx, v),
		s.put(w.ctx, v, []change{{logs.NewID(), note("under the old key")}})} {
		if !errors.Is(err, sync.ErrRotationPending) || !errors.Is(err, errInjected) {
			t.Fatalf("failed rotation: %v", err)
		}
	}
	delete(w.tr.fail, "AppendLog")
	must(t, s.PrepareWrite(w.ctx, v))
	if len(w.notices) != 1 || w.notices[0] != noticeRotated || w.eng.VaultLog(v).Epoch() != 1 {
		t.Fatalf("notices %v, epoch %d", w.notices, w.eng.VaultLog(v).Epoch())
	}
	w.put(v, "under the new key")
	must(t, s.PrepareWrite(w.ctx, v)) // nothing left
	must(t, s.SettleVault(w.ctx, v))
	if len(w.notices) != 1 {
		t.Fatalf("notices %v", w.notices)
	}
}

// TestRotationByAnotherAdmin: an admin whose device sees the pending rotation after another admin completed it takes the
// new key over and says nothing.
func TestRotationByAnotherAdmin(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.ownVault(logs.RoleAdmin, 1)
	carol := w.memberID()
	must(t, w.eng.Grant(w.ctx, w.d, v, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	w.tr.hook = nth("AppendLog", 2)
	if _, err := s.RevokeFrom(w.ctx, v, []logs.ID{carol}); !errors.Is(err, errInjected) {
		t.Fatalf("revoke: %v", err)
	}
	w.tr.hook = nil
	must(t, s.SyncVault(w.ctx, v))
	w.bobReads(v)
	bob := w.session()
	bob.Eng, bob.D = w.bobEng, w.bobD
	must(t, bob.SettleVault(w.ctx, v))
	w.notices = nil
	must(t, s.PrepareWrite(w.ctx, v))
	if len(w.notices) != 0 || w.eng.VaultLog(v).Epoch() != 1 {
		t.Fatalf("notices %v, epoch %d", w.notices, w.eng.VaultLog(v).Epoch())
	}
	w.put(v, "by the phone")
}

// TestRotationOutstanding (VL-8): a writer that is no admin gets ErrRotationOutstanding on every sync; it may write.
func TestRotationOutstanding(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.ownVault(logs.RoleWrite, 1)
	carol := w.memberID()
	must(t, w.eng.Grant(w.ctx, w.d, v, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	w.tr.hook = nth("AppendLog", 2)
	if _, err := s.RevokeFrom(w.ctx, v, []logs.ID{carol}); !errors.Is(err, errInjected) {
		t.Fatalf("revoke: %v", err)
	}
	w.tr.hook = nil
	w.bobReads(v)
	bob := w.session()
	bob.Eng, bob.D = w.bobEng, w.bobD
	for range 2 {
		if err := bob.SettleVault(w.ctx, v); !errors.Is(err, ErrRotationOutstanding) {
			t.Fatalf("settle: %v", err)
		}
	}
	must(t, bob.PrepareWrite(w.ctx, v))
	w.putWith(w.bobEng, w.bobD, v, "by bob")
	must(t, w.eng.SyncVaultLog(w.ctx, v))
	must(t, s.SettleVault(w.ctx, v))
	w.bound(s, v) // the rotate names bob's head
}

// member returns a third account, a member of bob's org.
func (w *world) member() (*account.Device, *sync.Engine) {
	w.t.Helper()
	d, out, err := account.Create(account.Options{Platform: platform(), Storage: logs.StorageSoftware, Name: "carol",
		Now: w.clock})
	must(w.t, err)
	id := d.Log().Account()
	e, err := sync.Open(sync.Config{Transport: w.srv.Session(id), Store: sync.NewMemStore(),
		StateKey: make([]byte, 32), Account: d, Holder: d.Authority(), Server: "https://vault.example.org",
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	must(w.t, e.Publish(w.ctx, out))
	inv, err := w.bobEng.Invite(w.ctx, w.bobOrg)
	must(w.t, err)
	must(w.t, e.JoinOrg(w.ctx, inv))
	_, err = w.bobEng.SyncOrg(w.ctx, w.bobOrg)
	must(w.t, err)
	must(w.t, w.bobEng.AddMember(w.ctx, w.bobD, w.bobOrg, id))
	return d, e
}

// memberID returns the account id of a new member (member).
func (w *world) memberID() logs.ID {
	w.t.Helper()
	d, _ := w.member()
	return d.Log().Account()
}

// TestExpiredGrantBinds (15 TG-6): the revocation of an expired temporary grant names the last head.
func TestExpiredGrantBinds(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.ownVault(logs.RoleRead, 1)
	carol := w.memberID()
	must(t, w.eng.Grant(w.ctx, w.d, v, []sync.Share{{Account: carol, Role: logs.RoleWrite, Until: w.now + 100}}))
	w.now += 1000
	res := s.AccessFollowups(w.ctx, w.srv.Session(w.d.Log().Account()), []logs.ID{v})
	if len(res) != 1 || len(res[0].Expired) != 1 || res[0].ExpireErr != nil {
		t.Fatalf("follow-ups %+v", res)
	}
	w.bound(s, v)
}

// TestReleaseBinds (03 AN-4, 04 HD-12): the release names the last head shown. One that arrives between the list and the
// release is not released with the others: the admin is shown the list again. After the release a head at an earlier
// position has no place.
func TestReleaseBinds(t *testing.T) {
	for _, extra := range []bool{false, true} {
		w := newWorld(t)
		s := w.session()
		v := w.ownVault(logs.RoleAdmin, 1)
		w.putWith(w.bobEng, w.bobD, v, "shown")
		late := w.oldRevision(v, "not shown")
		w.bobRotates()
		w.bobSetsRole(v, w.bob, logs.RoleRead)
		r, err := w.eng.ReleasableVault(w.ctx, v)
		must(t, err)
		if len(r.Heads) != 1 {
			t.Fatalf("heads %+v", r.Heads)
		}
		if extra {
			// The engine checks the position first; the server adds the head after that.
			w.tr.hook = once("AppendLog", func() { must(t, late()) })
			if err := s.ReleaseVault(w.ctx, v, r); !errors.Is(err, sync.ErrConflict) {
				t.Fatalf("a head that was not shown: %v", err)
			}
			shown := r.Mark
			r, err = w.eng.ReleasableVault(w.ctx, v)
			must(t, err)
			if r.Mark.Log != shown.Log || r.Mark.Head == shown.Head {
				t.Fatalf("shown again %+v, before %+v", r.Mark, shown)
			}
		}
		must(t, s.ReleaseVault(w.ctx, v, r))
		if !extra {
			if err := late(); !errors.Is(err, sync.ErrConflict) {
				t.Fatalf("a head for the old position: %v", err)
			}
		}
		w.bound(s, v)
		if len(w.notices) != 0 {
			t.Fatalf("notices %v", w.notices)
		}
	}
}

// bobRotates replaces bob's identity without re-anchoring anything.
func (w *world) bobRotates() {
	w.t.Helper()
	w.rotates(w.bobD, w.bobEng)
}

func (w *world) rotates(d *account.Device, e *sync.Engine) {
	w.t.Helper()
	pv, _ := d.Log().PersonalVault()
	must(w.t, e.SyncVaultLog(w.ctx, pv))
	out, err := d.Rotate(logs.ReasonScheduled, e.VaultLog(pv))
	must(w.t, err)
	must(w.t, e.Publish(w.ctx, out))
}

// TestReleaseFails: a release that fails, and a sync after it that fails, are errors.
func TestReleaseFails(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.waitingVault()
	r, err := w.eng.ReleasableVault(w.ctx, v)
	must(t, err)
	if err := s.ReleaseVault(w.ctx, v, sync.VaultRelease{}); !errors.Is(err, sync.ErrConflict) {
		t.Fatalf("another position: %v", err)
	}
	w.tr.hook = once("AppendLog", func() { w.tr.fail["GetHeads"] = errInjected })
	if err := s.ReleaseVault(w.ctx, v, r); !errors.Is(err, errInjected) {
		t.Fatalf("sync after the release: %v", err)
	}
	delete(w.tr.fail, "GetHeads")
	w.bound(s, v)
}

// TestPersonalRotationCompleted (05 RB-6): the device that rotated the account stopped before the personal vault's
// rotate. The next device completes it, freshly started or not; the journal of the first one then has nothing left to
// append.
func TestPersonalRotationCompleted(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		w := newWorld(t)
		s := w.session()
		out, _ := w.removal()
		must(t, s.WriteJournal(out))
		must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}))
		if restarted {
			w.reopen()
			s = w.session()
		}

		s.Writable = func() error { return errInjected }
		if err := s.LoadKeyring(w.ctx); errors.Is(err, logs.ErrAnchorPending) != restarted {
			t.Fatalf("a device that may not write: %v", err)
		}
		s.Writable = func() error { return nil }
		w.tr.fail["AppendLog"] = errInjected
		err := s.LoadKeyring(w.ctx)
		if restarted != errors.Is(err, sync.ErrRotationPending) || restarted == (len(w.notices) == 1) {
			t.Fatalf("restarted %v: failed completion: %v, notices %v", restarted, err, w.notices)
		}
		delete(w.tr.fail, "AppendLog")
		w.notices = nil

		must(t, s.LoadKeyring(w.ctx))
		if pending, _ := w.eng.OwesRotation(w.personal()); pending || len(w.notices) != 1 {
			t.Fatalf("pending %v, notices %v", pending, w.notices)
		}
		w.put(w.personal(), "under the new key")
		n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: w.personal()}))
		must(t, s.LoadKeyring(w.ctx))

		j, err := LoadJournal(w.files)
		must(t, err)
		must(t, s.SettleJournal(w.ctx, j, true))
		if got := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: w.personal()})); got != n {
			t.Fatalf("%d entries, want %d", got, n)
		}
		if j, err := LoadJournal(w.files); err != nil || j != nil {
			t.Fatalf("journal %v, %v", j, err)
		}
	}
}

// TestLoadKeyringFails: failures around the completion are returned; a log that waits for something else keeps its error.
func TestLoadKeyringFails(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	w.tr.fail["GetEnvelopes"] = errInjected
	if err := s.LoadKeyring(w.ctx); !errors.Is(err, errInjected) {
		t.Fatalf("load: %v", err)
	}
	delete(w.tr.fail, "GetEnvelopes")
	out, _ := w.removal()
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}))
	w.tr.hook = once("AppendLog", func() { w.tr.fail["GetEnvelopes"] = errInjected })
	if err := s.LoadKeyring(w.ctx); !errors.Is(err, errInjected) || errors.Is(err, sync.ErrRotationPending) {
		t.Fatalf("load after the completion: %v", err)
	}
}

// TestPersonalRotationRace: two devices of the account append the personal vault's rotate at once; the one that lost
// goes on with the other's.
func TestPersonalRotationRace(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, _ := w.removal()
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes, Blobs: out.Blobs}))
	w.tr.hook = once("AppendLog", func() {
		en := out.Vault[0]
		must(t, w.srv.Session(w.d.Log().Account()).AppendLog(w.ctx, en.Log,
			sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
	})
	must(t, s.LoadKeyring(w.ctx))
	if len(w.notices) != 0 {
		t.Fatalf("notices %v", w.notices)
	}
	w.put(w.personal(), "under the other device's key")
}

// TestReleaseStillWaits (03 AN-1): the release is appended, but the heads of another member, who replaced their
// identity meanwhile, wait for that member. This is reported and no error, since the release itself is done.
func TestReleaseStillWaits(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	carol, carolEng := w.member()
	v := w.bobVault(logs.RoleAdmin)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: carol.Log().Account(), Role: logs.RoleWrite}}))
	_, err := carolEng.LoadVaultKeys(w.ctx, carol, v)
	must(t, err)
	_, err = carolEng.SyncVault(w.ctx, v)
	must(t, err)
	w.putWith(carolEng, carol, v, "from carol")
	w.bobSetsRole(v, w.bob, logs.RoleRead)
	w.bobRotates()
	r, err := w.eng.ReleasableVault(w.ctx, v)
	must(t, err)
	n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}))
	w.tr.hook = once("AppendLog", func() { w.rotates(carol, carolEng) })
	must(t, s.ReleaseVault(w.ctx, v, r))
	if got := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v})); got != n+1 {
		t.Fatalf("%d entries, want the release after %d", got, n)
	}
	if len(w.notices) != 1 || !w.noted("wait for another member") {
		t.Fatalf("notices %v", w.notices)
	}
	if err := s.SyncVault(w.ctx, v); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("the vault does not wait: %v", err)
	}
}

// TestMergeHandoverConflicts (07 HO-2): an account that the handing-over device knows under another key is returned.
func TestMergeHandoverConflicts(t *testing.T) {
	w := newWorld(t)
	h, err := sync.DecodeHandover(w.eng.Handover())
	must(t, err)
	if len(h.Peers) == 0 {
		t.Fatal("setup: no pins")
	}
	other := h.Peers[0]
	h.Peers[0].Account.Genesis[0] ^= 1
	ids, err := w.session().MergeHandover(w.ctx, h.Encode())
	must(t, err)
	if len(ids) != 1 || ids[0] != other.Account.Account {
		t.Fatalf("conflicts %v", ids)
	}
}

// TestPrepareWriteIdentity: a device without the account's current identity loads it before it writes (05 RV-7), and
// writes nothing while it holds only the one that another device's rotation replaced.
func TestPrepareWriteIdentity(t *testing.T) {
	w := newWorld(t)
	v := w.ownVault(logs.RoleRead, 1)
	d, _ := w.restored(w.d.Saved(), nil)
	s := w.session()
	s.D, s.Eng = d, w.open(d)
	if d.Identity() != nil {
		t.Fatal("setup: the identity is loaded")
	}
	must(t, s.PrepareWrite(w.ctx, v))
	if d.Identity() == nil {
		t.Fatal("the identity is not loaded")
	}
	w.rotates(w.d, w.eng)
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: d.Log().Account()}, 0)
	must(t, err)
	entries, err := logs.DecodeEntries(raw)
	must(t, err)
	must(t, d.Sync(entries)) // the log of the rotation, but not its account key
	if err := s.PrepareWrite(w.ctx, v); !errors.Is(err, account.ErrAKOutdated) {
		t.Fatalf("with the replaced identity: %v", err)
	}
}

// TestFinishRotation (05 RV-7, 03 AN-2): a step that the user asks for changes the key only where it is owed and this
// account can, and says so.
func TestFinishRotation(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	check := func(when string, s *Session, v logs.ID, want bool, target error) {
		t.Helper()
		if done, err := s.FinishRotation(w.ctx, v); done != want || !errors.Is(err, target) {
			t.Fatalf("%s: %v, %v", when, done, err)
		}
	}
	s.Writable = func() error { return logs.ErrUnconfirmed }
	check("read-only", s, w.secrets, false, logs.ErrUnconfirmed)
	s = w.session()
	check("nothing owed", s, w.secrets, false, nil)
	check("waits for a release", s, w.waitingVault(), false, ErrWaitsForRelease)
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	w.tr.fail["AppendLog"] = errInjected
	check("refused", s, w.secrets, false, errInjected)
	delete(w.tr.fail, "AppendLog")
	check("own rotation", s, w.secrets, true, nil)
	check("once", s, w.secrets, false, nil)
	w.tr.fail["GetLog:vault"] = errInjected
	check("no connection", s, w.secrets, false, errInjected)
}

// TestFinishRotationReopened: after a restart the log waits for the own anchor and cannot be read before it (AN-1).
func TestFinishRotationReopened(t *testing.T) {
	w := newWorld(t)
	v := w.bobVault(logs.RoleAdmin)
	w.putWith(w.bobEng, w.bobD, v, "danach")
	w.bobRotates()
	w.reopen()
	s := w.session()
	w.tr.fail["AppendLog"] = errInjected
	if done, err := s.FinishRotation(w.ctx, v); done || !errors.Is(err, errInjected) {
		t.Fatalf("refused: %v, %v", done, err)
	}
	delete(w.tr.fail, "AppendLog")
	bob := w.session()
	bob.Eng, bob.D = w.bobEng, w.bobD
	if done, err := bob.FinishRotation(w.ctx, v); !done || err != nil {
		t.Fatalf("bob: %v, %v", done, err)
	}
	must(t, bob.ReanchorVault(w.ctx, v)) // his head, as his next sync writes it
	must(t, s.SyncVault(w.ctx, v))
	r := w.bobVault(logs.RoleRead)
	w.bobRotates()
	w.reopen()
	if done, err := w.session().FinishRotation(w.ctx, r); done || !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("a reader cannot anchor it for bob: %v, %v", done, err)
	}
	must(t, w.session().rotateOnce(w.ctx, v)) // the phone's own rotate
	w.bobRotates()
	w.reopen()
	if done, err := w.session().FinishRotation(w.ctx, v); done || !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("it waits for bob again: %v, %v", done, err)
	}
}

// TestReanchorWaitingHead (03 AN-1, 04 HD-12): the own rotation names a head that waits for its author's anchor. That is
// reported as such, not as a race that this device lost: the vault is left out until bob anchors.
func TestReanchorWaitingHead(t *testing.T) {
	w := newWorld(t)
	v := w.ownVault(logs.RoleWrite, 1)
	w.putWith(w.bobEng, w.bobD, v, "von bob")
	w.bobRotates()
	s := w.session()
	if err := s.SyncVault(w.ctx, v); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("setup: %v", err)
	}
	for range 2 {
		if err := s.AnchorVault(w.ctx, v); !errors.Is(err, logs.ErrAnchorPending) || errors.Is(err, sync.ErrConflict) {
			t.Fatalf("anchor: %v", err)
		}
	}
}
