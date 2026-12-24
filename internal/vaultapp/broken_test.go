package vaultapp

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// spoil stores something that is no valid change at the end of vault v and returns the end that the server states then.
func (w *world) spoil(v logs.ID) logs.HeadBinding {
	w.t.Helper()
	c := w.srv.Session(w.phone.acct())
	page, err := c.GetHeads(w.ctx, v, 0)
	must(w.t, err)
	last, _ := page.End.Head()
	l, err := c.GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: v}, 0)
	must(w.t, err)
	hash := logs.Hash{0xbb, byte(last.Seq)}
	must(w.t, c.PutHead(w.ctx, v, sync.HeadAppend{Seq: last.Seq + 1, LogSeq: uint64(len(l)) - 1, Prev: &last.Hash,
		Hash: hash, Record: []byte{1}}))
	return logs.BindHead(logs.HeadRef{Seq: last.Seq + 1, Hash: hash})
}

// asked makes the app report its questions about damaged chains and returns them.
func (x *desk) asked() <-chan bool {
	c := make(chan bool, 8)
	x.app.cfg.OnBrokenChain = func(on bool) { c <- on }
	return c
}

// question runs op, waits for its question and hands it to then; it returns the result of op.
func (x *desk) question(events <-chan bool, op func() error, then func(q BrokenChain)) error {
	x.w.t.Helper()
	done := make(chan error, 1)
	go func() { done <- op() }()
	select {
	case err := <-done:
		x.w.t.Fatalf("no question: %v", err)
	case on := <-events:
		if !on {
			x.w.t.Fatal("a question closed that was not opened")
		}
	}
	q, err := x.b.GetBrokenChain()
	must(x.w.t, err)
	if q == nil {
		x.w.t.Fatal("no question to show")
	}
	then(*q)
	err = <-done
	if on := <-events; on {
		x.w.t.Fatal("the question was not closed")
	}
	if q, _ := x.b.GetBrokenChain(); q != nil {
		x.w.t.Fatalf("still open: %+v", q)
	}
	return err
}

func (x *desk) lastNamed(v logs.ID) logs.HeadBinding {
	bs := x.app.s.eng.VaultLog(v).Barriers()
	if len(bs) == 0 {
		return logs.HeadBinding{}
	}
	return bs[len(bs)-1].Head
}

// TestBrokenChain (04 HD-12, OI-308): the removal of a device asks about the damaged changes of a vault within the
// operation. A no leaves the key of this vault unchanged and an alert that offers the step again; no sync asks or signs
// by itself. A yes names exactly the end shown.
func TestBrokenChain(t *testing.T) {
	w, x, v := secretsWorld(t)
	events := x.asked()
	phone := w.phone.d.Authority().String()
	plan, err := x.b.GetRemovalPlan(phone)
	must(t, err)
	end := w.spoil(v)
	ref, _ := end.Head()
	shows := func(q BrokenChain) {
		t.Helper()
		if q.Vault != plan.Vaults[0].Name || q.Change != ref.Seq || q.Hash != ref.Hash.String() || q.Reason == "" {
			t.Fatalf("question %+v", q)
		}
	}
	err = x.question(events, func() error { return x.b.RemoveDevice(phone) }, func(q BrokenChain) {
		shows(q)
		wantCode(t, x.b.AnswerBrokenChain(q.ID+"0", true), CodeNotFound)
		must(t, x.b.AnswerBrokenChain(q.ID, false))
		wantCode(t, x.b.AnswerBrokenChain(q.ID, true), CodeNotFound)
	})
	must(t, err) // the device is removed; the alert below is about the vault
	if len(w.net.revoked) != 1 {
		t.Fatal("the device was not revoked")
	}
	open := func(when string) SecurityAlert {
		t.Helper()
		if len(events) != 0 {
			t.Fatalf("%s: a sync asked", when)
		}
		as := alertsOf(t, x, alertBrokenChain)
		if len(as) != 1 || as[0].Severity != severityAlarm || *as[0].Vault != plan.Vaults[0].Name || as[0].Detail == "" {
			t.Fatalf("%s: alerts %+v", when, as)
		}
		return as[0]
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if a := open("sync"); a.Decision == nil || *a.Decision != decisionComplete {
		t.Fatalf("alert %+v", a)
	}
	x.app.Lock()
	must(t, x.b.Unlock())
	a := open("restart")
	if a.Decision == nil {
		t.Fatalf("after a restart: %+v", a)
	}
	wantCode(t, x.question(events, func() error { return x.b.ResolveAlert(a.ID, decisionComplete) }, func(q BrokenChain) {
		must(t, x.b.AnswerBrokenChain(q.ID, false))
	}), CodeBrokenHeads)
	must(t, x.question(events, func() error { return x.b.ResolveAlert(a.ID, decisionComplete) }, func(q BrokenChain) {
		shows(q)
		must(t, x.b.AnswerBrokenChain(q.ID, true))
	}))
	if got := x.lastNamed(v); got != end {
		t.Fatalf("named %+v, shown %+v", got, end)
	}
	if a := open("done"); a.Decision != nil {
		t.Fatalf("the key is new, but %+v", a)
	}
}

// TestBrokenChainLock: a lock ends the question like a server call; nothing is named.
func TestBrokenChainLock(t *testing.T) {
	w, x, v := secretsWorld(t)
	events := x.asked()
	w.spoil(v)
	before := x.app.s.eng.VaultLog(v).Len()
	phone := w.phone.d.Authority().String()
	wantCode(t, x.question(events, func() error { return x.b.RemoveDevice(phone) }, func(BrokenChain) { x.app.Lock() }),
		CodeLocked)
	if x.app.LockState() != Locked {
		t.Fatal("not locked")
	}
	wantCode(t, x.b.AnswerBrokenChain("1", true), CodeNotFound)
	raw, err := w.srv.Session(w.phone.acct()).GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: v}, 0)
	must(t, err)
	if uint64(len(raw)) != before {
		t.Fatalf("%d entries, %d before", len(raw), before)
	}
}

// TestBrokenChainShown: a damaged vault without an owed key is explained as well, and there is nothing to decide.
func TestBrokenChainShown(t *testing.T) {
	w, x, v := secretsWorld(t)
	w.spoil(v)
	st, err := x.b.SyncNow()
	must(t, err)
	as := alertsOf(t, x, alertBrokenChain)
	if len(as) != 1 || as[0].Decision != nil || len(st.FailedVaults) != 1 {
		t.Fatalf("alerts %+v, status %+v", as, st)
	}
	wantCode(t, x.b.ResolveAlert(as[0].ID, decisionComplete), CodeInvalid)
	if err := x.app.s.completeKeyChange(w.ctx, "broken:x"); err != CodeNotFound {
		t.Fatalf("unknown alert: %v", err)
	}
	b := &sync.BrokenHeadsError{Vault: v, Err: items.ErrIntegrity}
	if x.app.s.confirmBroken(b) {
		t.Fatal("confirmed without a question")
	}
	must(t, x.app.s.asking(w.ctx, func() error { // a vault that is not listed is named by its id
		done, cancel := context.WithCancel(w.ctx)
		cancel()
		x.app.cfg.OnBrokenChain = func(on bool) {
			if q := x.app.broken.get(); on && q.Vault != shortID(logs.ID{9}) {
				t.Errorf("question %+v", q)
			}
			cancel()
		}
		return x.app.s.asking(done, func() error {
			if x.app.s.confirmBroken(&sync.BrokenHeadsError{Vault: logs.ID{9}, Err: sync.ErrMalformed}) {
				t.Error("confirmed after the end of the operation")
			}
			return nil
		})
	}))
	if brokenReason(sync.ErrMalformed) != brokenMalformed || brokenReason(items.ErrIntegrity) != brokenInvalid ||
		brokenReason(errors.Join(sync.ErrMalformed, items.ErrIntegrity)) != brokenInvalid {
		t.Fatal("reasons")
	}
}

// recovering returns an app that recovered its account and that another device confirms, right before AwaitConfirmation
// completes the recovery. The vaults first and second belong to the account.
func recovering(t *testing.T) (w *world, y *desk, first, second logs.ID) {
	w = newWorld(t)
	ph := w.phone
	vault := func(name string) logs.ID {
		v, err := ph.eng.CreateVault(w.ctx, ph.d, logs.VaultSecrets, nil)
		must(t, err)
		ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "db"})
		ph.record(devicelayer.TagVault, name, devicelayer.LabelVault, v.String())
		return v
	}
	first, second = vault("a"), vault("b")
	x := w.desk()
	x.pair()
	y = recovered(t, w, 1)
	code, err := y.b.StartConfirmation()
	must(t, err)
	cv, err := x.b.GetConfirmationRequest(code.Code)
	must(t, err)
	must(t, x.b.ApproveConfirmation(code.Code, cv.DeviceID))
	return w, y, first, second
}

// TestBrokenChainNoGoesOn (04 HD-12): a no is about one vault. The others get their new key in the same operation, and the
// recovery is complete: nothing asks again.
func TestBrokenChainNoGoesOn(t *testing.T) {
	w, y, first, second := recovering(t)
	w.spoil(first)
	w.spoil(second)
	events := y.asked()
	asked := map[string]bool{}
	done := make(chan error, 1)
	go func() { done <- y.b.AwaitConfirmation() }()
	var err error
	for ended := false; !ended; {
		select {
		case err = <-done:
			ended = true
		case on := <-events:
			if !on {
				continue
			}
			q, qerr := y.b.GetBrokenChain()
			must(t, qerr)
			asked[q.Vault] = true
			must(t, y.b.AnswerBrokenChain(q.ID, q.Vault == "b"))
		}
	}
	if len(asked) != 2 {
		t.Fatalf("asked about %v, then %v", asked, err)
	}
	if y.rotatedSince(first) || !y.rotatedSince(second) {
		t.Fatal("the no counts for the wrong vault")
	}
	if y.app.s.d.Saved().Recovery != nil {
		t.Fatal("the recovery is still open")
	}
	y.app.Lock()
	for len(events) > 0 {
		<-events
	}
	must(t, y.b.Unlock())
	if len(events) != 0 {
		t.Fatal("the unlock asks again")
	}
}

// TestUnlockAsks (04 HD-12): an unlock completes a recovery that broke off and may ask then. The question can be read and
// answered while the app still counts as locked, so the UI shows it beside the lock screen; a lock ends it as a no.
func TestUnlockAsks(t *testing.T) {
	w, y, first, _ := recovering(t)
	w.net.appends, w.net.appendFailAt = 0, 1
	_ = y.b.AwaitConfirmation()
	w.net.appendFailAt = 0
	y.app.Lock()
	w.spoil(first)
	events := y.asked()
	told := len(y.lockEvents())
	wantCode(t, y.question(events, y.b.Unlock, func(BrokenChain) {
		if slices.Contains(y.lockEvents()[told:], Unlocked) {
			t.Error("told as unlocked before the answer")
		}
		y.app.Lock()
	}), CodeCancelled)
	// The recovery itself is complete: the next unlock leaves the vault to its alert instead of asking every time.
	must(t, y.b.Unlock())
	if as := alertsOf(t, y, alertBrokenChain); len(events) != 0 || len(as) != 1 || as[0].Decision == nil {
		t.Fatalf("%d events, alerts %+v", len(events), as)
	}
}
