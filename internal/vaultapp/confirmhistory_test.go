package vaultapp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestConfirmByHistory (05 CF-5, CF-7): a recovered app without another device shows everything that ever had access, and
// confirms itself for exactly the state shown; then the recovery is completed and it can write.
func TestConfirmByHistory(t *testing.T) {
	w, x := paired(t)
	_, err := x.b.GetAccountHistory()
	wantCode(t, err, CodeInvalid) // confirmed
	wantCode(t, x.b.ConfirmByHistory("", "exact"), CodeInvalid)
	must(t, x.b.RemoveDevice(w.phone.d.Authority().String()))
	y := recovered(t, w, 1)
	used := *y.app.s.d.Saved().Recovery
	h, err := y.b.GetAccountHistory()
	must(t, err)
	a := h.Authorities
	if h.Own != "exact" || len(h.Head) != 64 || len(a) != 4 {
		t.Fatalf("history %+v", h)
	}
	if p := a[0]; p.Name != "phone" || p.Kind != "device" || p.AddedBy != "" || p.AddedAt == nil || p.RemovedAt == nil || p.Current {
		t.Fatalf("first %+v", p)
	}
	if p := a[1]; p.Kind != "recovery" || p.Count != account.RecoverySetSize || p.AddedBy != "phone" || p.RemovedAt != nil {
		t.Fatalf("codes %+v", p)
	}
	if p := a[2]; p.Name != "laptop" || p.Count != 1 || p.AddedBy != "phone" || p.Current {
		t.Fatalf("app %+v", p)
	}
	if p := a[3]; p.Name != "tablet" || !p.Current || p.AddedBy == "" {
		t.Fatalf("this device %+v", p)
	}
	// A confirmation by code that waits ends with it.
	_, err = y.b.StartConfirmation()
	must(t, err)
	for _, head := range []string{"00", strings.Repeat("ff", 32)} {
		wantCode(t, y.b.ConfirmByHistory(head, h.Own), CodeChanged)
		wantCode(t, y.b.ConfirmByHistory(head, "unwitnessed"), CodeChanged)
	}
	wantCode(t, y.b.ConfirmByHistory(h.Head, "unwitnessed"), CodeChanged)
	must(t, y.b.ConfirmByHistory(h.Head, h.Own))
	wantCode(t, y.b.AwaitConfirmation(), CodeNotFound)
	if st, _ := y.b.GetSyncStatus(); st.Device != "confirmed" || st.Problem != nil {
		t.Fatalf("status %+v", st)
	}
	if y.app.s.d.Saved().Recovery != nil || w.net.revoked[len(w.net.revoked)-1] != used {
		t.Fatalf("recovery not completed: revoked %v", w.net.revoked)
	}
	_, err = y.b.CreateItem(y.app.s.personal().String(), ItemDraft{Type: "note", Title: "wieder da"})
	must(t, err)
	// The used code stands on its own in the next history.
	h, err = recovered(t, w, 2).b.GetAccountHistory()
	must(t, err)
	if a := h.Authorities; len(a) != 7 || a[1].Count != 1 || a[2].RemovedAt == nil || a[3].Count != account.RecoverySetSize-2 {
		t.Fatalf("history %+v", h)
	}
}

// TestSameSheet: only codes written in a row by one authority for one set are one entry of the history; the log does not check
// who adds a code to a set.
func TestSameSheet(t *testing.T) {
	set, other, by := logs.NewID(), logs.NewID(), logs.NewID()
	code := func(at uint64, change func(*logs.Authority)) *logs.Authority {
		a := &logs.Authority{Set: &set, AddedBy: by, Added: at}
		if change != nil {
			change(a)
		}
		return a
	}
	if !sameSheet(code(4, nil), code(5, nil), account.RecoverySetSize-1) {
		t.Fatal("two codes of a sheet")
	}
	for name, p := range map[string][2]*logs.Authority{
		"after device": {code(4, func(a *logs.Authority) { a.Set = nil }), code(5, nil)},
		"device":       {code(4, nil), code(5, func(a *logs.Authority) { a.Set = nil })},
		"another set":  {code(4, nil), code(5, func(a *logs.Authority) { a.Set = &other })},
		"used before":  {code(4, func(a *logs.Authority) { a.Removed = true }), code(5, nil)},
		"used":         {code(4, nil), code(5, func(a *logs.Authority) { a.Removed = true })},
		"another hand": {code(4, nil), code(5, func(a *logs.Authority) { a.AddedBy = other })},
		"later":        {code(4, nil), code(6, nil)},
		"earlier":      {code(6, nil), code(5, nil)},
		"both used":    {code(4, func(a *logs.Authority) { a.Removed = true }), code(5, func(a *logs.Authority) { a.Removed = true })},
		"other used":   {code(4, func(a *logs.Authority) { a.Removed, a.Set = true, &other }), code(5, nil)},
		"other by":     {code(4, nil), code(5, func(a *logs.Authority) { a.Removed, a.AddedBy = true, other })},
		"late by":      {code(4, nil), code(7, func(a *logs.Authority) { a.AddedBy = other })},
	} {
		if sameSheet(p[0], p[1], 1) {
			t.Error(name)
		}
	}
	for _, n := range []int{account.RecoverySetSize, account.RecoverySetSize + 1} {
		device := code(4, func(a *logs.Authority) { a.Set = nil })
		if sameSheet(code(4, nil), code(5, nil), n) || sameSheet(device, code(5, nil), n) {
			t.Errorf("a sheet with more than %d codes", n)
		}
	}
}

// TestConfirmByHistorySyncFails: the device is confirmed although the sync after it fails; the status says so.
func TestConfirmByHistorySyncFails(t *testing.T) {
	w, _ := paired(t)
	y := recovered(t, w, 1)
	h, err := y.b.GetAccountHistory()
	must(t, err)
	w.net.listErr = errInjected
	must(t, y.b.ConfirmByHistory(h.Head, h.Own))
	if st, _ := y.b.GetSyncStatus(); st.Device != "confirmed" || st.Problem == nil {
		t.Fatalf("status %+v", st)
	}
}

// TestConfirmByHistoryBlocked: no confirmation offline, without the transparency log, against it, or when the witnesses
// no longer cover what they covered when the user read it; one that is not saved is reported.
func TestConfirmByHistoryBlocked(t *testing.T) {
	w, _ := paired(t)
	y := recovered(t, w, 1)
	h, err := y.b.GetAccountHistory()
	must(t, err)
	w.net.down = errInjected
	g, err := y.b.GetAccountHistory()
	must(t, err)
	if g.Own != "unknown" {
		t.Fatalf("history %+v", g)
	}
	wantCode(t, y.b.ConfirmByHistory(h.Head, g.Own), CodeUnknown)
	w.net.down = nil
	must(t, y.b.SetWitnesses(memserver.NewCosigner("w1", false).Keys(), 1))
	wantCode(t, y.b.ConfirmByHistory(h.Head, h.Own), CodeChanged)
	w.net.treeTamper = func(s tlog.Served) tlog.Served { s.Size = 1; return s }
	g, err = y.b.GetAccountHistory()
	must(t, err)
	if g.Own != "contradicted" {
		t.Fatalf("history %+v", g)
	}
	wantCode(t, y.b.ConfirmByHistory(h.Head, g.Own), CodeIntegrity)
	if y.app.s.d.Status() == account.StatusConfirmed {
		t.Fatal("confirmed")
	}
	w.net.treeTamper = nil
	must(t, y.b.Lock())
	w.net.down = client.ErrUnavailable
	must(t, y.b.Unlock())
	_, err = y.b.GetAccountHistory()
	wantCode(t, err, CodeUnavailable)
	w.net.down = nil
	z := recovered(t, w, 2)
	h, err = z.b.GetAccountHistory()
	must(t, err)
	record := filepath.Join(z.dir, fileDevice)
	must(t, os.Remove(record))
	must(t, os.MkdirAll(filepath.Join(record, "x"), 0o700))
	wantCode(t, z.b.ConfirmByHistory(h.Head, h.Own), CodeUnknown)
}
