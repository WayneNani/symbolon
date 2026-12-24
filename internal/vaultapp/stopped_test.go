package vaultapp

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// lastHead names the last head that o accepted in vault v.
func (o *other) lastHead(v logs.ID) logs.HeadBinding {
	h, some := o.eng.VaultState(v).Head()
	if !some {
		return logs.NoHead()
	}
	return logs.BindHead(logs.HeadRef{Seq: h.Seq, Hash: logs.Hash(h.Hash)})
}

// contradicts lets bob add an item to the family vault, which the app accepts, and then lower alice's role with an entry
// that names the head before it, at a server that does not compare them. It returns both heads.
func (f *family) contradicts(x *desk, title string) (named, own logs.HeadBinding) {
	f.t.Helper()
	return f.contradictsIn(x, f.shared, title)
}

func (f *family) contradictsIn(x *desk, v logs.ID, title string) (named, own logs.HeadBinding) {
	f.t.Helper()
	named = f.bob.lastHead(v)
	f.bob.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title, Notes: "Inhalt"})
	_, err := x.b.SyncNow()
	must(f.t, err)
	f.bob.forges(v, logs.VaultSetRoleBody{Principal: f.phone.acct(), Role: logs.RoleRead, Head: named})
	return named, f.bob.lastHead(v)
}

// forges stores a signed entry unchecked, as a server that lies does.
func (o *other) forges(v logs.ID, body logs.VaultSetRoleBody) {
	t := o.w.t
	t.Helper()
	l := o.eng.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, OrgRef: last.OrgRef, Type: logs.TypeSetRole,
		Body:    body,
		Signers: []logs.Signer{{Account: o.acct(), Ref: o.d.Log().Head()}}})
	must(t, err)
	en = en.Sign(o.d.Identity())
	must(t, o.w.srv.Session(o.acct()).AppendLog(o.w.ctx, last.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(),
		Bytes: en.Encode()}))
}

// TestContradictingVault (04 HD-11, OI-308): the vault stops, its items stay readable, also after a restart at a server
// that withholds their contents, nothing is written there, and the alert says what contradicts what.
func TestContradictingVault(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	named, own := f.contradicts(x, "Neu\u202e")
	check := func(when string) {
		t.Helper()
		st, err := x.b.GetSyncStatus()
		must(t, err)
		if len(st.FailedVaults) != 1 {
			t.Fatalf("%s: status %+v", when, st)
		}
		list := f.sharedItems(x)
		if len(list) != 2 {
			t.Fatalf("%s: items %+v", when, list)
		}
		for _, it := range list {
			x.detail(it.ID)
		}
		ov, err := x.b.GetOverview()
		must(t, err)
		i := slices.IndexFunc(ov.Vaults, func(v VaultSummary) bool { return v.ID == f.shared.String() })
		if i < 0 || ov.Vaults[i].Writable || ov.Vaults[i].Name != "Familie" || !ov.Alarm {
			t.Fatalf("%s: overview %+v", when, ov)
		}
		as := alertsOf(t, x, alertContradiction)
		if len(as) != 1 {
			t.Fatalf("%s: alerts %+v", when, as)
		}
		a := as[0]
		if a.Severity != severityAlarm || a.Decision != nil || *a.Vault != "Familie" || a.Detail != doubtSome ||
			a.Name != uncompared("", f.bob.acct()) || *a.Own != headLabel(own) || *a.Named != headLabel(named) ||
			!slices.Equal(a.Entries, []string{`Neu\u202e`}) {
			t.Fatalf("%s: alert %+v", when, a)
		}
		if extra := alertsOf(t, x, alertFollowupError); len(extra) != 0 {
			t.Fatalf("%s: alerts %+v", when, extra)
		}
	}
	_, err := x.b.SyncNow()
	must(t, err)
	check("after the sync")
	_, err = x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "nie"})
	wantCode(t, err, CodeWriteLost)
	if slices.Contains(x.app.s.agentVaults(), f.shared) {
		t.Fatal("agents are served from a stopped vault")
	}
	x.app.Lock()
	f.net.hide = []logs.ID{f.shared}
	must(t, x.b.Unlock())
	check("after a restart without contents from the server")
}

// TestStoppedVaultObeysAccess (13 PO-4…PO-6, 15 TG-5): the org's policy and the end of a temporary grant take a stopped
// vault away like any other: the contradiction does not keep it readable.
func TestStoppedVaultObeysAccess(t *testing.T) {
	const hour = 3600
	for name, refuse := range map[string]func(f *family, org logs.ID){
		"policy": func(f *family, org logs.ID) {
			p := logs.DefaultPolicy()
			p.DeviceStorage = logs.StorageHardware
			_, err := f.bob.eng.SetPolicy(f.ctx, f.bob.d, org, p)
			must(f.t, err)
		},
		"grant": func(f *family, _ logs.ID) { f.clock.advance(hour * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFamily(t)
			org := f.bob.eng.State().Orgs[0].Org.Org
			share := sync.Share{Account: f.phone.acct(), Role: logs.RoleWrite}
			if name == "grant" {
				share.Until = uint64(f.clock.Now().Unix()) + hour
			}
			v := f.bob.vault(&org, "Team", share)
			x := f.desk()
			x.pair()
			readable := func() (n int) {
				for _, e := range x.app.s.entries {
					if e.vault == v {
						n++
					}
				}
				return n
			}
			f.contradictsIn(x, v, "Neu")
			_, err := x.b.SyncNow()
			must(t, err)
			if len(alertsOf(t, x, alertContradiction)) != 1 || readable() == 0 {
				t.Fatalf("setup: %d readable", readable())
			}
			refuse(f, org)
			x.app.Lock() // the time may have done that already
			must(t, x.b.Unlock())
			if n := readable(); n != 0 {
				t.Fatalf("%d items readable", n)
			}
			if _, listed := x.app.s.vault(v); listed || x.app.s.halted(v) || len(alertsOf(t, x, alertContradiction)) != 0 {
				t.Fatal("the vault is still shown")
			}
			if st := status(t, x); !slices.Contains(st.FailedVaults, v.String()) {
				t.Fatalf("status %+v", st)
			}
		})
	}
}

// TestContradictionUnreadable: contents that neither the server nor the offline copy holds are left out, not a crash.
func TestContradictionUnreadable(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	f.contradicts(x, "Neu")
	_, err := x.b.SyncNow()
	must(t, err)
	x.app.Lock()
	f.net.hide = []logs.ID{f.shared}
	must(t, x.app.syncStore().Save("offline", nil))
	must(t, x.b.Unlock())
	if n := len(f.sharedItems(x)); n != 0 {
		t.Fatalf("%d items", n)
	}
	as := alertsOf(t, x, alertContradiction)
	if len(as) != 1 || len(as[0].Entries) != 1 || len(as[0].Entries[0]) != 8 {
		t.Fatalf("alerts %+v", as)
	}
}

// shortens lets the log of the family vault name a change that the server withholds.
func (f *family) shortens() {
	f.t.Helper()
	f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Neu"})
	f.bob.forges(f.shared, logs.VaultSetRoleBody{Principal: f.phone.acct(), Role: logs.RoleRead, Head: f.bob.lastHead(f.shared)})
	f.net.fewVault, f.net.fewHeads = f.shared, 1
}

// TestStoppedUntilIndexed (04 HD-11): a sync that breaks off at any call keeps the old index. A vault that stopped is still a
// stopped one in it, so nothing is released.
func TestStoppedUntilIndexed(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	f.shortens()
	_, err := x.b.SyncNow()
	must(t, err)
	f.net.calls = 0
	_, err = x.b.SyncNow()
	must(t, err)
	s := x.app.s
	if !s.halted(f.shared) {
		t.Fatal("setup: the vault is in use")
	}
	kept := 0
	for n := f.net.calls; n > 0; n-- {
		f.net.calls, f.net.failAt = 0, n
		f.net.onGossip = func() error { return errInjected }
		_, _ = x.b.SyncNow()
		f.net.failAt, f.net.onGossip = 0, nil
		if _, listed := s.vault(f.shared); listed {
			kept++
			if !s.halted(f.shared) {
				t.Fatalf("call %d: a vault of the index is no longer stopped", n)
			}
		}
	}
	if kept == 0 {
		t.Fatal("no sync broke off")
	}
}

// TestStoppedVaultRecovers: the server withheld the changes that the log names and serves them again. The vault is used
// again only when its contents are there as well; until then it is left out, which is no crash either.
func TestStoppedVaultRecovers(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	f.shortens()
	_, err := x.b.SyncNow()
	must(t, err)
	as := alertsOf(t, x, alertContradiction)
	if len(as) != 1 || as[0].Detail != doubtShort {
		t.Fatalf("setup: alerts %+v", as)
	}
	x.app.Lock()
	f.net.hide = []logs.ID{f.shared}
	must(t, x.app.syncStore().Save("offline", nil))
	must(t, x.b.Unlock())
	f.net.fewHeads = 0
	_, err = x.b.SyncNow()
	must(t, err)
	s := x.app.s
	if _, listed := s.vault(f.shared); listed || s.halted(f.shared) || !slices.Contains(status(t, x).FailedVaults, f.shared.String()) {
		t.Fatal("a vault without its contents is used")
	}
	s.rebuild(s.vaults)
	f.net.hide = nil
	_, err = x.b.SyncNow()
	must(t, err)
	if s.halted(f.shared) || len(f.sharedItems(x)) != 2 {
		t.Fatalf("not recovered: %+v", f.sharedItems(x))
	}
}

// TestContradictionDetails: what the alert says about the items, and how a head and an item are named.
func TestContradictionDetails(t *testing.T) {
	for want, c := range map[string]sync.Contradiction{
		doubtShort: {Short: true, Known: true}, doubtUnknown: {}, doubtNone: {Known: true},
		doubtSome: {Known: true, Items: []logs.ID{{1}}},
	} {
		if got := doubt(c); got != want {
			t.Errorf("%+v: %s", c, got)
		}
	}
	if got := headLabel(logs.BindHead(logs.HeadRef{Seq: 7, Hash: logs.Hash{0xab}})); got != "7 (ab000000)" {
		t.Errorf("label %q", got)
	}
	if got := headLabel(logs.NoHead()); got != "" {
		t.Errorf("label %q", got)
	}
	k := key{item: logs.ID{0xcd}}
	s := &session{entries: map[key]*entry{k: {plain: &items.Plain{}}}}
	if got := s.titleOf(k); got != "cd000000" {
		t.Errorf("title %q", got)
	}
}

// TestContestedNames (05 RV-9): the alert names the accounts that kept a step from its end: by their contact name only if
// the user compared the safety number.
func TestContestedNames(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	s := x.app.s
	bob, unknown := f.bob.acct(), logs.NewID()
	race := fmt.Errorf("%w: %w", sync.ErrRotationPending, &sync.RaceError{Writers: []logs.ID{bob, unknown}, Err: sync.ErrConflict})
	name := func() string {
		t.Helper()
		as := alertsOf(t, x, alertContested)
		if len(as) != 1 || as[0].Severity != severityWarning || *as[0].Vault != "Familie" || as[0].Detail != "" {
			t.Fatalf("alerts %+v", as)
		}
		return as[0].Name
	}
	f.phone.record(devicelayer.TagContact, "Bob\u202e", devicelayer.LabelAccount, bob.String())
	_, err := x.b.SyncNow()
	must(t, err)
	s.alerts.settle = []settleFailure{{vault: f.shared, err: race}}
	if got := name(); got != uncompared(`Bob\u202e`, bob)+", "+uncompared("", unknown) {
		t.Fatalf("unverified: %q", got)
	}
	sn, err := s.eng.SafetyNumber(bob)
	must(t, err)
	must(t, s.eng.VerifyContact(f.ctx, bob, sn))
	if got := name(); got != `Bob\u202e, `+uncompared("", unknown) {
		t.Fatalf("verified: %q", got)
	}
	if got := s.personName(s.d.Log().Account()); got != s.rec.Handle || strings.Contains(got, " ") {
		t.Fatalf("own %q", got)
	}
}

// uncompared is how personName names an account whose safety number the user did not compare, known by name or not ("").
func uncompared(name string, id logs.ID) string {
	if name == "" {
		return shortID(id) + " (nicht verglichen)"
	}
	return name + " (nicht verglichen, " + shortID(id) + ")"
}
