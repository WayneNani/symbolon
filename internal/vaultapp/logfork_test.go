package vaultapp

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

func factsOf(fs []ForkFact) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, strings.TrimSpace(f.Kind+" "+f.Name+" "+f.Detail))
	}
	return out
}

// forkedVault: two apps of alice see that she removed bob from a vault. Then the server shows a backup, in which bob, still a
// member, added an item.
func forkedVault(t *testing.T) (w *world, x, y *desk, v string) {
	w, x, bob, id := accessWorld(t, 600)
	ph, v := w.phone, id.String()
	y = w.desk()
	y.pair()
	must(t, x.b.ShareVault(v, bob.acct().String(), "write", ""))
	backup := w.srv.Clone()
	must(t, second(x.b.UnshareVault(v, []string{bob.acct().String()})))
	must(t, second(y.b.SyncNow()))
	w.restore(backup, ph, bob)
	_, err := bob.eng.LoadVaultKeys(w.ctx, bob.d, id)
	must(t, err)
	bob.put(id, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "von Bob"})
	_, err = ph.eng.LoadVaultKeys(w.ctx, ph.d, id)
	must(t, err)
	_, err = ph.eng.SyncVault(w.ctx, id)
	must(t, err)
	ph.appends(id, logs.TypeAnchor, logs.AnchorBody{})
	x.reopen()
	y.reopen()
	return w, x, y, v
}

// TestResolveVaultFork (03 FR-6…FR-8, 05 §5.1): the vault stops and says why; an admin keeps the server's version, bob's removal is
// taken over; the other device follows after it showed the same.
func TestResolveVaultFork(t *testing.T) {
	_, x, y, v := forkedVault(t)
	a := alertsOf(t, x, alertLogFork)
	if len(a) != 1 || a[0].Severity != severityAlarm || a[0].Vault == nil {
		t.Fatalf("alerts %+v", a)
	}
	id := a[0].ID
	_, err := x.b.ResolveLogFork(id)
	wantCode(t, err, CodeNotFound) // nothing shown
	f, err := x.b.GetLogFork(id)
	must(t, err)
	if f.OwnHead == "" || f.ServedHead == "" || f.OwnHead == f.ServedHead || f.Threshold != 1 {
		t.Fatalf("heads %q %q, threshold %d", f.OwnHead, f.ServedHead, f.Threshold)
	}
	if f.Kind != "vault" || f.Name != *a[0].Vault || len(f.Own) == 0 || f.Own[0].Type != logs.TypeRevoke || f.Own[0].At == nil ||
		f.Own[0].Signers == "" || !strings.HasPrefix(f.Own[0].Subject, "Bob") || f.Served == nil || f.Served.Type != logs.TypeAnchor || f.Resolved || !f.Resolvable || f.Incomplete {
		t.Fatalf("fork %+v %+v", f, f.Served)
	}
	if lost, carried := factsOf(f.Lost), factsOf(f.Carried); len(lost) != 1 || !strings.HasPrefix(lost[0], "role Bob") ||
		!slices.Equal(lost, carried) || len(f.Readmitted) != 1 || !strings.HasPrefix(f.Readmitted[0].Account, "Bob") {
		t.Fatalf("lost %v, carried %v, readmitted %+v", lost, carried, f.Readmitted)
	}
	wantCode(t, x.b.AcceptLogFork(id), CodeIntegrity) // no admin resolved it
	_, err = x.b.GetLogFork(id)
	must(t, err)
	r, err := x.b.ResolveLogFork(id)
	must(t, err)
	if !r.Appended || len(alertsOf(t, x, alertLogFork)) != 0 {
		t.Fatalf("resolution %+v, alerts %+v", r, alertsOf(t, x, alertLogFork))
	}
	if got := rolesOf(x.access(v).Members); len(got) != 0 {
		t.Fatalf("members %v", got)
	}
	_, err = x.b.GetLogFork(id)
	wantCode(t, err, CodeNotFound)

	f, err = y.b.GetLogFork(id)
	must(t, err)
	if !f.Resolved || f.ResolvedBy == "" {
		t.Fatalf("fork %+v", f)
	}
	must(t, y.b.AcceptLogFork(id))
	if len(alertsOf(t, y, alertLogFork)) != 0 {
		t.Fatalf("alerts %+v", alertsOf(t, y, alertLogFork))
	}
	must(t, second(y.b.CreateItem(v, ItemDraft{Type: items.TypeNote, Title: "nachher"})))
}

// TestLogForkNotAdmin (03 FR-8): who is no admin sees the fork, but another one has to resolve it.
func TestLogForkNotAdmin(t *testing.T) {
	w, x, bob, id := accessWorld(t, 600)
	must(t, x.b.ShareVault(id.String(), bob.acct().String(), "admin", ""))
	backup := w.srv.Clone()
	st, err := bob.store.Load(sync.StateFile)
	must(t, err)
	must(t, second(bob.eng.LoadVaultKeys(w.ctx, bob.d, id)))
	bob.demotes(id, w.phone.acct())
	x.synced(t)
	must(t, bob.store.Save(sync.StateFile, st)) // bob's device went back to the backup, too
	w.restore(backup, bob)
	must(t, second(bob.eng.LoadVaultKeys(w.ctx, bob.d, id)))
	bob.appends(id, logs.TypeAnchor, logs.AnchorBody{})
	x.reopen()
	if f, err := x.b.GetLogFork(alertsOf(t, x, alertLogFork)[0].ID); err != nil || f.Resolvable {
		t.Fatalf("fork %+v %v", f, err)
	}
}

// TestLogForkChanged: only the fork that was shown is resolved.
func TestLogForkChanged(t *testing.T) {
	w, x, _, v := forkedVault(t)
	id := alertsOf(t, x, alertLogFork)[0].ID
	must(t, second(x.b.GetLogFork(id)))
	vault, _ := parseID(v)
	w.phone.appends(vault, logs.TypeAnchor, logs.AnchorBody{})
	_, err := x.b.ResolveLogFork(id)
	wantCode(t, err, CodeChanged)
	// A rotation of the account since the question makes an entry doubtful that was in order before.
	must(t, second(x.b.GetLogFork(id)))
	ph := w.phone
	must(t, second(ph.eng.SyncAccount(w.ctx)))
	out, err := ph.d.Rotate(logs.ReasonScheduled, ph.eng.VaultLog(ph.personal()))
	must(t, err)
	must(t, ph.eng.Publish(w.ctx, out))
	must(t, second(x.b.SyncNow()))
	_, err = x.b.ResolveLogFork(id)
	wantCode(t, err, CodeChanged)
	f, err := x.b.GetLogFork(id)
	must(t, err)
	if len(f.Forged) == 0 {
		t.Fatal("no warning about the replaced key")
	}
	must(t, second(x.b.ResolveLogFork(id)))
}

// TestConcerned: a change of access says whose it is.
func TestConcerned(t *testing.T) {
	_, x := paired(t)
	a, m := logs.NewID(), logs.NewID()
	account, key := logs.AccountRef{Account: a}, logs.KeyOf(crypto.GenerateAuthorityKeys().Bundle())
	for _, c := range []struct {
		kind logs.Kind
		typ  string
		body any
		want logs.ID
	}{
		{logs.KindVault, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &account}, Bundle: key}, a},
		{logs.KindVault, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Machine: &m}, Bundle: key}, m},
		{logs.KindVault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: a}, a},
		{logs.KindVault, logs.TypeRevoke, logs.RevokeBody{Principal: a}, a},
		{logs.KindOrg, logs.TypeSetRole, logs.OrgSetRoleBody{Member: a}, a},
		{logs.KindOrg, logs.TypeAddMember, logs.AddMemberBody{Member: account}, a},
		{logs.KindOrg, logs.TypeRemoveMember, logs.RemoveMemberBody{Member: a}, a},
	} {
		body, err := cbor.Marshal(c.body)
		must(t, err)
		en := &logs.Entry{EntryCore: logs.EntryCore{Type: c.typ, Body: body}}
		if got := x.app.s.concerned(c.kind, en); !strings.HasPrefix(got, shortID(c.want)) {
			t.Errorf("%s %s: %q", c.kind, c.typ, got)
		}
	}
	if got := x.app.s.concerned(logs.KindOrg, &logs.Entry{EntryCore: logs.EntryCore{Type: logs.TypeSetGroup}}); got != "" {
		t.Errorf("a group: %q", got)
	}
}

// TestResolveOrgFork (FR-7 for the logs of orgs): what this device's version restricted is shown and taken over; above threshold 1
// the resolution waits for another admin, and the device follows it then.
func TestResolveOrgFork(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	ph, ctx := w.phone, w.ctx
	id := x.app.s.eng.VaultLog(v).Owner().Org.Org
	org, group := id.String(), logs.NewID()
	ph.recordOrg("Familie", id)
	carol := w.account("carol", "c")
	inv, err := ph.eng.Invite(ctx, id)
	must(t, err)
	must(t, carol.eng.JoinOrg(ctx, inv))
	must(t, second(ph.eng.SyncOrg(ctx, id)))
	must(t, ph.eng.AddMember(ctx, ph.d, id, carol.acct()))
	must(t, second(ph.eng.SetOrgRole(ctx, ph.d, id, bob.acct(), logs.OrgAdmin)))
	must(t, ph.eng.SetGroup(ctx, ph.d, id, group, []logs.ID{carol.acct(), bob.acct()}, []logs.ID{carol.acct()}))
	x.synced(t)
	x.orgView(org)
	// restored: bob writes in the backup.
	restored := func(backup *memserver.Server) (string, LogForkView) {
		t.Helper()
		w.restore(backup, bob)
		must(t, second(bob.eng.SyncOrg(ctx, id)))
		must(t, bob.eng.AnchorOrg(ctx, bob.d, id))
		x.reopen()
		a := alertsOf(t, x, alertLogFork)
		if len(a) != 1 || a[0].Vault != nil || a[0].Name != "Familie" || a[0].ID != "fork:org:"+org {
			t.Fatalf("alerts %+v %+v", a, status(t, x))
		}
		s, orgLog := x.app.s, logs.LogID{Kind: logs.KindOrg, ID: id}
		for vault, want := range map[logs.ID]logs.LogID{v: orgLog, s.personal(): {Kind: logs.KindVault, ID: s.personal()}} {
			s.alerts.forks = nil
			s.noteFault(ctx, vault, errors.Join(sync.ErrFork, logs.ErrFork))
			if !slices.Equal(s.alerts.forks, []logs.LogID{want}) { // a vault follows its org, the personal one follows none
				t.Fatalf("vault %v: %v", vault, s.alerts.forks)
			}
		}
		s.alerts.forks = nil
		if _, err := x.b.GetOrgAdmin(org); err == nil || !slices.Equal(s.alerts.forks, []logs.LogID{orgLog}) {
			t.Fatalf("looking at the org does not find its fork: %v %v", err, s.alerts.forks)
		}
		w.net.idpCalls = nil
		f, err := x.b.GetLogFork(a[0].ID)
		must(t, err)
		if f.Kind != "org" || f.Name != "Familie" || !f.Resolvable {
			t.Fatalf("fork %+v", f)
		}
		return a[0].ID, f
	}

	backup := w.srv.Clone()
	must(t, second(x.b.PreviewOrgPolicy(org, map[string]string{"share_links": "forbid"})))
	must(t, second(x.b.ProposeOrgPolicy(org)))
	must(t, second(x.b.RemoveMember(org, carol.acct().String())))
	alert, f := restored(backup)
	if got := factsOf(f.Carried); len(got) != 2 || !strings.HasPrefix(got[0], "role ") || got[1] != "policy forbid share_links" {
		t.Fatalf("carried %q", got)
	}
	r, err := x.b.ResolveLogFork(alert)
	must(t, err)
	if !slices.Equal(w.net.idpCalls, []string{"clear"}) { // the server's mirror follows the policy (24 IP-15)
		t.Fatalf("mirror %v", w.net.idpCalls)
	}
	o := x.orgView(org)
	if !r.Appended || len(o.Members) != 2 || !strings.HasPrefix(setting(t, o.Policy.Settings, "share_links"), "forbid") ||
		len(alertsOf(t, x, alertLogFork)) != 0 {
		t.Fatalf("resolution %+v, members %+v, links %s", r, o.Members, setting(t, o.Policy.Settings, "share_links"))
	}

	w.restore(w.srv, ph)
	must(t, second(ph.eng.SyncOrg(ctx, id)))
	must(t, second(ph.eng.SetThreshold(ctx, ph.d, id, 2)))
	x.synced(t)
	backup = w.srv.Clone()
	st, err := bob.store.Load(sync.StateFile)
	must(t, err)
	must(t, ph.eng.SetGroup(ctx, ph.d, id, group, []logs.ID{ph.acct()}, nil))
	x.synced(t)
	x.orgView(org)
	must(t, second(x.b.PreviewOrgPolicy(org, map[string]string{"export": "false"})))
	must(t, second(x.b.ProposeOrgPolicy(org)))
	proposals, err := bob.eng.Proposals(ctx, id)
	must(t, err)
	must(t, second(bob.eng.Approve(ctx, bob.d, id, proposals[0].ID)))
	must(t, bob.store.Save(sync.StateFile, st)) // bob's device goes back to the backup, too
	x.synced(t)
	alert, f = restored(backup)
	if got := factsOf(f.Carried); len(got) != 3 || !strings.HasPrefix(got[0], "group ") || !strings.HasPrefix(got[1], "manager ") ||
		got[2] != "policy false export" || len(f.Lost) != 2 || f.Lost[0].Kind != "group" || f.Lost[1].Kind != "policy" || f.Threshold != 2 {
		t.Fatalf("carried %q, lost %+v", got, f.Lost)
	}
	r, err = x.b.ResolveLogFork(alert)
	must(t, err)
	if r != (ApprovalResult{Approvals: 1, Threshold: 2}) || len(w.net.idpCalls) != 0 || len(alertsOf(t, x, alertLogFork)) != 1 {
		t.Fatalf("resolution %+v", r)
	}
}

// TestForkFacts: every kind of difference is shown, in the view of what is lost and in that of what a resolution takes over.
func TestForkFacts(t *testing.T) {
	_, x := paired(t)
	s, id, g := x.app.s, make([]logs.ID, 6), logs.NewID()
	for i := range id {
		id[i] = logs.NewID()
	}
	name := func(i int) string { return s.personName(id[i]) }
	groups := []ForkFact{{"group", name(3), shortID(g)}, {"manager", name(4), shortID(g)}}
	lost := s.dropped(sync.LogFork{Reduced: id[:1], Ended: id[1:2], OnlyOwn: id[2:3], Threshold: 3, Policy: []string{"share_links"},
		Groups:      []logs.GroupReduction{{Group: g, Members: id[3:4], Managers: id[4:5]}},
		Underquorum: []*logs.Entry{{EntryCore: logs.EntryCore{Type: logs.TypeSetRole, Signers: []logs.Signer{{Account: id[5]}}}}}})
	if want := append(append([]ForkFact{{"role", name(0), ""}, {"emergency", name(1), ""}, {"only-own", name(2), ""}}, groups...),
		ForkFact{"threshold", "", "3"}, ForkFact{"policy", "", "share_links"}, ForkFact{"underquorum", name(5), logs.TypeSetRole}); !slices.Equal(lost, want) {
		t.Errorf("lost %q, want %q", lost, want)
	}
	same := logs.PolicyValue{Set: true, Text: "allow"}
	carried := s.carried(logs.CarryOver{Roles: []logs.Carried{{Account: id[0], Role: "read"}}, Ended: id[1:2], Threshold: 3,
		Groups:   []logs.SetGroupBody{{Group: g, Members: id[3:4], Managers: id[4:5]}},
		Settings: []logs.PolicySetting{{Key: "exports", Old: same, New: same}, {Key: "share_links", Old: same, New: logs.PolicyValue{Set: true, Text: "forbid"}}}})
	if want := append(append([]ForkFact{{"role", name(0), "read"}, {"emergency", name(1), ""}}, groups...),
		ForkFact{"threshold", "", "3"}, ForkFact{"policy", "forbid", "share_links"}); !slices.Equal(carried, want) {
		t.Errorf("carried %q, want %q", carried, want)
	}
	for _, got := range [][]ForkFact{s.dropped(sync.LogFork{}), s.carried(logs.CarryOver{})} {
		if got == nil || len(got) != 0 {
			t.Errorf("nothing differs: %q", got)
		}
	}
}

// TestNoteFault: the notification names the log that forks. What is no fault of the server is none.
func TestNoteFault(t *testing.T) {
	w, x, _, v := accessWorld(t, 600)
	s, org := x.app.s, x.app.s.eng.VaultLog(v).Owner().Org.Org
	w.phone.recordOrg("Familie", org)
	x.synced(t)
	fork, vault := errors.Join(sync.ErrFork, logs.ErrFork), logs.LogID{Kind: logs.KindVault, ID: v}
	note := func(id logs.ID, err error, behind bool, want ...logs.LogID) {
		t.Helper()
		s.noteFault(w.ctx, id, err)
		if s.alerts.behind != behind || !slices.Equal(s.alerts.forks, want) {
			t.Errorf("%s %v: behind %v, forks %v", shortID(id), err, s.alerts.behind, s.alerts.forks)
		}
		s.alerts.behind, s.alerts.forks = false, nil
	}
	note(v, nil, false)
	note(v, errInjected, false)
	note(v, sync.ErrRollback, true)
	note(v, sync.ErrMissing, true)
	note(v, fork, false, vault) // this device cannot compare it, but it is one
	note(org, fork, false, logs.LogID{Kind: logs.KindOrg, ID: org})
	note(s.personal(), fork, false, logs.LogID{Kind: logs.KindVault, ID: s.personal()})
	note(logs.NewID(), fork, true)
	s.alerts.forks = []logs.LogID{vault}
	note(v, fork, false, vault) // once
	s.local = sync.ErrFork
	note(v, fork, false)
	s.local = nil
	s.alerts.forks = []logs.LogID{vault, {Kind: logs.KindOrg, ID: org}}
	for _, l := range s.alerts.forks {
		if got, err := s.forkedLog(forkID(l)); err != nil || got != l {
			t.Errorf("%v: %v %v", l, got, err)
		}
	}
	s.alerts.forks = nil

	for name, c := range map[string]struct {
		id   logs.LogID
		want string
	}{
		"account":         {logs.LogID{Kind: logs.KindAccount, ID: s.d.Log().Account()}, ""},
		"personal vault":  {logs.LogID{Kind: logs.KindVault, ID: s.personal()}, "Persönlich"},
		"vault":           {vault, *s.anchorName(v)},
		"org":             {logs.LogID{Kind: logs.KindOrg, ID: org}, "Familie"},
		"unknown org":     {logs.LogID{Kind: logs.KindOrg, ID: v}, shortID(v)},
		"vault not known": {logs.LogID{Kind: logs.KindVault, ID: org}, shortID(org)},
	} {
		if got := s.logName(c.id); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	s.vaults = nil // before the first sync
	if got := s.logName(logs.LogID{Kind: logs.KindVault, ID: s.personal()}); got != "Persönlich" {
		t.Errorf("the personal vault before a sync: %q", got)
	}
}

// TestSettleLogFork: what the engine answers means for the view.
func TestSettleLogFork(t *testing.T) {
	w, x, _, _ := forkedVault(t)
	id := alertsOf(t, x, alertLogFork)[0].ID
	must(t, second(x.b.GetLogFork(id)))
	for _, c := range []struct{ err, want error }{{nil, nil}, {errInjected, errInjected}, {sync.ErrDeclined, CodeChanged},
		{sync.ErrConflict, CodeChanged}, {sync.ErrInvalid, CodeNotFound}} {
		if got := x.app.s.settleLogFork(id, func(sync.LogFork) error { return c.err }); !errors.Is(got, c.want) {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
	wantCode(t, x.b.AcceptLogFork("fork:vault:zz"), CodeNotFound)
	wantCode(t, second(x.b.GetLogFork("fork:vault:zz")), CodeNotFound)
	w.net.down = client.ErrUnavailable
	wantCode(t, second(x.b.GetLogFork(id)), CodeUnavailable)
	w.net.down = nil
	wantCode(t, second(x.b.ResolveLogFork(id)), CodeNotFound) // the last comparison showed nothing
	unconfirm(t, x)
	if f, err := x.b.GetLogFork(id); err != nil || f.Resolvable {
		t.Fatalf("a device that only reads: %+v %v", f, err)
	}
}
