package vaultapp

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func (x *desk) synced(t *testing.T) {
	t.Helper()
	_, err := x.b.SyncNow()
	must(t, err)
}

func (w *world) in(d time.Duration) string { return iso(w.clock.Now().Add(d)) }

// TestShareForATime (15 TG-1, TG-6): the grant has the chosen end, and the sync after it takes the access back.
func TestShareForATime(t *testing.T) {
	tm := newTeam(t)
	w, x, bob := tm.w, tm.x, tm.bob.acct()
	v, err := x.b.CreateVault("Haus", "shared", "")
	must(t, err)
	for _, end := range []string{"morgen", w.in(0), w.in(-time.Hour), w.in(logs.MaxGrantLifetime*time.Second + time.Second)} {
		wantCode(t, x.b.ShareVault(v, bob.String(), "read", end), CodeInvalid)
	}
	if x.b.ShareVault(v, bob.String(), "admin", w.in(time.Hour)) == nil {
		t.Fatal("an admin for a time (TG-2)")
	}
	must(t, x.b.ShareVault(v, bob.String(), "read", w.in(logs.MaxGrantLifetime*time.Second)))
	must(t, second(x.b.UnshareVault(v, []string{bob.String()})))
	end := w.in(time.Second)
	must(t, x.b.ShareVault(v, bob.String(), "read", end))
	if m := x.access(v).Members; len(m) != 1 || deref(m[0].Until) != end {
		t.Fatalf("members %+v", m)
	}
	w.clock.advance(2 * time.Second)
	x.synced(t)
	if m := x.access(v).Members; len(m) != 0 {
		t.Fatalf("expired, but still in: %+v", m)
	}
}

func second[T any](_ T, err error) error { return err }

// TestAnswerAccessRequest (15 AR-4, AR-5): the notification carries what GrantRequest needs; only what it showed is granted.
func TestAnswerAccessRequest(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	mine, err := x.b.CreateVault("Eigenes", "shared", "")
	must(t, err)
	if x.access(mine).OfOrg {
		t.Fatal("the account's own vault belongs to an org")
	}
	a := x.access(v.String())
	if !a.OfOrg || len(a.Responders) != 1 || a.Responders[0].Name != "Bob" || a.Responders[0].Role != "read" ||
		a.Responders[0].Wait != 600 || a.Responders[0].Duration != 900 {
		t.Fatalf("access %+v", a)
	}
	ask := func(until uint64) *AccessRequest {
		_, err := bob.eng.RequestAccess(w.ctx, bob.d, w.srv.Session(bob.acct()), access.Params{Vault: v,
			Mode: access.ModeRequest, Role: logs.RoleWrite, Until: until, Reason: "Umzug"})
		must(t, err)
		x.synced(t)
		got := alertsOf(t, x, alertAccessRequest)
		if len(got) != 1 || got[0].Request == nil {
			t.Fatalf("alerts %+v", got)
		}
		return got[0].Request
	}
	r := ask(w.now() + 3600)
	if r.VaultID != v.String() || r.AccountID != bob.acct().String() || r.Role != "write" || deref(r.Until) != w.in(time.Hour) {
		t.Fatalf("request %+v", r)
	}
	for _, other := range []string{"00", strings.Repeat("f", 64)} {
		wantCode(t, x.b.GrantRequest(r.VaultID, r.RequestID, other, r.Role, ""), CodeChanged)
		wantCode(t, x.b.GrantRequest(r.VaultID, other[:min(32, len(other))], r.Hash, r.Role, ""), CodeChanged)
	}
	wantCode(t, x.b.GrantRequest(mine, r.RequestID, r.Hash, r.Role, ""), CodeChanged)
	wantCode(t, x.b.GrantRequest(x.app.s.personal().String(), r.RequestID, r.Hash, r.Role, ""), CodeNotFound)
	wantCode(t, x.b.GrantRequest(r.VaultID, r.RequestID, r.Hash, "owner", ""), CodeInvalid)
	wantCode(t, x.b.GrantRequest(r.VaultID, r.RequestID, r.Hash, r.Role, "bald"), CodeInvalid)
	w.net.appends, w.net.appendFailAt = 0, 1
	if x.b.GrantRequest(r.VaultID, r.RequestID, r.Hash, "read", "") == nil {
		t.Fatal("the server refused it")
	}
	w.net.appendFailAt = 0
	must(t, x.b.GrantRequest(r.VaultID, r.RequestID, r.Hash, "read", w.in(time.Minute))) // less than asked for
	if m := x.access(v.String()).Members; len(m) != 1 || m[0].Role != "read" || deref(m[0].Until) != w.in(time.Minute) {
		t.Fatalf("members %+v", m)
	}
	if got := alertsOf(t, x, alertAccessRequest); len(got) != 0 {
		t.Fatalf("answered, but still there: %+v", got)
	}

	// Another admin gives the access in the meantime.
	must(t, second(x.b.UnshareVault(v.String(), []string{bob.acct().String()})))
	r = ask(0)
	if r.Until != nil {
		t.Fatalf("no end was asked for: %+v", r)
	}
	_, err = w.phone.eng.SyncVault(w.ctx, v)
	must(t, err)
	must(t, w.phone.eng.Grant(w.ctx, w.phone.d, v, []sync.Share{{Account: bob.acct(), Role: logs.RoleRead}}))
	wantCode(t, x.b.GrantRequest(r.VaultID, r.RequestID, r.Hash, r.Role, ""), CodeChanged)
	must(t, second(x.b.UnshareVault(v.String(), []string{bob.acct().String()})))

	// Denied.
	x.synced(t)
	r = alertsOf(t, x, alertAccessRequest)[0].Request
	wantCode(t, x.b.DenyRequest("zz", r.RequestID), CodeNotFound)
	wantCode(t, x.b.DenyRequest(x.personalID(), r.RequestID), CodeNotFound)
	wantCode(t, x.b.DenyRequest(r.VaultID, "zz"), CodeNotFound)
	must(t, x.b.DenyRequest(r.VaultID, r.RequestID))
	if got := alertsOf(t, x, alertAccessRequest); len(got) != 0 {
		t.Fatalf("denied, but still there: %+v", got)
	}
}

// TestBreakGlassByApp (15 BG-1, BG-2, BG-7, BG-8): an admin names a responder, lets one in at once and objects, before and
// after the access.
func TestBreakGlassByApp(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	id, vault := bob.acct().String(), v.String()
	must(t, second(x.b.EndBreakGlass(vault, id)))
	wantCode(t, second(x.b.EndBreakGlass(vault, id)), CodeNotFound)
	wantCode(t, second(x.b.EndBreakGlass(vault, "zz")), CodeNotFound)
	wantCode(t, second(x.b.EndBreakGlass("zz", id)), CodeNotFound)
	if r := x.access(vault).Responders; r == nil || len(r) != 0 {
		t.Fatalf("responders %+v", r)
	}
	wantCode(t, x.b.SetUpBreakGlass(vault, id, "owner", 60, 900), CodeInvalid)
	wantCode(t, x.b.SetUpBreakGlass("zz", id, "read", 60, 900), CodeNotFound)
	wantCode(t, x.b.SetUpBreakGlass(vault, id, "read", 60, 899), CodeInvalid) // BG-1: 15 minutes at least
	wantCode(t, x.b.SetUpBreakGlass(vault, logs.NewID().String(), "read", 60, 900), CodeInvalid)
	must(t, x.b.SetUpBreakGlass(vault, id, "read", 60, 900))
	// Who moves an item there reads who can let themselves in (04 MV-8).
	item, err := x.b.CreateItem(x.personalID(), ItemDraft{Type: "note", Title: "Zugang"})
	must(t, err)
	emergency := func(want ...string) {
		t.Helper()
		p, err := x.b.PlanTransfer([]string{item}, true)
		must(t, err)
		i := slices.IndexFunc(p.Targets, func(to TransferTarget) bool { return to.VaultID == vault })
		if got := p.Targets[i].Emergency; got == nil || !slices.Equal(got, want) {
			t.Fatalf("in an emergency %q, want %q", got, want)
		}
	}
	emergency(x.app.s.personName(bob.acct()))

	bob.request(t, v, access.ModeBreakGlass, "Ausfall")
	x.synced(t)
	r := alertsOf(t, x, alertBreakGlass)[0].Request
	if r == nil || r.Role != "read" || deref(r.Until) != w.in(900*time.Second) {
		t.Fatalf("what the setup gives: %+v", r)
	}
	must(t, x.b.GrantRequest(vault, r.RequestID, r.Hash, r.Role, deref(r.Until)))
	if m := x.access(vault).Members; len(m) != 1 || m[0].Role != "read" || m[0].Until == nil {
		t.Fatalf("members %+v", m)
	}
	emergency() // he reads it now
	_, err = x.b.CreateItem(vault, ItemDraft{Type: "note", Title: "Zugang"})
	must(t, err)
	// Too late for the request, in time for the access: what it could read stays known.
	if read, err := x.b.EndBreakGlass(vault, id); err != nil || len(read) != 1 {
		t.Fatalf("read %+v %v", read, err)
	}
	if a := x.access(vault); len(a.Members) != 0 || len(a.Responders) != 0 {
		t.Fatalf("access %+v", a)
	}

	// Who gets a lasting access is no responder any more (BG-2) and keeps the access.
	must(t, x.b.SetUpBreakGlass(vault, id, "write", 0, 900))
	wantCode(t, x.b.SetUpBreakGlass(vault, id, "read", 0, 900), CodeInvalid) // twice
	must(t, x.b.ShareVault(vault, id, "read", ""))
	wantCode(t, second(x.b.EndBreakGlass(vault, id)), CodeNotFound)
	if a := x.access(vault); len(a.Members) != 1 || len(a.Responders) != 0 {
		t.Fatalf("access %+v", a)
	}
}

// TestBreakGlassOthers (15 BG-2): an objection answers the emergency requests of this responder for this vault, and no other
// request; a view that is out of date is brought up to date, a mistake is not a reason to ask the server.
func TestBreakGlassOthers(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	org := w.phone.eng.VaultLog(v).Owner().Org.Org
	v2, err := w.phone.eng.CreateVault(w.ctx, w.phone.d, logs.VaultShared, &org)
	must(t, err)
	carol := w.account("carol", "c")
	inv, err := w.phone.eng.Invite(w.ctx, org)
	must(t, err)
	must(t, carol.eng.JoinOrg(w.ctx, inv))
	must(t, second(w.phone.eng.SyncOrg(w.ctx, org)))
	must(t, w.phone.eng.AddMember(w.ctx, w.phone.d, org, carol.acct()))
	must(t, w.phone.eng.SetupBreakGlass(w.ctx, w.phone.d, v2, bob.acct(), logs.RoleRead, 600, 900))
	must(t, w.phone.eng.SetupBreakGlass(w.ctx, w.phone.d, v, carol.acct(), logs.RoleRead, 600, 900))
	bob.request(t, v, access.ModeRequest, "Umzug")
	bob.request(t, v, access.ModeBreakGlass, "Ausfall")
	bob.request(t, v2, access.ModeBreakGlass, "Ausfall 2")
	carol.request(t, v, access.ModeBreakGlass, "Ausfall 3")
	x.synced(t)
	if r := x.access(v.String()).Responders; len(r) != 2 || byName(r[0].VaultPerson, r[1].VaultPerson) >= 0 {
		t.Fatalf("not in order: %+v", r)
	}
	must(t, second(x.b.EndBreakGlass(v.String(), bob.acct().String())))
	var left []string
	for _, a := range slices.Concat(alertsOf(t, x, alertAccessRequest), alertsOf(t, x, alertBreakGlass)) {
		left = append(left, a.Detail)
		if a.Request.Unmatched {
			t.Fatalf("the answered request is still there: %+v", a)
		}
	}
	slices.Sort(left)
	if !slices.Equal(left, []string{"Ausfall 2", "Ausfall 3", "Umzug"}) {
		t.Fatalf("left %q", left)
	}

	calls := w.net.calls
	wantCode(t, x.b.SetUpBreakGlass(v.String(), bob.acct().String(), "owner", 60, 900), CodeInvalid)
	wantCode(t, x.b.RequestAccess("Technik", "read", "", "", false), CodeInvalid)
	s, id := x.app.s, logs.NewID().String()
	wantCode(t, s.denyRequest(w.ctx, x.personalID(), id), CodeNotFound)
	_, err = s.endBreakGlass(w.ctx, x.personalID(), carol.acct().String())
	wantCode(t, err, CodeNotFound)
	_, err = s.vaultRelease(w.ctx, waitsID(v))
	wantCode(t, err, CodeNotFound)
	if w.net.calls != calls {
		t.Fatal("a mistake asked the server")
	}
	r := alertsOf(t, x, alertAccessRequest)[0].Request
	for _, other := range [][3]string{{v2.String(), r.RequestID, r.Hash}, {v.String(), id, r.Hash}, {v.String(), r.RequestID, "00"}} {
		vault, _ := parseID(other[0])
		if _, ok := s.shownRequest(vault, other[1], other[2]); ok {
			t.Errorf("%v was not shown", other)
		}
	}
	for _, f := range []func() error{
		func() error { return x.b.GrantRequest(v.String(), bob.acct().String(), "00", "read", "") },
		func() error { return x.b.DenyRequest("zz", "zz") },
	} {
		calls = w.net.calls
		if f() == nil || w.net.calls == calls {
			t.Fatal("the view stays old")
		}
	}
	w.net.down = errInjected
	for name, err := range map[string]error{
		"end":    second(x.b.EndBreakGlass(v.String(), carol.acct().String())),
		"ask":    x.b.RequestAccess(v.String(), "read", "", "", false),
		"set up": x.b.SetUpBreakGlass(v.String(), bob.acct().String(), "read", 60, 900),
	} {
		if err == nil || codeOf(err) == CodeNotFound {
			t.Errorf("%s without the server: %v", name, err)
		}
	}
}

// TestBreakGlassUnmatched (15 BG-3): a request that fits no setup is shown to the admins, or the requester would wait for
// nothing; an objection takes the requests it answers with it, also when another admin objected before.
func TestBreakGlassUnmatched(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	id, vault := bob.acct().String(), v.String()
	other := map[logs.Role]logs.Role{logs.RoleRead: logs.RoleWrite, logs.RoleWrite: logs.RoleRead}
	set := logs.Role(x.access(vault).Responders[0].Role)
	_, err := bob.eng.RequestAccess(w.ctx, bob.d, w.srv.Session(bob.acct()), access.Params{Vault: v, Mode: access.ModeBreakGlass,
		Role: other[set], Reason: "Ausfall"})
	must(t, err)
	x.synced(t)
	a := alertsOf(t, x, alertBreakGlass)
	if len(a) != 1 || a[0].Until != nil || !a[0].Request.Unmatched || a[0].Request.Until != nil || a[0].Request.Role != string(other[set]) {
		t.Fatalf("alerts %+v", a)
	}
	r := a[0].Request
	wantCode(t, x.b.GrantRequest(vault, r.RequestID, r.Hash, r.Role, w.in(time.Hour)), CodeChanged)
	must(t, x.b.DenyRequest(vault, r.RequestID))

	bob.request(t, v, access.ModeBreakGlass, "Ausfall")
	x.synced(t)
	r = alertsOf(t, x, alertBreakGlass)[0].Request
	if r.Unmatched {
		t.Fatalf("request %+v", r)
	}
	_, err = w.phone.eng.SyncVault(w.ctx, v)
	must(t, err)
	must(t, w.phone.eng.EndBreakGlass(w.ctx, w.phone.d, v, bob.acct()))
	wantCode(t, second(x.b.EndBreakGlass(vault, id)), CodeNotFound)
	if a := alertsOf(t, x, alertBreakGlass); len(a) != 0 {
		t.Fatalf("answered, but still there: %+v", a)
	}
}

// TestRequestAccess (15 AR-2, AR-6, BG-3): the own account asks for a vault that it knows only by its id.
func TestRequestAccess(t *testing.T) {
	tm := newTeam(t)
	w, x := tm.w, tm.x
	carol := w.account("frank", "f")
	ref, err := carol.eng.CreateOrg(w.ctx, carol.d)
	must(t, err)
	v, err := carol.eng.CreateVault(w.ctx, carol.d, logs.VaultShared, &ref.Org)
	must(t, err)
	inv, err := carol.eng.Invite(w.ctx, ref.Org)
	must(t, err)
	must(t, x.app.s.eng.JoinOrg(w.ctx, inv))
	_, err = carol.eng.SyncOrg(w.ctx, ref.Org)
	must(t, err)
	must(t, carol.eng.AddMember(w.ctx, carol.d, ref.Org, w.phone.acct()))

	if own, err := x.b.GetOwnAccessRequests(); err != nil || own == nil || len(own) != 0 {
		t.Fatalf("own %+v %v", own, err)
	}
	wantCode(t, x.b.RequestAccess("Technik", "read", "", "", false), CodeInvalid)
	wantCode(t, x.b.RequestAccess(v.String(), "admin", "", "", false), CodeInvalid)
	wantCode(t, x.b.RequestAccess(v.String(), "read", "bald", "", false), CodeInvalid)
	wantCode(t, x.b.RequestAccess(v.String(), "read", w.in(time.Hour), "", true), CodeInvalid) // the setup says how long
	must(t, x.b.RequestAccess(v.String(), "write", w.in(time.Hour), "Um\u202ezug", false))
	must(t, x.b.RequestAccess(v.String(), "read", "", "Ausfall", true))
	must(t, w.srv.Session(w.phone.acct()).PutAccessRequest(w.ctx, v, logs.NewID(), []byte{0xff}, w.now()+60)) // left out
	own, err := x.b.GetOwnAccessRequests()
	must(t, err)
	slices.SortFunc(own, func(a, b OwnAccessRequest) int { return len(b.Reason) - len(a.Reason) })
	if len(own) != 2 || own[0].VaultID != v.String() || own[0].Emergency || own[0].Role != "write" || own[0].At == nil ||
		deref(own[0].Until) != w.in(time.Hour) || own[0].Reason != "Um\\u202ezug" || !own[1].Emergency || own[1].Until != nil {
		t.Fatalf("own %+v", own)
	}
	views, err := carol.eng.AccessRequests(w.ctx, w.srv.Session(carol.acct()), v)
	must(t, err)
	if len(views) != 3 || views[0].Err != nil || views[0].Request.Requester.Account != w.phone.acct() || views[2].Err == nil {
		t.Fatalf("what the admin sees: %d requests", len(views))
	}
	w.net.down = errInjected
	if _, err := x.b.GetOwnAccessRequests(); err == nil {
		t.Fatal("no answer of the server")
	}
}

// waitingVault is a vault of the app's account that stands still: bob, once an admin of it, gave the role up after a change to
// its items and then replaced his identity. With reads another admin left the app's account only the
// right to read before.
func waitingVault(t *testing.T, reads bool) (*team, logs.ID) {
	t.Helper()
	tm := newTeam(t)
	w, x, bob := tm.w, tm.x, tm.bob
	org := "" // the account that owns a vault stays its admin
	if reads {
		org = tm.org.String()
	}
	id, err := x.b.CreateVault("Haus", "shared", org)
	must(t, err)
	must(t, x.b.ShareVault(id, bob.acct().String(), "admin", ""))
	v, _ := parseID(id)
	_, err = bob.eng.LoadVaultKeys(w.ctx, bob.d, v)
	must(t, err)
	_, err = bob.eng.SyncVault(w.ctx, v)
	must(t, err)
	bob.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "von Bob"})
	if reads {
		must(t, second(w.phone.eng.LoadVaultKeys(w.ctx, w.phone.d, v)))
		must(t, w.phone.eng.Grant(w.ctx, w.phone.d, v, []sync.Share{{Account: tm.carol.acct(), Role: logs.RoleAdmin}}))
		must(t, second(tm.carol.eng.LoadVaultKeys(w.ctx, tm.carol.d, v)))
		tm.carol.demotes(v, w.phone.acct())
	}
	bob.demotes(v, bob.acct())
	bob.rotates(t)
	x.synced(t)
	return tm, v
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// TestReleaseVault (03 AN-4, 05 RV-2b, OI-297): the notification shows what the release accepts, and the release accepts
// nothing else.
func TestReleaseVault(t *testing.T) {
	tm, v := waitingVault(t, false)
	x := tm.x
	got := alertsOf(t, x, alertVaultWaits)
	if len(got) != 1 || deref(got[0].Vault) != "Haus" || got[0].Decision != nil || got[0].ID != "waits:"+v.String() {
		t.Fatalf("alerts %+v", got)
	}
	unknown := logs.NewID()
	if a := x.app.s.waitsAlert(unknown); deref(a.Vault) != shortID(unknown) {
		t.Fatalf("a vault that was never synced: %+v", a)
	}
	id := got[0].ID
	wantCode(t, x.b.ReleaseVault(id), CodeNotFound) // nothing was shown
	wantCode(t, x.b.ReleaseVault("waits:zz"), CodeNotFound)
	wantCode(t, second(x.b.GetVaultRelease("waits:zz")), CodeNotFound)
	r, err := x.b.GetVaultRelease(id)
	must(t, err)
	if !r.Allowed || len(r.Accounts) != 1 || r.Accounts[0] != "Bob" || len(r.Entries) != 1 || r.Entries[0].Type != logs.TypeSetRole ||
		r.Entries[0].Account != "Bob" || len(r.Changes) != 1 || r.Changes[0].Account != "Bob" || r.New != 1 {
		t.Fatalf("release %+v", r)
	}
	must(t, x.b.ReleaseVault(id))
	if got := alertsOf(t, x, alertVaultWaits); len(got) != 0 {
		t.Fatalf("released, but still there: %+v", got)
	}
	if list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: v.String()}}); err != nil || len(list) != 1 || list[0].Title != "von Bob" {
		t.Fatalf("items %+v %v", list, err)
	}
}

// TestReleaseVaultReader: who is no admin sees what the vault waits for, but does not release it.
func TestReleaseVaultReader(t *testing.T) {
	tm, _ := waitingVault(t, true)
	id := alertsOf(t, tm.x, alertVaultWaits)[0].ID
	if r, err := tm.x.b.GetVaultRelease(id); err != nil || r.Allowed || len(r.Entries) == 0 {
		t.Fatalf("release %+v %v", r, err)
	}
	if tm.x.b.ReleaseVault(id) == nil {
		t.Fatal("released without the right to")
	}
}

// TestReleaseVaultChanged: the server adds something after the list was shown.
func TestReleaseVaultChanged(t *testing.T) {
	tm, v := waitingVault(t, false)
	x := tm.x
	id := alertsOf(t, x, alertVaultWaits)[0].ID
	r, err := x.b.GetVaultRelease(id)
	must(t, err)
	shown := x.app.s.vaultReleases[v]
	shown.Mark.Log.Seq++
	x.app.s.vaultReleases[v] = shown
	wantCode(t, x.b.ReleaseVault(id), CodeChanged)
	wantCode(t, x.b.ReleaseVault(id), CodeNotFound) // it has to be shown again
	again, err := x.b.GetVaultRelease(id)
	must(t, err)
	if len(again.Changes) != len(r.Changes) {
		t.Fatalf("shown again %+v", again)
	}
	tm.w.net.appends, tm.w.net.appendFailAt = 0, 1
	if err := x.b.ReleaseVault(id); err == nil || codeOf(err) == CodeNotFound {
		t.Fatalf("the server refused it: %v", err)
	}
	tm.w.net.appendFailAt = 0
	settle := x.app.s.alerts.settle
	other := slices.Clone(settle)
	other[0].err = errInjected
	x.app.s.alerts.settle = other
	wantCode(t, second(x.app.s.waitingVault(id)), CodeNotFound) // it stands still for another reason
	x.app.s.alerts.settle = settle
	unconfirm(t, x)
	if r, err := x.b.GetVaultRelease(id); err != nil || r.Allowed {
		t.Fatalf("a device that only reads: %+v %v", r, err)
	}
	if x.b.ReleaseVault(id) == nil {
		t.Fatal("released by a device that only reads")
	}
	tm.w.net.down = errInjected
	if _, err := x.b.GetVaultRelease(id); err == nil {
		t.Fatal("shown without the server")
	}
}
