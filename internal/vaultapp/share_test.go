package vaultapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// access returns the access view of a vault.
func (x *desk) access(vault string) VaultAccess {
	x.w.t.Helper()
	a, err := x.b.GetVaultAccess(vault)
	must(x.w.t, err)
	for _, g := range a.Groups {
		if !slices.IsSortedFunc(g.People, byName) {
			x.w.t.Fatalf("group %+v", g)
		}
	}
	if !slices.IsSortedFunc(a.Candidates, byName) {
		x.w.t.Fatalf("candidates %+v", a.Candidates)
	}
	return a
}

func personsOf(ps []VaultPerson) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Name+" "+p.Pin)
	}
	return out
}

func rolesOf(ms []VaultMember) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Name+" "+m.Role)
	}
	return out
}

// section returns where the overview lists a vault, "" if it does not.
func (x *desk) section(vault string) string {
	x.w.t.Helper()
	ov, err := x.b.GetOverview()
	must(x.w.t, err)
	for _, v := range ov.Vaults {
		if v.ID == vault {
			return v.Section + " " + v.Name
		}
	}
	return ""
}

// TestCreateAndShareVault (05 §8, §9): from the new vault to the list of what a removed contact could read.
func TestCreateAndShareVault(t *testing.T) {
	tm := newTeam(t)
	w, x, b := tm.w, tm.x, tm.x.b
	v, err := b.CreateVault("Unser Haus", "shared", "")
	must(t, err)
	alone, err := b.CreateItem(v, ItemDraft{Type: items.TypeNote, Title: "allein"})
	must(t, err)
	if list, err := b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "allein"}); err != nil || slices.Contains(list[0].Badges, "shared") {
		t.Fatalf("an item of a vault of one account: %+v %v", list, err)
	}
	if d := x.detail(alone); d.Sharing.Kind == "vault" {
		t.Fatalf("a vault of one account is shared: %+v", d.Sharing)
	}
	if got := x.section(v); got != "family Unser Haus" {
		t.Fatalf("section %q", got)
	}
	a := x.access(v)
	if a.Name != "Unser Haus" || a.Owner != "" || !a.Manage || a.Role != "admin" || len(a.Members) != 0 {
		t.Fatalf("access %+v", a)
	}
	bob := tm.bob.acct().String()
	if got := personsOf(a.Candidates); !slices.Contains(got, "Bob verified") {
		t.Fatalf("candidates %v", got)
	}

	must(t, b.ShareVault(v, bob, "write", ""))
	a = x.access(v)
	if got := rolesOf(a.Members); !slices.Equal(got, []string{"Bob write"}) || a.Members[0].Until != nil {
		t.Fatalf("members %v", got)
	}
	if got := personsOf(a.Candidates); slices.Contains(got, "Bob verified") {
		t.Fatalf("a member is a candidate: %v", got)
	}
	wantCode(t, b.ShareVault(v, bob, "read", ""), CodeChanged)

	// Carol got the vault from another admin since the last sync.
	carol := w.net.handles["carol"]
	id, _ := parseID(v)
	_, err = w.phone.eng.LoadVaultKeys(w.ctx, w.phone.d, id)
	must(t, err)
	_, err = w.phone.eng.SyncVault(w.ctx, id)
	must(t, err)
	must(t, w.phone.eng.Grant(w.ctx, w.phone.d, id, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	wantCode(t, b.ShareVault(v, carol.String(), "read", ""), CodeChanged)
	_, err = b.UnshareVault(v, []string{carol.String()})
	must(t, err)

	// Bob reads and writes; then he rotates his identity and is not back in the vault yet.
	for _, title := range []string{"wlan", "Alarm"} {
		_, err = b.CreateItem(v, ItemDraft{Type: items.TypeNote, Title: title})
		must(t, err)
	}
	list, err := b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "wlan"})
	must(t, err)
	if d := x.detail(list[0].ID); d.Sharing.Kind != "vault" || *d.Sharing.Members != 2 || !slices.Contains(list[0].Badges, "shared") {
		t.Fatalf("an item of an own vault that Bob holds: %+v %v", d.Sharing, list[0].Badges)
	}
	_, err = tm.bob.eng.LoadVaultKeys(w.ctx, tm.bob.d, id)
	must(t, err)
	_, err = tm.bob.eng.SyncVault(w.ctx, id)
	must(t, err)
	tm.bob.put(id, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "von Bob"})
	if p, err := b.PreviewUnshare(v, []string{bob}); err != nil || p.Unknown || len(p.Changes) != 0 {
		t.Fatalf("nothing waits: %+v %v", p, err)
	}
	out, err := tm.bob.d.Rotate(logs.ReasonScheduled, tm.bob.eng.VaultLog(tm.bob.personal()))
	must(t, err)
	must(t, tm.bob.eng.Publish(w.ctx, out))
	p, err := b.PreviewUnshare(v, []string{bob, "zz", logs.NewID().String()})
	if err != nil || p.Unknown || len(p.Changes) != 1 || p.Changes[0].Account != "Bob" {
		t.Fatalf("Bob's change waits: %+v %v", p, err)
	}

	could, err := b.UnshareVault(v, []string{bob})
	must(t, err)
	titles := make([]string, 0, len(could))
	for _, i := range could {
		titles = append(titles, i.Title)
	}
	if !slices.Contains(titles, "Alarm") || !slices.Contains(titles, "wlan") || titles[0] != "Alarm" {
		t.Fatalf("Bob could read %v", titles)
	}
	if a := x.access(v); len(a.Members) != 0 {
		t.Fatalf("members %v", rolesOf(a.Members))
	}
	_, err = b.UnshareVault(v, []string{bob})
	wantCode(t, err, CodeNotFound)
	_, err = b.PreviewUnshare(v, nil)
	wantCode(t, err, CodeNotFound)
	must(t, b.ShareVault(v, bob, "read", "")) // back again
}

func TestCreateVaultNames(t *testing.T) {
	tm := newTeam(t)
	b := tm.x.b
	tm.w.phone.record(devicelayer.TagVault, "Keller", "vault-id", logs.NewID().String())
	_, err := b.SyncNow()
	must(t, err)
	sec, err := b.CreateVault("prod", "secrets", "")
	must(t, err)
	if got := tm.x.section(sec); got != "secrets prod" {
		t.Fatalf("section %q", got)
	}
	for _, c := range []struct {
		name, kind, org string
		code            Code
	}{
		{"prod", "shared", "", CodeNameTaken},
		{"Ops", "shared", "", CodeNameTaken},         // by a vault that others share
		{"zwei Worte", "secrets", "", CodeNameTaken}, // no reference can name it
		{" x", "shared", "", CodeNameTaken},
		{"", "shared", "", CodeNameTaken},
		{"personal", "shared", "", CodeNameTaken},
		{"Persönlich", "shared", "", CodeNameTaken}, // the apps call the personal vault so
		{"a/b", "shared", "", CodeNameTaken},
		{"Keller", "shared", "", CodeNameTaken}, // in the list of the account, but not readable now
		{"new", "personal", "", CodeInvalid},
		{"new", "shared", "zz", CodeInvalid},
		{"new", "secrets", tm.org.String(), CodeInvalid},
	} {
		_, err := b.CreateVault(c.name, c.kind, c.org)
		if !errors.Is(err, c.code) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	_, err = b.CreateVault("new", "shared", logs.NewID().String())
	if err == nil {
		t.Fatal("an unknown org")
	}
}

// TestOrgVaultAccess: a vault of an org offers the org's members and groups, and nobody else.
func TestOrgVaultAccess(t *testing.T) {
	tm := newTeam(t)
	w, x, b := tm.w, tm.x, tm.x.b
	ph := w.phone
	carol := w.net.handles["carol"]
	group, other := logs.NewID(), logs.NewID()
	must(t, ph.eng.SetGroup(w.ctx, ph.d, tm.org, group, []logs.ID{ph.acct(), tm.bob.acct(), carol}, []logs.ID{}))
	must(t, ph.eng.SetGroup(w.ctx, ph.d, tm.org, other, []logs.ID{tm.bob.acct()}, []logs.ID{}))
	ph.put(ph.personal(), logs.NewID(), devicelayer.NewRecord(devicelayer.TagGroup, "Eltern", map[string]string{
		devicelayer.LabelOrg: tm.org.String(), devicelayer.LabelGroup: group.String()}))
	_, err := b.SyncNow()
	must(t, err)

	v, err := b.CreateVault("Verein", "shared", tm.org.String())
	must(t, err)
	if got := x.section(v); got != "team Verein" {
		t.Fatalf("section %q", got)
	}
	a := x.access(v)
	if !strings.HasPrefix(a.Owner, "Team") || !a.Manage || len(a.Groups) != 2 {
		t.Fatalf("access %+v", a)
	}
	eltern := a.Groups[slices.IndexFunc(a.Groups, func(g VaultGroup) bool { return g.Name == "Eltern" })]
	if eltern.Org != a.Owner || !slices.Equal(personsOf(eltern.People), personsOf(a.Candidates)) || len(eltern.Holding) != 0 || eltern.GroupID != group.String() {
		t.Fatalf("group %+v", eltern)
	}
	if !slices.ContainsFunc(a.Groups, func(g VaultGroup) bool { return g.Name == shortID(other) && len(g.People) == 1 }) {
		t.Fatalf("a group without a name: %+v", a.Groups)
	}
	if got := personsOf(a.Candidates); len(got) != 2 || !slices.Contains(got, "Bob verified") {
		t.Fatalf("candidates %v: bob and carol are the org's members", got)
	}
	people := []string{tm.bob.acct().String(), carol.String()}
	wantCode(t, b.ShareVaultWithGroup(v, eltern.OrgID, eltern.GroupID, people[:1], "read"), CodeChanged) // carol was not shown
	must(t, b.ShareVaultWithGroup(v, eltern.OrgID, eltern.GroupID, people, "read"))
	a = x.access(v)
	if len(a.Members) != 2 || len(a.Candidates) != 0 || !slices.IsSortedFunc(a.Members, func(a, b VaultMember) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}) {
		t.Fatalf("access %+v", a)
	}
	for _, g := range a.Groups {
		if len(g.Holding) != len(g.People) {
			t.Fatalf("group %+v", g)
		}
	}
	_, err = b.UnshareVault(v, a.Groups[0].Holding)
	must(t, err)

	// A vault of the account offers the groups of every org.
	mine, err := b.CreateVault("mein", "shared", "")
	must(t, err)
	if a := x.access(mine); len(a.Groups) != 2 {
		t.Fatalf("groups %+v", a.Groups)
	}
	wantCode(t, b.ShareVaultWithGroup(v, eltern.OrgID, eltern.GroupID, people, "owner"), CodeInvalid)
	wantCode(t, b.ShareVaultWithGroup(ph.personal().String(), eltern.OrgID, eltern.GroupID, people, "read"), CodeNotFound)
	before := len(x.access(v).Members)
	for _, c := range [][2]string{{"zz", eltern.GroupID}, {eltern.OrgID, "zz"}, {eltern.OrgID, logs.NewID().String()}} {
		if b.ShareVaultWithGroup(v, c[0], c[1], people, "read") == nil {
			t.Fatalf("an unknown group %v", c)
		}
	}
	if a := x.access(v); len(a.Members) != before {
		t.Fatalf("members %v", rolesOf(a.Members))
	}

	// The groups of another org are offered for a vault of the account only, also while that org cannot be read.
	bobs := logs.ID{}
	for _, o := range x.app.s.anchorOrgs() {
		if o.Name == "Bobs Org" {
			bobs = o.ID
		}
	}
	must(t, tm.bob.eng.SetGroup(w.ctx, tm.bob.d, bobs, logs.NewID(), []logs.ID{ph.acct()}, nil))
	_, err = b.SyncNow()
	must(t, err)
	if own, team := len(x.access(mine).Groups), len(x.access(v).Groups); own != 3 || team != 2 {
		t.Fatalf("%d groups for an own vault, %d for the org's", own, team)
	}
	w.net.hideLog = bobs
	if own := len(x.access(mine).Groups); own != 3 {
		t.Fatalf("%d groups without an answer about one org", own)
	}
	w.net.hideLog = logs.ID{}
}

// TestVaultAccessOfOthers: the view of a vault the account does not administer, and of one a machine reads.
func TestVaultAccessOfOthers(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	a := x.access(f.shared.String())
	if a.Manage || a.Role != "write" || a.Owner != "bob" && a.Owner != shortID(f.bob.acct()) || len(a.Members) != 1 ||
		len(a.Candidates) != 0 || len(a.Groups) != 0 {
		t.Fatalf("access %+v", a)
	}
	bob := f.bob.acct().String()
	_, err := x.b.GetVaultReads(f.shared.String())
	wantCode(t, err, CodeInvalid)
	if x.b.ShareVault(f.shared.String(), bob, "read", "") == nil {
		t.Fatal("shared a vault of others")
	}
	for _, id := range []string{f.phone.personal().String(), "zz", logs.NewID().String()} {
		wantCode(t, x.b.ShareVault(id, bob, "read", ""), CodeNotFound)
		_, err := x.b.UnshareVault(id, []string{bob})
		wantCode(t, err, CodeNotFound)
	}
	_, err = x.b.GetVaultAccess(f.phone.personal().String())
	wantCode(t, err, CodeNotFound)
	for _, id := range []string{"zz", logs.NewID().String()} {
		_, err := x.b.GetVaultAccess(id)
		wantCode(t, err, CodeNotFound)
		_, err = x.b.GetVaultReads(id)
		wantCode(t, err, CodeNotFound)
	}
	wantCode(t, x.b.ShareVault(f.secrets.String(), bob, "owner", ""), CodeInvalid)
	if x.b.ShareVault(f.secrets.String(), "zz", "read", "") == nil {
		t.Fatal("shared with nobody")
	}

	unconfirm(t, x)
	calls := f.net.calls
	wantCode(t, x.b.ShareVault(f.secrets.String(), bob, "read", ""), CodeInvalid)
	_, err = x.b.UnshareVault(f.secrets.String(), []string{bob})
	wantCode(t, err, CodeInvalid)
	_, err = x.b.AddContact("bob")
	wantCode(t, err, CodeInvalid)
	if f.net.calls != calls {
		t.Fatal("an unconfirmed device asked the server")
	}
	if a := x.access(f.secrets.String()); a.Manage || a.Role != "admin" {
		t.Fatalf("unconfirmed: %+v", a)
	}
	if x.access(f.shared.String()).Manage {
		t.Fatal("unconfirmed and without the role")
	}
}

// TestVaultReads (07 §9): who read what according to the server.
func TestVaultReads(t *testing.T) {
	tm := newTeam(t)
	v, err := tm.x.b.CreateVault("Haus", "shared", "")
	must(t, err)
	id, _ := parseID(v)
	must(t, tm.x.b.ShareVault(v, tm.bob.acct().String(), "read", ""))
	_, err = tm.x.b.CreateItem(v, ItemDraft{Type: items.TypeNote, Title: "wlan"})
	must(t, err)
	_, err = tm.bob.eng.LoadVaultKeys(tm.w.ctx, tm.bob.d, id)
	must(t, err)
	_, err = tm.bob.eng.SyncVault(tm.w.ctx, id)
	must(t, err)
	rs, err := tm.x.b.GetVaultReads(v)
	must(t, err)
	if !slices.ContainsFunc(rs, func(r VaultRead) bool {
		return r.Who == "Bob" && !r.Machine && r.Kind == "item" && r.Title == "wlan" && r.At != ""
	}) {
		t.Fatalf("reads %+v", rs)
	}
	tm.w.net.down = errInjected
	if _, err := tm.x.b.GetVaultReads(v); err == nil {
		t.Fatal("no server")
	}
	if p, err := tm.x.b.PreviewUnshare(v, []string{tm.bob.acct().String()}); err != nil || !p.Unknown {
		t.Fatalf("preview without the server: %+v %v", p, err)
	}
	if _, err := tm.x.b.UnshareVault(v, []string{tm.bob.acct().String()}); err == nil {
		t.Fatal("removed without the server")
	}
}

// TestVaultReadsOfMachine: a machine is named by its short id, and not as a person.
func TestVaultReadsOfMachine(t *testing.T) {
	tm := newTeam(t)
	machine := logs.NewID()
	tm.w.net.reads = []client.AuditRecord{{At: time.Unix(1, 0), Machine: machine, Kind: "item"}, {At: time.Unix(2, 0), Account: tm.bob.acct(), Kind: "item"}}
	rs, err := tm.x.b.GetVaultReads(tm.vault.String())
	must(t, err)
	if len(rs) != 2 || !rs[0].Machine || rs[0].Who != shortID(machine) || rs[1].Machine || rs[1].Who != "Bob" {
		t.Fatalf("reads %+v", rs)
	}
}

// TestCandidates: a vault of the account is offered to contacts, not to everybody whom an org shows; a grant that ends names its end.
func TestCandidates(t *testing.T) {
	tm := newTeam(t)
	w, x := tm.w, tm.x
	frank := w.account("frank", "f") // admitted by bob: this account never met them
	inv, err := tm.bob.eng.Invite(w.ctx, tm.org)
	must(t, err)
	must(t, frank.eng.JoinOrg(w.ctx, inv))
	_, err = tm.bob.eng.SyncOrg(w.ctx, tm.org)
	must(t, err)
	must(t, tm.bob.eng.AddMember(w.ctx, tm.bob.d, tm.org, frank.acct()))
	_, err = x.b.SyncNow()
	must(t, err)
	tm.view() // reads the logs of the members
	v, err := x.b.CreateVault("Haus", "shared", "")
	must(t, err)
	offers := func(vault string, id logs.ID) bool {
		return slices.ContainsFunc(x.access(vault).Candidates, func(p VaultPerson) bool { return p.AccountID == id.String() })
	}
	offered := func(vault string) bool { return offers(vault, frank.acct()) }
	if offered(v) || !offered(tm.vault.String()) {
		t.Fatalf("offered %v %v", offered(v), offered(tm.vault.String()))
	}
	if offers(tm.vault.String(), w.net.handles["dave"]) {
		t.Fatal("a former member of the org who still holds the vault can be added")
	}
	// Met by the account itself, though never named or compared: a contact.
	erin := w.net.handles["erin"]
	_, err = x.app.s.eng.Contact(w.ctx, erin)
	must(t, err)
	if x.app.s.contactName(erin) != "" || !offers(v, erin) {
		t.Fatal("a contact without a name is not offered")
	}
	w.phone.record(devicelayer.TagContact, "Frank", devicelayer.LabelAccount, frank.acct().String())
	_, err = x.b.SyncNow()
	must(t, err)
	if !offered(v) {
		t.Fatal("a named contact is not offered")
	}

	until := w.now() + 3600
	must(t, w.phone.eng.SyncVaultLog(w.ctx, tm.vault))
	must(t, w.phone.eng.Grant(w.ctx, w.phone.d, tm.vault, []sync.Share{{Account: frank.acct(), Role: logs.RoleRead, Until: until}}))
	_, err = x.b.SyncNow()
	must(t, err)
	for _, m := range x.access(tm.vault.String()).Members {
		if ends := m.Until != nil; ends != (m.AccountID == frank.acct().String()) || ends && *m.Until != iso(time.Unix(int64(until), 0)) {
			t.Fatalf("member %+v", m)
		}
	}
}

// TestChanging: a refusal is passed on without a sync; anything else syncs, and a change that is in the log is done.
func TestChanging(t *testing.T) {
	_, x := paired(t)
	for _, c := range []struct {
		err   error
		syncs bool
		want  Code
	}{
		{CodeInvalid, false, CodeInvalid}, {nil, true, ""}, {devicelayer.ErrSavedUnread, true, ""}, {sync.ErrMirror, true, ""},
		{sync.ErrForbidden, true, CodeInvalid},
	} {
		calls := x.w.net.calls
		v, err := changing(x.b, func(context.Context, *session) (int, error) { return 7, c.err })
		if synced := x.w.net.calls > calls; synced != c.syncs || c.want == "" && (err != nil || v != 7) || c.want != "" && !errors.Is(err, c.want) {
			t.Errorf("%v: %d %v, synced %v", c.err, v, err, synced)
		}
	}
}

func TestISO(t *testing.T) {
	for at, want := range map[time.Time]string{
		time.Date(9999, 12, 31, 23, 59, 0, 0, time.UTC):                "9999-12-31T23:59:00Z",
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC):                   "9999-12-31T00:00:00Z",
		time.Date(2026, 7, 1, 2, 0, 0, 0, time.FixedZone("", 2*60*60)): "2026-07-01T00:00:00Z",
	} {
		if got := iso(at); got != want {
			t.Errorf("%v: %s", at, got)
		}
	}
}

func TestAddContact(t *testing.T) {
	tm := newTeam(t)
	b := tm.x.b
	c, err := b.AddContact("carol")
	if err != nil || c.Name != "carol" || c.Pin != sync.PinTOFU || c.SafetyNumber == "" {
		t.Fatalf("contact %+v %v", c, err)
	}
	if again, err := b.AddContact("bob"); err != nil || again.Name != "Bob" || again.Pin != sync.PinVerified {
		t.Fatalf("a contact with a name: %+v %v", again, err)
	}
	_, err = b.AddContact(handle)
	wantCode(t, err, CodeInvalid)
	_, err = b.AddContact("nobody")
	wantCode(t, err, CodeNotFound)
	tm.w.net.handles["Bob"] = tm.w.net.handles["dave"]
	_, err = b.AddContact("Bob") // the server gives another account the name of a contact
	wantCode(t, err, CodeNameTaken)
	tm.w.net.handles["stranger"] = logs.NewID()
	contacts, err := b.ListContacts()
	must(t, err)
	if _, err := b.AddContact("stranger"); err == nil {
		t.Fatal("an account without a log")
	}
	if now, err := b.ListContacts(); err != nil || len(now) != len(contacts) {
		t.Fatalf("%d contacts after a failure, before %d: %v", len(now), len(contacts), err)
	}
	if !tm.x.app.s.freeName("stranger") {
		t.Fatal("a failure recorded the name")
	}
	w := tm.w
	w.net.resolveErr = client.ErrUnavailable
	_, err = b.AddContact("dave")
	wantCode(t, err, CodeUnavailable)
	w.net.resolveErr = nil
	for i := 1; ; i++ { // every call that fails is an error, and the next try succeeds
		w.net.failAt = w.net.calls + i
		c, err := b.AddContact("dave")
		if w.net.failAt = 0; err == nil {
			if i < 3 || c.Name != "dave" {
				t.Fatalf("contact %+v after %d failures", c, i-1)
			}
			break
		}
	}
}

func TestPersonsByName(t *testing.T) {
	ps := []VaultPerson{{Name: "bob", AccountID: "2"}, {Name: "Carol", AccountID: "0"}, {Name: "Bob", AccountID: "1"}, {Name: "anna", AccountID: "3"}}
	slices.SortFunc(ps, byName)
	var got string
	for _, p := range ps {
		got += p.AccountID
	}
	if got != "3120" {
		t.Fatalf("order %s", got)
	}
}

// grantMachine lets a machine read a vault of the account, also one that the app would refuse (05 MA-6).
func (o *other) grantMachine(vault logs.ID) logs.ID {
	t := o.w.t
	t.Helper()
	must(t, o.eng.SyncVaultLog(o.w.ctx, vault))
	vl, own, mk := o.eng.VaultLog(vault), o.d.Log(), crypto.GenerateAuthorityKeys()
	last, _ := vl.Entry(vl.Len() - 1)
	prev, machine := last.Hash(), logs.NewID()
	grant, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Seq: last.Seq + 1, Prev: &prev,
		Type: logs.TypeGrant, Body: logs.GrantBody{Principal: logs.Principal{Machine: &machine}, Bundle: logs.KeyOf(mk.Bundle()),
			Role: logs.RoleRead, Envelope: logs.HashOf([]byte("sealed"))},
		Signers: []logs.Signer{{Account: own.Account(), Ref: own.Head()}}})
	must(t, err)
	must(t, o.eng.AppendVault(o.w.ctx, vault, []*logs.Entry{grant.Sign(o.d.Identity())}))
	o.w.srv.RegisterAgent(machine, own.Account(), mk.Bundle())
	return machine
}

// TestShareWithMachines (05 MA-6): a vault that a machine reads takes no account.
func TestShareWithMachines(t *testing.T) {
	tm := newTeam(t)
	w, b := tm.w, tm.x.b
	v, err := b.CreateVault("Programme", "shared", "")
	must(t, err)
	id, _ := parseID(v)
	w.phone.grantMachine(id)
	_, err = b.SyncNow()
	must(t, err)
	if a := tm.x.access(v); a.Machines != 1 || len(a.Members) != 0 || !a.Manage {
		t.Fatalf("access %+v", a)
	}
	wantCode(t, b.ShareVault(v, tm.bob.acct().String(), "read", ""), CodeInvalid)
}

// TestShareFailures: whatever call fails while a vault is created, shared or taken away, the view follows the log.
func TestShareFailures(t *testing.T) {
	tm := newTeam(t)
	w, b := tm.w, tm.x.b
	bob := tm.bob.acct().String()
	for i := 1; ; i++ { // the vault stands from its first entry on, also when a later call fails
		name := fmt.Sprintf("Haus %d", i)
		w.net.failAt = w.net.calls + i
		_, err := b.CreateVault(name, "shared", "")
		w.net.failAt = 0
		if err == nil {
			break
		}
		if _, err := b.SyncNow(); err != nil {
			t.Fatal(err)
		}
	}
	v, err := b.CreateVault("Unser Haus", "shared", "")
	must(t, err)
	each := func(change func() error, done func(VaultAccess) bool) {
		t.Helper()
		for i := 1; ; i++ {
			w.net.failAt = w.net.calls + i
			err := change()
			w.net.failAt = 0
			_, serr := b.SyncNow()
			must(t, serr)
			if i == 1 && err == nil {
				t.Fatal("the log could not be read, and nobody said so")
			}
			if done(tm.x.access(v)) {
				return
			}
			if err == nil {
				t.Fatalf("call %d: reported as done, but it is not", i)
			}
		}
	}
	each(func() error { return b.ShareVault(v, bob, "write", "") }, func(a VaultAccess) bool { return len(a.Members) == 1 })
	each(func() error { _, err := b.UnshareVault(v, []string{bob}); return err }, func(a VaultAccess) bool { return len(a.Members) == 0 })

	// Locked: nothing of it is left to change.
	tm.x.app.Lock()
	wantCode(t, b.ShareVault(v, bob, "read", ""), CodeLocked)
	_, err = b.UnshareVault(v, []string{bob})
	wantCode(t, err, CodeLocked)
}
