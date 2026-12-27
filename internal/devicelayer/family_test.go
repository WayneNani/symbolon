package devicelayer

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

func (w *world) records(tag string) []Record { return Records(w.plains(w.personal()), tag) }

// readOnly runs op on a device that may not write: it is refused before anything is sent.
func (w *world) readOnly(op func(s *Session) error) {
	w.t.Helper()
	s := w.session()
	s.Writable = func() error { return errInjected }
	w.tr.hook = func(m string) error { w.t.Errorf("sent %s", m); return nil }
	defer func() { w.tr.hook = nil }()
	if err := op(s); !errors.Is(err, errInjected) {
		w.t.Fatalf("a device that may not write: %v", err)
	}
}

// unrecorded runs op while the personal vault takes no record: the caller learns it.
func (w *world) unrecorded(op func(s *Session) error) {
	w.t.Helper()
	w.tr.hook = func(m string) error {
		if m == "PutHead" {
			return errInjected
		}
		return nil
	}
	defer func() { w.tr.hook = nil }()
	if err := op(w.session()); !errors.Is(err, errInjected) {
		w.t.Fatalf("without a record: %v", err)
	}
}

func TestCreateOrg(t *testing.T) { // spec/05 OL-1, spec/07 §2
	w := newWorld(t)
	for name, ok := range map[string]bool{"Familie Muster": true, "a/b": false, "a@b": false, "": false} {
		if err := CheckLocalName(name); (err == nil) != ok || err != nil && !errors.Is(err, machine.ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
	w.readOnly(func(s *Session) error { _, err := s.CreateOrg(w.ctx, "Nein"); return err })
	w.tr.fail["AppendLog"] = errInjected
	if _, err := w.session().CreateOrg(w.ctx, "Nein"); err == nil || len(w.records(TagOrg)) != 0 {
		t.Fatalf("without the server: %v %+v", err, w.records(TagOrg))
	}
	delete(w.tr.fail, "AppendLog")
	ref, err := w.session().CreateOrg(w.ctx, "Familie")
	must(t, err)
	rs := w.records(TagOrg)
	if id, _ := rs[0].ID(LabelOrg); len(rs) != 1 || id != ref.Org || rs[0].Name != "Familie" {
		t.Fatalf("records %+v", rs)
	}
	if !slices.ContainsFunc(rs[0].Fields, func(f items.Field) bool { return f.Label == LabelGenesis && f.Value == ref.Genesis.String() }) {
		t.Fatalf("no genesis in %+v", rs[0].Fields)
	}
	w.unrecorded(func(s *Session) error {
		ref, err := s.CreateOrg(w.ctx, "Ohne")
		if _, ok := w.eng.Org(ref.Org); !ok {
			t.Errorf("the org that was created is not named: %+v", ref)
		}
		return err
	})
}

func TestJoinOrg(t *testing.T) { // spec/05 §8
	w := newWorld(t)
	invite := func(org logs.ID) sync.Invitation {
		inv, err := w.bobEng.Invite(w.ctx, org)
		must(t, err)
		return inv
	}
	ref, err := w.bobEng.CreateOrg(w.ctx, w.bobD)
	must(t, err)
	w.readOnly(func(s *Session) error { _, err := s.JoinOrg(w.ctx, invite(ref.Org), "Nein", false); return err })
	bad := invite(ref.Org)
	bad.Secret[0] ^= 1
	if _, err := w.session().JoinOrg(w.ctx, bad, "Nein", false); err == nil || len(w.records(TagOrg)) != 0 {
		t.Fatalf("a wrong invitation: %v", err)
	}
	known, err := w.session().JoinOrg(w.ctx, invite(ref.Org), "Bobs", false)
	must(t, err)
	if rs := w.records(TagOrg); !known || len(rs) != 1 || rs[0].Name != "Bobs" {
		t.Fatalf("known %v, records %+v", known, rs)
	}
	// Admitted, removed and invited again: the record stays, the org is used again after the admission only.
	_, err = w.bobEng.SyncOrg(w.ctx, ref.Org)
	must(t, err)
	must(t, w.bobEng.AddMember(w.ctx, w.bobD, ref.Org, w.d.Log().Account()))
	_, err = w.eng.SyncOrg(w.ctx, ref.Org)
	must(t, err)
	_, err = w.bobEng.RemoveMember(w.ctx, w.bobD, ref.Org, w.d.Log().Account())
	must(t, err)
	_, err = w.session().JoinOrg(w.ctx, invite(ref.Org), "Anders", true)
	must(t, err)
	if rs := w.records(TagOrg); len(rs) != 1 || rs[0].Name != "Bobs" {
		t.Fatalf("records %+v", rs)
	}
	second, err := w.bobEng.CreateOrg(w.ctx, w.bobD)
	must(t, err)
	w.unrecorded(func(s *Session) error { _, err := s.JoinOrg(w.ctx, invite(second.Org), "Ohne", false); return err })
}

func TestSetGroup(t *testing.T) { // spec/05 OL-3
	w := newWorld(t)
	group, own := logs.NewID(), []logs.ID{w.d.Log().Account()}
	w.readOnly(func(s *Session) error { return s.SetGroup(w.ctx, w.org, group, "Eltern", false, own, nil) })
	if err := w.session().SetGroup(w.ctx, w.org, group, "Eltern", false, []logs.ID{w.bob}, nil); err == nil || len(w.records(TagGroup)) != 0 {
		t.Fatalf("somebody who is no member: %v", err)
	}
	must(t, w.session().SetGroup(w.ctx, w.org, group, "Eltern", false, own, own))
	must(t, w.session().SetGroup(w.ctx, w.org, group, "Anders", true, own, nil))
	rs := w.records(TagGroup)
	org, _ := rs[0].ID(LabelOrg)
	if id, _ := rs[0].ID(LabelGroup); len(rs) != 1 || rs[0].Name != "Eltern" || org != w.org || id != group {
		t.Fatalf("records %+v", rs)
	}
	o, _ := w.eng.Org(w.org)
	if g, ok := o.Group(group); !ok || !slices.Equal(g.Members, own) || len(g.Managers) != 0 {
		t.Fatalf("group %+v", g)
	}
	w.unrecorded(func(s *Session) error { return s.SetGroup(w.ctx, w.org, logs.NewID(), "Ohne", false, own, nil) })
}

func TestOffboardVault(t *testing.T) { // spec/13 OB-1, OB-2
	w := newWorld(t)
	w.admit(t, logs.OrgAdmin)
	carol := w.memberID()
	orgVault := func(title string) Vault {
		id, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultShared, &w.org)
		must(t, err)
		_, err = w.eng.SyncVault(w.ctx, id)
		must(t, err)
		w.put(id, title)
		must(t, w.eng.Grant(w.ctx, w.d, id, []sync.Share{{Account: w.bob, Role: logs.RoleAdmin}}))
		return Vault{ID: id, Name: "vault " + title}
	}
	one, two := orgVault("wlan"), orgVault("bank")
	breaksOff := false // after the removal, before its record
	off := func(member logs.ID, v Vault) (VaultRemoval, error) {
		s := w.session()
		return s.OffboardVault(w.ctx, w.org, member, v, w.records(TagOffboarding), func() ([]items.ID, error) {
			ids, err := s.RevokeFrom(w.ctx, v.ID, []logs.ID{member})
			if breaksOff {
				w.tr.fail["PutHead"] = errInjected
			}
			return ids, err
		})
	}
	list := func(member logs.ID) (out []string) {
		for _, r := range Offboardings(w.records(TagOffboarding), w.org, member) {
			for _, e := range Rotation(r) {
				out = append(out, r.Name+": "+e.Title)
			}
		}
		slices.Sort(out)
		return out
	}

	if r, err := off(carol, one); err != nil || r.Kept || r.Revoked || r.Items != nil || list(carol) != nil {
		t.Fatalf("a stranger to the vault: %+v %v", r, err)
	}
	w.tr.fail["AppendLog"] = errInjected
	if r, err := off(w.bob, one); err == nil || r.Revoked || list(w.bob) != nil {
		t.Fatalf("a removal that failed: %+v %v", r, err)
	}
	delete(w.tr.fail, "AppendLog")
	r, err := off(w.bob, one)
	must(t, err)
	if !r.Revoked || len(r.Items) != 1 || !slices.Equal(list(w.bob), []string{"vault wlan: wlan"}) {
		t.Fatalf("removal %+v, list %v", r, list(w.bob))
	}
	if r, err := off(w.bob, one); err != nil || r.Revoked || r.Items != nil || len(list(w.bob)) != 1 {
		t.Fatalf("again %+v %v", r, err)
	}
	// A run that broke off between the removal and its record names the items, and so does the next one, which records them.
	breaksOff = true
	for _, revoked := range []bool{true, false} {
		if r, err := off(w.bob, two); !errors.Is(err, errInjected) || r.Revoked != revoked || len(r.Items) != 1 || len(list(w.bob)) != 1 {
			t.Fatalf("broken off (revoked %v): %+v %v, list %v", revoked, r, err, list(w.bob))
		}
	}
	delete(w.tr.fail, "PutHead")
	w.put(two.ID, "added since")
	r, err = off(w.bob, two)
	must(t, err)
	if r.Revoked || len(r.Items) != 2 || !slices.Equal(list(w.bob), []string{"vault bank: added since", "vault bank: bank", "vault wlan: wlan"}) {
		t.Fatalf("continued %+v, list %v", r, list(w.bob))
	}
	for _, c := range []struct{ org, member logs.ID }{{logs.NewID(), w.bob}, {w.org, carol}, {logs.NewID(), carol}} {
		if other := Offboardings(w.records(TagOffboarding), c.org, c.member); other != nil {
			t.Fatalf("records of another org or member %+v", other)
		}
	}
}

// TestOffboardLargeVault: the list of what somebody could read has room for every item of a large vault, also if the last
// line and its line break just do not fit into a field.
func TestOffboardLargeVault(t *testing.T) {
	w := newWorld(t)
	line := func(title string) int {
		b, err := json.Marshal(Exposed{Title: title, Type: items.TypeNote})
		must(t, err)
		return len(b)
	}
	title := strings.Repeat("x", 200)
	full := line(title) + 1
	last := strings.Repeat("y", items.MaxFieldValue%full+full+1-line("y")) // sorted behind title
	n := (items.MaxFieldValue - line(last)) / full
	if n*full+line(last) != items.MaxFieldValue {
		t.Fatalf("%d lines of %d and one of %d", n, full, line(last))
	}
	w.put(w.personal(), title)
	w.put(w.personal(), last)
	var one, other items.ID
	for _, tr := range w.eng.VaultState(w.personal()).Triples() {
		switch e := w.session().Exposed(w.personal(), []items.ID{tr.Item}); {
		case len(e) == 1 && e[0].Title == title:
			one = tr.Item
		case len(e) == 1 && e[0].Title == last:
			other = tr.Item
		}
	}
	for _, n := range []int{n, 1500} {
		org, member := logs.NewID(), logs.NewID()
		ids := append(slices.Repeat([]items.ID{one}, n), other)
		must(t, w.session().recordRotation(w.ctx, org, member, Vault{ID: w.personal(), Name: "big"}, ids))
		rs := Offboardings(w.records(TagOffboarding), org, member)
		if len(rs) != 1 {
			t.Fatalf("records %+v", rs)
		}
		if got := Rotation(rs[0]); len(got) != len(ids) || got[0].Title != title || got[len(got)-1].Title != last {
			t.Fatalf("%d of %d items", len(got), len(ids))
		}
	}
}

// TestRotationFields: only the fields of the list are read, and what is no line of it is left out.
func TestRotationFields(t *testing.T) {
	got := Rotation(Record{Fields: []items.Field{{Label: LabelVault, Value: `{"t":"vault"}`}, {Label: "note", Value: `{"t":"note"}`},
		{Label: LabelRotation, Value: "{\"t\":\"one\"}\nno line\n"}, {Label: LabelRotation + " 0004", Value: `{"t":"two","y":"login"}`}}})
	if !slices.Equal(got, []Exposed{{Title: "one"}, {Title: "two", Type: items.TypeLogin}}) {
		t.Fatalf("items %+v", got)
	}
}

// TestOffboardVaultOfOthers: a vault that somebody else administers is kept, and a removal is the record of the admin who did it.
func TestOffboardVaultOfOthers(t *testing.T) {
	w := newWorld(t)
	carol := w.memberID()
	bobsVault := func(own logs.Role) logs.ID {
		v, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, &w.bobOrg)
		must(t, err)
		must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: w.d.Log().Account(), Role: own}, {Account: carol, Role: logs.RoleRead}}))
		return v
	}
	off := func(v logs.ID) VaultRemoval {
		must(t, w.eng.SyncVaultLog(w.ctx, v))
		r, err := w.session().OffboardVault(w.ctx, w.bobOrg, carol, Vault{ID: v}, w.records(TagOffboarding), func() ([]items.ID, error) {
			t.Fatal("removed by somebody who is no admin")
			return nil, nil
		})
		must(t, err)
		return r
	}
	v := bobsVault(logs.RoleWrite)
	if r := off(v); !r.Kept || r.Revoked {
		t.Fatalf("removal %+v", r)
	}
	revoke := func(e *sync.Engine, d *account.Device, id logs.ID) {
		t.Helper()
		must(t, e.SyncVaultLog(w.ctx, v))
		_, err := e.Revoke(w.ctx, d, v, []logs.ID{id})
		must(t, err)
	}
	revoke(w.bobEng, w.bobD, carol)
	if r := off(v); r.Kept || r.Items != nil || len(w.records(TagOffboarding)) != 0 {
		t.Fatalf("removal %+v", r)
	}
	// With two admins it counts who removed this member last.
	v = bobsVault(logs.RoleAdmin)
	dave := w.memberID()
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: dave, Role: logs.RoleRead}}))
	w.putWith(w.bobEng, w.bobD, v, "wlan")
	_, err := w.eng.LoadVaultKeys(w.ctx, w.d, v)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, v)
	must(t, err)
	revoke(w.eng, w.d, carol)
	revoke(w.bobEng, w.bobD, dave)
	if r := off(v); len(r.Items) != 1 || len(w.records(TagOffboarding)) != 1 {
		t.Fatalf("removal %+v", r)
	}
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	revoke(w.bobEng, w.bobD, carol)
	if r := off(v); r.Items != nil || len(w.records(TagOffboarding)) != 1 {
		t.Fatalf("removal %+v", r)
	}
}

func TestCompareDirectory(t *testing.T) { // spec/24 DS-1
	w := newWorld(t)
	w.admit(t, logs.OrgMember)
	o, _ := w.eng.Org(w.org)
	own, invited, asked := w.d.Log().Account(), logs.NewID(), logs.NewID()
	accounts := map[string]logs.ID{"alice": own, "bob": w.bob, "new": invited, "asked": asked}
	resolve := func(h string) (logs.ID, error) {
		if h == "down" {
			return logs.ID{}, errInjected
		}
		if id, ok := accounts[h]; ok {
			return id, nil
		}
		return logs.ID{}, sync.ErrNotFound
	}
	got, err := CompareDirectory(o, own, []string{"alice", "nobody", "new", "asked"}, []sync.OrgInvite{{RedeemedBy: asked}, {}}, resolve)
	must(t, err)
	if want := []DirectorySuggestion{{Kind: SuggestNoAccount, Handle: "nobody"}, {Kind: SuggestInvite, Handle: "new", Account: invited},
		{Kind: SuggestAdmit, Handle: "asked", Account: asked}, {Kind: SuggestOffboard, Account: w.bob}}; !slices.Equal(got, want) {
		t.Fatalf("suggestions %+v", got)
	}
	if got, err := CompareDirectory(o, own, []string{"alice", "bob"}, nil, resolve); err != nil || got != nil {
		t.Fatalf("the same people: %+v %v", got, err)
	}
	if _, err := CompareDirectory(o, own, []string{"down"}, nil, resolve); !errors.Is(err, errInjected) {
		t.Fatalf("no answer: %v", err)
	}
}
