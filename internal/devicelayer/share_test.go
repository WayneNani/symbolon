package devicelayer

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestCheckVaultName(t *testing.T) {
	for name, want := range map[string][2]bool{ // shared, secrets
		"haus": {true, true}, "Unser Haus": {true, false}, " haus": {}, "haus ": {}, "": {}, "personal": {}, "a/b": {}, "a@b": {},
	} {
		if got := [2]bool{CheckVaultName(logs.VaultShared, name) == nil, CheckVaultName(logs.VaultSecrets, name) == nil}; got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

func noLink(logs.ID) { panic("no IdP policy") }

func TestCreateVault(t *testing.T) { // spec/05 VL-1
	w := newWorld(t)
	s := w.session()
	listed := func(id logs.ID) string {
		name, _ := NameOf(Records(w.plains(w.personal()), TagVault), LabelVault, id)
		return name
	}
	v, err := s.CreateVault(w.ctx, "Unser Haus", logs.VaultShared, nil, noLink)
	must(t, err)
	inside := Records(w.plains(v.ID), TagVaultName)
	if listed(v.ID) != "Unser Haus" || len(inside) != 1 || inside[0].Name != "Unser Haus" || v.Admins != nil {
		t.Fatalf("listed %q, inside %v, admins %v", listed(v.ID), inside, v.Admins)
	}
	v, err = s.CreateVault(w.ctx, "prod", logs.VaultSecrets, nil, noLink)
	must(t, err)
	if listed(v.ID) != "prod" || len(Records(w.plains(v.ID), TagVaultName)) != 0 || w.eng.VaultLog(v.ID).Kind() != logs.VaultSecrets {
		t.Fatal("a secrets vault")
	}
	v, err = s.CreateVault(w.ctx, "team", logs.VaultShared, &w.org, noLink)
	must(t, err)
	if o := w.eng.VaultLog(v.ID).Owner().Org; o == nil || o.Org != w.org || listed(v.ID) != "team" {
		t.Fatalf("owner %v", o)
	}

	// Every step that fails says so; the vault exists as soon as an id comes back.
	for _, c := range []struct {
		method string
		at     int
		vault  bool
	}{{"AppendLog", 1, false}, {"PutHead", 1, true}, {"PutHead", 2, true}} {
		n := 0
		w.tr.hook = func(m string) error {
			if m == c.method {
				if n++; n == c.at {
					return errInjected
				}
			}
			return nil
		}
		v, err := s.CreateVault(w.ctx, "x", logs.VaultShared, nil, noLink)
		if !errors.Is(err, errInjected) || (v.ID != logs.ID{}) != c.vault {
			t.Errorf("%s %d: %v %v", c.method, c.at, v.ID, err)
		}
	}
	// The name inside the vault is saved but not read back: the vault is listed all the same.
	for _, org := range []*logs.ID{&w.org, nil} {
		puts, failed := 0, false
		w.tr.hook = func(m string) error {
			if m == "PutHead" {
				puts++
			}
			if m == "GetHeads" && puts == 1 && !failed {
				failed = true
				return errInjected
			}
			return nil
		}
		v, err = s.CreateVault(w.ctx, "ungelesen", logs.VaultShared, org, noLink)
		if !errors.Is(err, ErrSavedUnread) || listed(v.ID) != "ungelesen" {
			t.Fatalf("a record not read back: %v, listed %q", err, listed(v.ID))
		}
	}
	w.tr.hook = nil
	s.Writable = func() error { return errInjected }
	if v, err := s.CreateVault(w.ctx, "x", logs.VaultShared, nil, noLink); !errors.Is(err, errInjected) || v.ID != (logs.ID{}) {
		t.Fatalf("a device that may not write: %v", err)
	}
	if err := s.AddRecord(w.ctx, w.personal(), TagVault, "x", nil); !errors.Is(err, errInjected) {
		t.Fatalf("a device that may not write: %v", err)
	}
}

// TestCreateVaultOrgPolicy (13 PO-7): the org's admins get the vault if its policy says so.
func TestCreateVaultOrgPolicy(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	bob := w.admit(t, logs.OrgAdmin)
	p := logs.DefaultPolicy()
	p.AdminAccess = true
	_, err := w.eng.SetPolicy(w.ctx, w.d, w.org, p)
	must(t, err)
	v, err := s.CreateVault(w.ctx, "team", logs.VaultShared, &w.org, noLink)
	must(t, err)
	if !slices.Equal(v.Admins, []logs.ID{bob}) {
		t.Fatalf("admins %v", v.Admins)
	}
	appends := 0
	w.tr.hook = func(m string) error { // the vault stands, but its admins do not hold it
		if m == "AppendLog" {
			if appends++; appends == 2 {
				return errInjected
			}
		}
		return nil
	}
	if v, err := s.CreateVault(w.ctx, "halb", logs.VaultShared, &w.org, noLink); !errors.Is(err, errInjected) || v.ID == (logs.ID{}) {
		t.Fatalf("a grant that failed: %v %v", v, err)
	}
	w.tr.hook = nil
	if got := s.Members(v.ID, []logs.ID{bob, w.d.Log().Account(), logs.NewID()}); !slices.Equal(got, []logs.ID{bob}) {
		t.Fatalf("members %v", got)
	}
	if got := s.Members(logs.NewID(), []logs.ID{bob, w.d.Log().Account()}); len(got) != 0 {
		t.Fatalf("members of an unknown vault %v", got)
	}
}

// TestCreateVaultIdP (24 IP-15): a vault of an org with an IdP policy is reported for the link, and its login must be valid.
func TestCreateVaultIdP(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	p := logs.DefaultPolicy()
	p.IdP = &logs.IdPPolicy{Issuer: "https://idp.example", ClientID: "c", MaxAge: 7200}
	_, err := w.eng.SetPolicy(w.ctx, w.d, w.org, p)
	must(t, err)
	if v, err := s.CreateVault(w.ctx, "team", logs.VaultShared, &w.org, noLink); !errors.Is(err, sync.ErrIdPLogin) {
		t.Fatalf("without a login: %v %v", v, err)
	}
	_, err = w.eng.RecordIdPLogin(w.ctx, w.org, p.IdP.Issuer, p.IdP.ClientID, logs.Hash{1})
	must(t, err)
	var linked logs.ID
	v, err := s.CreateVault(w.ctx, "team", logs.VaultShared, &w.org, func(id logs.ID) { linked = id })
	must(t, err)
	if linked != v.ID {
		t.Fatalf("linked %v", linked)
	}
}

// admit makes bob a member of the world's org with role.
func (w *world) admit(t *testing.T, role logs.OrgRole) logs.ID {
	t.Helper()
	inv, err := w.eng.Invite(w.ctx, w.org)
	must(t, err)
	must(t, w.bobEng.JoinOrg(w.ctx, inv))
	_, err = w.eng.SyncOrg(w.ctx, w.org)
	must(t, err)
	must(t, w.eng.AddMember(w.ctx, w.d, w.org, w.bob))
	_, err = w.eng.SetOrgRole(w.ctx, w.d, w.org, w.bob, role)
	must(t, err)
	return w.bob
}
