package mobile

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

func (p *phone) alert(kind string) *Alert {
	p.w.t.Helper()
	_, err := p.app.SyncNow()
	must(p.w.t, err)
	l, err := p.app.Alerts()
	must(p.w.t, err)
	for i := range l.Len() {
		if a := l.Get(i); a.Kind == kind {
			return a
		}
	}
	return nil
}

// TestAccessRequests (spec/15): the phone answers requests, objects to an emergency and asks itself. What each step checks is
// tested in internal/vaultapp.
func TestAccessRequests(t *testing.T) {
	w := newWorld(t)
	o, _ := w.stranger()
	org, bob, l := w.join(o), o.d.Log().Account(), w.laptop
	v, err := l.eng.CreateVault(w.ctx, l.d, logs.VaultShared, &org)
	must(t, err)
	l.putIn(v, &items.Plain{Type: items.TypeNote, Title: "Technik", Tags: []string{devicelayer.TagVaultName}})
	must(t, l.eng.SetupBreakGlass(w.ctx, l.d, v, bob, logs.RoleRead, 600, 900))
	p := w.phone()
	p.pair()
	ask := func(mode string, until uint64) {
		_, err := o.eng.RequestAccess(w.ctx, o.d, w.srv.Session(bob), access.Params{Vault: v, Mode: mode, Role: logs.RoleRead,
			Until: until, Reason: "Umzug"})
		must(t, err)
	}
	a, err := p.app.VaultAccess(v.String())
	must(t, err)
	if !a.OfOrg {
		t.Fatalf("access %+v", a)
	}

	_, err = o.eng.RequestAccess(w.ctx, o.d, w.srv.Session(bob), access.Params{Vault: v, Mode: access.ModeBreakGlass, Role: logs.RoleWrite})
	must(t, err)
	r := p.alert("breakglass-request").Request
	if !r.Unmatched || r.Until != "" {
		t.Fatalf("the setup gives another role: %+v", r)
	}
	must(t, p.app.DenyRequest(r.VaultID, r.RequestID))

	ask(access.ModeBreakGlass, 0)
	r = p.alert("breakglass-request").Request
	if r.Unmatched || r.VaultID != v.String() || r.AccountID != bob.String() || r.Role != "read" || r.Until == "" {
		t.Fatalf("request %+v", r)
	}
	if items, err := p.app.EndBreakGlass(r.VaultID, r.AccountID); err != nil || items.Len() != 0 {
		t.Fatalf("exposed %+v %v", items, err)
	}
	_, err = p.app.EndBreakGlass(r.VaultID, "zz")
	wantCode(t, err, vaultapp.CodeNotFound)
	if p.alert("breakglass-request") != nil {
		t.Fatal("the objection did nothing")
	}

	end := w.clock.Now().Add(time.Hour)
	ask(access.ModeRequest, uint64(end.Unix()))
	r = p.alert("access-request").Request
	if r.Until != end.UTC().Format(time.RFC3339) || r.Hash == "" {
		t.Fatalf("request %+v", r)
	}
	must(t, p.app.GrantRequest(r.VaultID, r.RequestID, r.Hash, r.Role, r.Until))
	if a, err = p.app.VaultAccess(v.String()); err != nil || a.Members.Len() != 1 || a.Members.Get(0).Until != r.Until {
		t.Fatalf("access %+v %v", a, err)
	}
	wantCode(t, p.app.DenyRequest("zz", r.RequestID), vaultapp.CodeNotFound)
	if a := p.alert("access-request"); a != nil {
		t.Fatalf("answered: %+v", a)
	}

	must(t, p.app.RequestAccess(v.String(), "write", r.Until, "Ferien", false))
	own, err := p.app.OwnAccessRequests()
	must(t, err)
	if q := own.Get(0); own.Len() != 1 || q.Role != "write" || q.Until != r.Until || q.Reason != "Ferien" || q.Emergency || q.At == "" {
		t.Fatalf("own %+v", own)
	}
	for name, err := range map[string]error{
		"grant": p.app.GrantRequest(v.String(), "zz", "00", "read", ""),
		"ask":   p.app.RequestAccess("zz", "read", "", "", false),
		"share": p.app.ShareVault(v.String(), "zz", "owner", ""),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := p.app.VaultRelease("waits:zz"); err == nil {
		t.Fatal("nothing waits")
	}
	wantCode(t, p.app.ReleaseVault("waits:zz"), vaultapp.CodeNotFound)
	p.app.Lock()
	if _, err := p.app.OwnAccessRequests(); err == nil {
		t.Fatal("locked")
	}
}

// TestVaultRelease (03 AN-4): what the core shows arrives on the phone.
func TestVaultRelease(t *testing.T) {
	r := vaultRelease(vaultapp.VaultReleaseView{Accounts: []string{"Bob"}, New: 1, Allowed: true,
		Entries: []vaultapp.WaitingEntryView{{Seq: 4, Type: logs.TypeSetRole, Account: "Bob"}}, Changes: []vaultapp.WaitingChange{{Seq: 7, Account: "Bob"}}})
	if r.Accounts.Get(0) != "Bob" || r.Entries.Get(0).Seq != 4 || r.Entries.Get(0).Type != "set-role" || r.Changes.Get(0).Seq != 7 || r.New != 1 || !r.Allowed {
		t.Fatalf("release %+v", r)
	}
}
