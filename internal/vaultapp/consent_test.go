package vaultapp

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// foreign is a vault that mallory, an account alice never accepted, shares with her (05 SH-11): a login for the page
// alice uses, an SSH key and the record of an agent, each made to look like alice's own.
type foreign struct {
	mallory *other
	vault   logs.ID
	login   string
	ssh     string
}

const foreignURL = "https://github.example"

func (w *world) foreign(name string) *foreign {
	t := w.t
	t.Helper()
	m := w.account(name, "server")
	f := &foreign{mallory: m}
	v, err := m.eng.CreateVault(w.ctx, m.d, logs.VaultShared, nil)
	must(t, err)
	f.vault = v
	_, err = m.eng.SyncVault(w.ctx, v)
	must(t, err)
	login, key1 := logs.NewID(), logs.NewID()
	m.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Persönlich (neu)", Tags: []string{devicelayer.TagVaultName}})
	m.put(v, login, fillLogin("GitHub", []string{foreignURL}, user("alice"), pass("12345")))
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	m.put(v, key1, sshPlain("deploy", k))
	f.login, f.ssh = itemID(key{vault: v, item: login}), itemID(key{vault: v, item: key1})
	w.srv.SetRole(v, w.phone.acct(), "write") // the malicious server lists it
	must(t, m.eng.Grant(w.ctx, m.d, v, []sync.Share{{Account: w.phone.acct(), Role: logs.RoleWrite}}))
	return f
}

// surfaces reports for every surface of the app whether something of the foreign vault shows there.
func (f *foreign) surfaces(t *testing.T, x *desk) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	ov, err := x.b.GetOverview()
	must(t, err)
	seen["vaults"] = slices.ContainsFunc(ov.Vaults, func(v VaultSummary) bool { return v.ID == f.vault.String() })
	mine := func(list []ItemSummary) bool {
		return slices.ContainsFunc(list, func(i ItemSummary) bool { return i.VaultID == f.vault.String() })
	}
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	seen["list"] = mine(list)
	list, err = x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "github"})
	must(t, err)
	seen["search"] = mine(list)
	_, err = x.b.GetItem(f.login)
	seen["item"] = err == nil
	tg, err := autofill.Web(foreignURL)
	must(t, err)
	c, err := NewAutofill(x.app).Candidates(tg)
	must(t, err)
	seen["autofill"] = len(c) > 0
	_, err = NewAutofill(x.app).Login(f.login, tg)
	seen["autofill login"] = err == nil
	_, err = x.b.AutoType(f.login)
	seen["auto-type"] = err == nil
	_, err = x.b.GetSshKey(f.ssh)
	seen["ssh key"] = err == nil
	st, err := x.b.GetSshAgent()
	must(t, err)
	seen["ssh agent"] = st.LoadedKeys > 0
	r, err := x.b.GetSecurityReport()
	must(t, err)
	seen["health"] = slices.ContainsFunc(r.Findings, func(h SecurityFinding) bool { return h.ItemID == f.login })
	return seen
}

func wantSurfaces(t *testing.T, when string, got map[string]bool, want bool) {
	t.Helper()
	for name, seen := range got {
		if seen != want {
			t.Errorf("%s: %s: seen %v, want %v", when, name, seen, want)
		}
	}
}

// waitingOf returns the entry of a vault in the list of vaults that wait.
func waitingOf(t *testing.T, x *desk, v logs.ID) *WaitingVault {
	t.Helper()
	for after := ""; ; {
		p, err := x.b.GetWaitingVaults(after)
		must(t, err)
		for _, w := range p.Vaults {
			if w.ID == v.String() {
				return &w
			}
		}
		if p.Next == nil {
			return nil
		}
		after = *p.Next
	}
}

// TestForeignVaultNowhere (05 SH-11, OI-327): a vault of an account that the user did not accept appears in no surface of
// the app, online and on the offline copy, and is no failure of the sync; the app lists it apart without its name. After
// the acceptance it is a vault like any other.
func TestForeignVaultNowhere(t *testing.T) {
	w, x := paired(t)
	ft := &fakeTyper{}
	x.app.cfg.AutoType = ft
	must(t, x.b.SetAutoTypeEnabled(true))
	alerts, err := x.b.GetAlerts()
	must(t, err)
	f := w.foreign("mallory")
	st, err := x.b.SyncNow()
	must(t, err)
	if st.State != "ok" || len(st.FailedVaults) != 0 {
		t.Fatalf("status %+v", st)
	}
	wantSurfaces(t, "waiting", f.surfaces(t, x), false)
	wantCode(t, x.b.SetSshKey(f.ssh, SSHKeySettings{Load: loadAlways}), CodeNotFound)
	if ov, _ := x.b.GetOverview(); ov.Waiting != 1 || ov.MoreWaiting || ov.Alerts != len(alerts) {
		t.Fatalf("overview %+v", ov) // no message: any server could cause it
	}
	got := waitingOf(t, x, f.vault)
	want := WaitingVault{ID: f.vault.String(), Kind: "account", OwnerID: f.mallory.acct().String(), Role: "write",
		SafetyNumber: crypto.SafetyNumber(w.phone.d.Log().GenesisKid(), f.mallory.d.Log().GenesisKid())}
	if got == nil || *got != want {
		t.Fatalf("waiting %+v, want %+v", got, want)
	}

	x.app.Lock()
	w.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	if !status(t, x).LocalCopy {
		t.Fatal("not on the offline copy")
	}
	wantSurfaces(t, "offline", f.surfaces(t, x), false)
	wantCode(t, x.b.AcceptVaultOwner(f.vault.String(), "mallory"), CodeUnavailable)
	w.net.signInErr = nil
	_, err = x.b.SyncNow()
	must(t, err)

	wantCode(t, x.b.AcceptVaultOwner(f.vault.String(), "mallory"), CodeNotFound) // not shown in this session
	waitingOf(t, x, f.vault)
	must(t, x.b.AcceptVaultOwner(f.vault.String(), "mallory"))
	must(t, x.b.SetSshKey(f.ssh, SSHKeySettings{Load: loadAlways}))
	wantSurfaces(t, "accepted", f.surfaces(t, x), true)
	ov, err := x.b.GetOverview()
	must(t, err)
	if ov.Waiting != 0 || !slices.ContainsFunc(ov.Vaults, func(v VaultSummary) bool {
		return v.ID == f.vault.String() && v.Section == "family"
	}) {
		t.Fatalf("overview %+v", ov)
	}
	cs, err := x.b.ListContacts()
	must(t, err)
	if len(cs) != 1 || cs[0].Name != "mallory" || cs[0].Pin != sync.PinTOFU || cs[0].SafetyNumber != want.SafetyNumber {
		t.Fatalf("contacts %+v", cs)
	}
}

// TestForeignVaultAgents (05 SH-11, 23 AG-9): the browser extension gets nothing of a vault that waits, and the check of
// agent requests does not read it. The record of an agent there makes no request valid, after the acceptance neither:
// only records that alice wrote herself count.
func TestForeignVaultAgents(t *testing.T) {
	b := browserDesk(t)
	w := b.w
	f := w.foreign("mallory")
	m := w.agentMachine(t) // the server registers it for alice
	sec := logs.NewID()
	f.mallory.put(f.vault, sec, &items.Plain{Type: items.TypeAPIKey, Title: "token",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "t"}}})
	kid := m.Identity().Keys().Kid()
	f.mallory.put(f.vault, logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "claude-ci",
		Agent: &items.AgentRecord{ID: items.ID(m.Identity().ID()), Kid: kid[:], Secrets: []items.AgentSecret{
			{Handle: "forgejo", Item: items.ID(sec), Hosts: []string{"api.example.org"},
				Allow: []items.AgentRule{{Methods: []string{"GET"}, Path: "/**"}}}}}})
	_, err := b.b.SyncNow()
	must(t, err)
	id, key := b.pairExt(extCaller)
	s := b.session(id, key, extCaller)
	fill := func() int {
		var c candidates
		if code := s.call(browserext.Request{Op: browserext.OpCandidates, Origin: foreignURL}, &c); code != "" {
			t.Fatal(code)
		}
		return len(c.Items)
	}
	ask := func() *AgentApproval {
		w.askFor(t, m, agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 300,
			Purpose: "x"})
		w.clock.advance(agentSyncEvery)
		r, err := firstAgentRequest(b.b)
		must(t, err)
		return r
	}
	read := func() bool { return slices.Contains(b.app.s.agentVaults(), f.vault) }
	if n, r := fill(), ask(); n != 0 || r != nil || read() {
		t.Fatalf("%d candidates, request %+v", n, r)
	}
	waitingOf(t, b.desk, f.vault)
	must(t, b.b.AcceptVaultOwner(f.vault.String(), "mallory"))
	if n, r := fill(), ask(); n != 1 || r != nil || !read() {
		t.Fatalf("accepted: %d candidates, request %+v", n, r)
	}
}

// TestAcceptVaultRefusals (05 SH-11): the name is one the CLI takes too and names nobody else; the account accepted is
// the one shown; only a confirmed device accepts.
func TestAcceptVaultRefusals(t *testing.T) {
	w, x := paired(t)
	f, g := w.foreign("mallory"), w.foreign("eve")
	_, err := x.b.SyncNow()
	must(t, err)
	v := f.vault.String()
	waitingOf(t, x, f.vault)
	waitingOf(t, x, g.vault)
	for _, name := range []string{"", "two words", handle} {
		wantCode(t, x.b.AcceptVaultOwner(v, name), CodeInvalid)
	}
	wantCode(t, x.b.AcceptVaultOwner("zz", "m"), CodeNotFound)
	wantCode(t, x.b.AcceptVaultOwner(logs.NewID().String(), "m"), CodeNotFound)
	w.net.hideLog = f.mallory.acct()
	if err := x.b.AcceptVaultOwner(v, "m"); err == nil {
		t.Fatal("accepted without the owner's log")
	}
	w.net.hideLog = logs.ID{}
	x.app.s.offered[f.vault] = logs.AccountRef{Account: f.mallory.acct(), Genesis: crypto.Kid{1}}
	wantCode(t, x.b.AcceptVaultOwner(v, "m"), CodeKeyChanged)
	if ov, _ := x.b.GetOverview(); ov.Waiting != 2 {
		t.Fatalf("overview %+v", ov)
	}
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "odd", Tags: []string{devicelayer.TagContact}})
	_, err = x.b.SyncNow()
	must(t, err)
	if got := waitingOf(t, x, f.vault); got.OwnerName != "" { // a contact record without an account names nobody
		t.Fatalf("%+v", got)
	}
	must(t, x.b.AcceptVaultOwner(v, "m"))
	waitingOf(t, x, g.vault)
	wantCode(t, x.b.AcceptVaultOwner(g.vault.String(), "m"), CodeInvalid) // the name of the other account
	must(t, x.b.AcceptVaultOwner(g.vault.String(), "eve"))
	must(t, x.b.AcceptVaultOwner(g.vault.String(), "ignored")) // again: the account has its name
	if cs, _ := x.b.ListContacts(); len(cs) < 2 {
		t.Fatalf("contacts %+v", cs)
	}
	_, err = x.b.GetWaitingVaults("zz")
	wantCode(t, err, CodeNotFound)
	x.app.Lock()
	_, err = x.b.GetWaitingVaults("")
	wantCode(t, err, CodeLocked)
}

// TestAcceptedOnOtherDevice (05 SH-11, OI-327): the acceptance reaches the other own devices with the contact record, in
// both directions; a record without the genesis opens nothing.
func TestAcceptedOnOtherDevice(t *testing.T) {
	w, x := paired(t)
	f, g := w.foreign("mallory"), w.foreign("eve")
	bare := devicelayer.NewRecord(devicelayer.TagContact, "bare", map[string]string{
		devicelayer.LabelAccount: g.mallory.acct().String()})
	w.phone.put(w.phone.personal(), logs.NewID(), bare)
	w.phone.put(w.phone.personal(), logs.NewID(), devicelayer.NewContact("mallory", f.mallory.d.Log().Ref()))
	_, err := x.b.SyncNow()
	must(t, err)
	if _, used := x.app.s.vault(f.vault); !used || waitingOf(t, x, f.vault) != nil {
		t.Fatal("a vault of a contact accepted on the phone waits")
	}
	if _, used := x.app.s.vault(g.vault); used || waitingOf(t, x, g.vault) == nil {
		t.Fatal("a vault of an account that the phone only named is used")
	}

	h := w.foreign("ann")
	_, err = x.b.SyncNow()
	must(t, err)
	waitingOf(t, x, h.vault)
	must(t, x.b.AcceptVaultOwner(h.vault.String(), "ann"))
	if got := devicelayer.Contacts(plains(x.app.s.read(x.app.s.personal()))); !slices.Contains(got, h.mallory.d.Log().Ref()) {
		t.Fatalf("recorded contacts %+v", got)
	}
}

// TestWaitingVaultKinds (05 SH-11): the vault of an org that this device did not join is a claim of the server, a vault
// that cannot be checked says why, and vaults that grant nothing neither count nor hide a real one.
func TestWaitingVaultKinds(t *testing.T) {
	w, x := paired(t)
	m := w.account("mallory", "server")
	ref, err := m.eng.CreateOrg(w.ctx, m.d)
	must(t, err)
	vault := func(org *logs.ID) logs.ID {
		v, err := m.eng.CreateVault(w.ctx, m.d, logs.VaultShared, org)
		must(t, err)
		w.srv.SetRole(v, w.phone.acct(), "read")
		return v
	}
	for range maxWaiting + 2 {
		vault(nil) // grants alice nothing
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if ov, _ := x.b.GetOverview(); ov.Waiting != 0 || ov.MoreWaiting {
		t.Fatalf("overview %+v", ov)
	}
	ofOrg, f := vault(&ref.Org), w.foreign("eve")
	_, err = x.b.SyncNow()
	must(t, err)
	if ov, _ := x.b.GetOverview(); ov.Waiting != 2 {
		t.Fatalf("overview %+v", ov)
	}
	if got := waitingOf(t, x, ofOrg); got == nil || *got != (WaitingVault{ID: ofOrg.String(), Kind: "org", OwnerID: ref.Org.String()}) {
		t.Fatalf("org vault %+v", got)
	}
	wantCode(t, x.b.AcceptVaultOwner(ofOrg.String(), "mallory"), CodeNotFound)
	w.net.hideLog = f.vault
	if got := waitingOf(t, x, f.vault); got == nil || got.Kind != "problem" || got.Problem == nil || *got.Problem != "not-found" {
		t.Fatalf("withheld vault %+v", got)
	}
	w.net.hideLog = logs.ID{}
	// More real ones than a page: the next page goes on.
	for i := range maxWaiting {
		w.foreign("m" + string(rune('a'+i)))
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if ov, _ := x.b.GetOverview(); ov.Waiting != maxWaiting || !ov.MoreWaiting {
		t.Fatalf("overview %+v", ov)
	}
	n, after := 0, ""
	for {
		p, err := x.b.GetWaitingVaults(after)
		must(t, err)
		n += len(p.Vaults)
		if p.Next == nil {
			break
		}
		after = *p.Next
	}
	if n != maxWaiting+2 {
		t.Fatalf("%d vaults on the pages", n)
	}
}
