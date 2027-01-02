package vaultapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// waiting lets a new machine ask the account, as 'symbolon machine init' does.
func (w *world) waiting(t *testing.T, name string) *machine.Request {
	t.Helper()
	p, err := machine.Prepare(bytes.Repeat([]byte{4}, 32))
	must(t, err)
	r, err := p.Request(name)
	must(t, err)
	w.net.asking = append(w.net.asking, client.MachineRequest{Machine: r.Machine, Request: []byte(r.Encode())})
	return r
}

// token creates an item with a value an agent can use.
func (x *desk) token(vault, title string) string {
	x.w.t.Helper()
	value := "tok-123-not-a-secret"
	id, err := x.b.CreateItem(vault, ItemDraft{Type: "api-key", Title: title, Fields: []DraftField{{Kind: "api-key", Value: &value}}})
	must(x.w.t, err)
	return id
}

// TestRegisterAgent (23 AG-1, 05 MK-2): the app opens the window, shows the command, takes only the fingerprint of the waiting
// machine and writes a record that lists exactly what the user chose.
func TestRegisterAgent(t *testing.T) {
	w, x := paired(t)
	vault := w.phone.personal().String()
	command, err := x.b.OpenAgentWindow(false)
	must(t, err)
	_, err = x.b.CopyAgentCommand(false)
	must(t, err)
	if !w.net.window || !strings.HasPrefix(command, "symbolon machine init --server "+origin+" --account "+handle+" --trust ") ||
		x.clip.get() != command {
		t.Fatalf("command %q", command)
	}
	if list, err := x.b.GetWaitingMachines(); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("nobody waits: %v %v", list, err)
	}
	draft := AgentDraft{Name: " build ", VaultID: vault, ExpiresDays: 30, Secrets: []AgentSecretDraft{
		{Handle: "github", ItemID: x.token(vault, "GitHub"), Hosts: []string{" API.github.com", "a.example.org", "a.example.org"},
			WindowSeconds: 3600, Allow: []AgentRule{{Methods: []string{"POST", "GET", "GET"}, Path: " /b/**"}, {Methods: []string{"GET"}, Path: "/a"}}},
		{Handle: "db", ItemID: x.token(vault, "Datenbank"), Field: "api-key", Hosts: []string{"db.example.org"}, Plain: true, WindowSeconds: 60},
	}}
	wantCode(t, x.b.SaveAgent(draft), CodeNotFound) // no machine compared
	wantCode(t, x.b.SaveAgent(AgentDraft{Name: "build", VaultID: "x"}), CodeNotFound)

	r, other := w.waiting(t, "build-host"), w.waiting(t, "other")
	list, err := x.b.GetWaitingMachines()
	must(t, err)
	if !slices.Equal(list, []WaitingMachine{{r.Machine.String(), "build-host"}, {other.Machine.String(), "other"}}) {
		t.Fatalf("waiting %+v", list)
	}
	wantCode(t, x.b.CompareAgentMachine(r.Machine.String(), other.Fingerprint()), CodeInvalid)
	wantCode(t, x.b.CompareAgentMachine(r.Machine.String(), "x"), CodeInvalid)
	wantCode(t, x.b.CompareAgentMachine(logs.NewID().String(), r.Fingerprint()), CodeNotFound)
	wantCode(t, x.b.SaveAgent(draft), CodeNotFound)
	for range 2 {
		must(t, x.b.CompareAgentMachine(other.Machine.String(), other.Fingerprint()))
		must(t, x.b.CompareAgentMachine(r.Machine.String(), strings.ToLower(r.Fingerprint())))
		slices.Reverse(w.net.asking)
	}
	w.net.down = client.ErrUnavailable
	wantCode(t, x.b.CompareAgentMachine(r.Machine.String(), r.Fingerprint()), CodeUnavailable)
	_, err = x.b.GetWaitingMachines()
	wantCode(t, err, CodeUnavailable)
	_, err = x.b.OpenAgentWindow(false)
	wantCode(t, err, CodeUnavailable)
	w.net.down = nil

	bad := func(name string, change func(d *AgentDraft), want Code) {
		t.Helper()
		d := draft
		d.Secrets = slices.Clone(draft.Secrets)
		change(&d)
		if err := x.b.SaveAgent(d); codeOf(err) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad("no name", func(d *AgentDraft) { d.Name = " " }, CodeInvalid)
	bad("no end to keep but -2", func(d *AgentDraft) { d.ExpiresDays = -2 }, CodeInvalid)
	bad("too long", func(d *AgentDraft) { d.ExpiresDays = maxExpiresDays + 1 }, CodeInvalid)
	bad("no vault", func(d *AgentDraft) { d.VaultID = "x" }, CodeNotFound)
	bad("a second secret that is gone", func(d *AgentDraft) {
		gone := d.Secrets[0]
		gone.Handle, gone.ItemID = "gone", itemID(key{vault: x.app.s.vaults[0].id, item: logs.NewID()})
		d.Secrets = append(d.Secrets[:1:1], gone)
	}, CodeNotFound)
	bad("no secrets", func(d *AgentDraft) { d.Secrets = nil }, CodeInvalid)
	bad("no window", func(d *AgentDraft) { d.Secrets[0].WindowSeconds = 0 }, CodeInvalid)
	bad("no item", func(d *AgentDraft) { d.Secrets[0].ItemID = "x" }, CodeInvalid)
	bad("item of another vault", func(d *AgentDraft) { d.Secrets[0].ItemID = logs.NewID().String() + ":" + logs.NewID().String() }, CodeInvalid)
	bad("no item, no window", func(d *AgentDraft) { d.Secrets[0].ItemID, d.Secrets[0].WindowSeconds = "x", 0 }, CodeInvalid)
	bad("no field", func(d *AgentDraft) { d.Secrets[0].Field = "x" }, CodeInvalid)
	bad("no host", func(d *AgentDraft) { d.Secrets[0].Hosts = nil }, CodeInvalid)
	bad("twice", func(d *AgentDraft) { d.Secrets[1].Handle = "github" }, CodeInvalid)
	bad("a broker nobody set up", func(d *AgentDraft) { d.Secrets[0].BrokerID, d.Secrets[0].Role = logs.NewID().String(), "deploy" }, CodeInvalid)
	if n := len(w.srv.Session(w.phone.acct()).Machines()); n != 0 {
		t.Fatalf("%d machines registered for a refused draft", n)
	}

	after := w.net.unread(w.phone.personal())
	wantCode(t, x.b.SaveAgent(draft), CodeSavedUnread) // the agent is registered all the same
	after()
	_, err = x.b.SyncNow()
	must(t, err)
	if len(w.net.asking) != 1 || x.app.s.machine != nil {
		t.Fatal("the machine still waits")
	}
	agents, err := x.b.GetAgents()
	must(t, err)
	a := agents[0]
	if len(agents) != 1 || a.Name != "build" || a.State != "active" || a.Fingerprint != r.Fingerprint() || a.VaultID != vault ||
		a.ExpiresAt != *unixISO(w.now() + 30*24*60*60) || len(a.Secrets) != 2 {
		t.Fatalf("agents %+v", agents)
	}
	db, git := a.Secrets[0], a.Secrets[1]
	if db.Handle != "db" || !db.Plain || db.Field != "api-key" || db.WindowSeconds != 60 || git.Secret != "GitHub" || git.Plain ||
		git.Destination != "a.example.org, api.github.com" || git.Allow[0].Path != "/a" || git.Allow[1].Path != "/b/**" ||
		!slices.Equal(git.Allow[1].Methods, []string{"GET", "POST"}) {
		t.Fatalf("secrets %+v", a.Secrets)
	}
	wantCode(t, x.b.SaveAgent(draft), CodeNotFound) // the machine counts once

	r.Bundle = other.Bundle // the same machine with another key
	w.net.asking = []client.MachineRequest{{Machine: r.Machine, Request: []byte(r.Encode())}}
	wantCode(t, x.b.CompareAgentMachine(r.Machine.String(), other.Fingerprint()), CodeKeyChanged)
	must(t, x.b.Lock())
	copied := len(x.clip.history)
	_, err = x.b.CopyAgentCommand(false)
	wantCode(t, err, CodeLocked)
	if len(x.clip.history) != copied {
		t.Fatal("copied while locked")
	}
}

// noAnswer fails the answer to a waiting machine.
type noAnswer struct{ Conn }

func (noAnswer) CompleteMachineRequest(context.Context, logs.ID, []byte) error { return errInjected }

// TestRegisterAgentAgain: a registration that broke off is completed by repeating it, without a second record.
func TestRegisterAgentAgain(t *testing.T) {
	w, x := paired(t)
	vault := w.phone.personal().String()
	draft := AgentDraft{Name: "build", VaultID: vault, Secrets: []AgentSecretDraft{{Handle: "github", ItemID: x.token(vault, "GitHub"),
		Hosts: []string{"api.github.com"}, WindowSeconds: 3600}}}
	r := w.waiting(t, "build")
	for n := 1; ; n++ {
		must(t, x.b.CompareAgentMachine(r.Machine.String(), r.Fingerprint()))
		w.net.failAt = w.net.calls + n
		err := x.b.SaveAgent(draft)
		w.net.failAt = 0
		if err == nil || codeOf(err) == CodeSavedUnread {
			break
		}
		if n > 40 {
			t.Fatal(err)
		}
	}
	if len(w.net.asking) != 0 {
		t.Fatal("the machine still waits")
	}
	_, err := x.b.SyncNow()
	must(t, err)
	if list, err := x.b.GetAgents(); err != nil || len(list) != 1 || list[0].State != "active" {
		t.Fatalf("agents %+v %v", list, err)
	}

	// It breaks off after the record was written: only the vault of that record finishes it, with the same record.
	r2 := w.waiting(t, "second")
	must(t, x.b.CompareAgentMachine(r2.Machine.String(), r2.Fingerprint()))
	conn := x.app.s.conn
	x.app.s.conn = noAnswer{conn}
	wantCode(t, x.b.SaveAgent(draft), CodeUnknown)
	x.app.s.conn = conn
	other, err := x.b.CreateVault("Projekt", "shared", "")
	must(t, err)
	elsewhere := draft
	elsewhere.VaultID = other
	wantCode(t, x.b.SaveAgent(elsewhere), CodeInvalid)
	if len(w.net.asking) != 1 {
		t.Fatal("the machine waits no longer")
	}
	must(t, x.b.SaveAgent(draft))
	if list, err := x.b.GetAgents(); err != nil || len(list) != 2 || len(w.net.asking) != 0 {
		t.Fatalf("agents %+v %v", list, err)
	}
}

// TestChangeAgent: the app changes an agent's record in place, keeps what it does not show, and never takes over a record that
// another member of the vault wrote (AG-6).
func TestChangeAgent(t *testing.T) {
	f := newFamily(t)
	w := f.world
	m := w.agentOf(t)
	x := f.desk()
	x.pair()
	list, err := x.b.GetAgents()
	must(t, err)
	a := list[0]
	kid := m.Identity().Keys().Kid()
	k, err := parseItemID(a.ID)
	must(t, err)
	broker := func(handle, role string) items.AgentSecret {
		return items.AgentSecret{Handle: handle, Hosts: []string{"web.example.org"},
			Broker: &items.AgentBroker{Machine: items.ID{8}, Kid: kid[:], Role: role}}
	}
	old := *x.app.s.entries[k].plain.Agent
	old.Secrets, old.Expires = append([]items.AgentSecret{broker("db", "read")}, append(old.Secrets, broker("web", "deploy"))...), w.now()+100
	w.phone.put(k.vault, k.item, &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Notes: "Notiz", Agent: &old})
	_, err = x.b.SyncNow()
	must(t, err)

	brokerID := logs.ID{8}.String()
	draft := AgentDraft{AgentID: a.ID, Revision: a.Revision, Name: "neu", ExpiresDays: -1, Secrets: []AgentSecretDraft{
		{Handle: "web", BrokerID: brokerID, Role: "deploy", Hosts: []string{"web.example.org"}, WindowSeconds: 300},
		{Handle: "db", BrokerID: brokerID, Role: "read", Hosts: []string{"web.example.org"}, WindowSeconds: 300},
		{Handle: "forgejo", ItemID: a.Secrets[0].ItemID, Hosts: []string{"git.example.org"}, WindowSeconds: 600}}}
	wantCode(t, x.b.SaveAgent(draft), CodeChanged) // another device changed the record, and a sync brought it since
	if p := x.app.s.entries[k].plain; p.Title != "claude-ci" || len(p.Agent.Secrets) != len(old.Secrets) {
		t.Fatalf("overwritten %+v", p)
	}
	for _, draft.Revision = range []string{"", "~"} {
		wantCode(t, x.b.SaveAgent(draft), CodeChanged)
	}
	seen := func() {
		t.Helper()
		list, err := x.b.GetAgents()
		must(t, err)
		draft.Revision = list[0].Revision
	}
	seen()
	other := draft
	other.Secrets = []AgentSecretDraft{{Handle: "forgejo", BrokerID: brokerID, Role: "read", Hosts: []string{"web.example.org"}, WindowSeconds: 300}} // not a secret of a broker
	wantCode(t, x.b.SaveAgent(other), CodeInvalid)
	must(t, x.b.SaveAgent(draft))
	p := x.app.s.entries[k].plain
	if p.Title != "neu" || p.Notes != "Notiz" || p.Agent.Expires != old.Expires || !bytes.Equal(p.Agent.Kid, kid[:]) ||
		len(p.Agent.Secrets) != 3 || p.Agent.Secrets[1].Hosts[0] != "git.example.org" || p.Agent.Secrets[1].Window != 600 ||
		p.Agent.Secrets[0].Broker.Role != "read" || p.Agent.Secrets[2].Broker.Role != "deploy" {
		t.Fatalf("record %+v %+v", p, p.Agent)
	}
	for days, want := range map[int]uint64{maxExpiresDays: w.now() + maxExpiresDays*24*60*60, 0: 0} {
		draft.ExpiresDays = days
		seen()
		must(t, x.b.SaveAgent(draft))
		if e := x.app.s.entries[k].plain.Agent.Expires; e != want {
			t.Fatalf("%d days: expires %d", days, e)
		}
	}
	seen()
	after := w.net.unread(k.vault)
	wantCode(t, x.b.SaveAgent(draft), CodeSavedUnread)
	after()
	draft.AgentID = a.Secrets[0].ItemID
	wantCode(t, x.b.SaveAgent(draft), CodeInvalid)
	draft.AgentID = "x"
	wantCode(t, x.b.SaveAgent(draft), CodeNotFound)

	rec := *x.app.s.entries[k].plain.Agent
	rec.Kid = bytes.Repeat([]byte{1}, 32)
	for _, foreign := range []logs.ID{{1}, {255}} {
		f.bob.put(f.shared, foreign, &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Agent: &rec})
		_, err = x.b.SyncNow()
		must(t, err)
		seen, _ := x.app.s.eng.VaultState(f.shared).Lookup(items.ID(foreign))
		wantCode(t, x.b.SaveAgent(AgentDraft{AgentID: itemID(key{vault: f.shared, item: foreign}), Revision: logs.Hash(seen.Blob).String(),
			Name: "mein", Secrets: draft.Secrets[:2]}), CodeInvalid)
	}

	// Two own records for one machine (AG-6 d): neither can be changed, and a third one is not written.
	w.phone.put(k.vault, logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "zwei", Agent: x.app.s.entries[k].plain.Agent})
	_, err = x.b.SyncNow()
	must(t, err)
	draft.AgentID = itemID(k)
	if err := x.app.s.saveAgent(t.Context(), draft); !errors.Is(err, agent.ErrAmbiguous) {
		t.Fatalf("one of two records: %v", err)
	}
	draft.AgentID, draft.VaultID, draft.Secrets = "", k.vault.String(), draft.Secrets[2:]
	x.app.s.machine = &machine.Request{Machine: logs.ID(rec.ID), Bundle: m.Identity().Keys().Bundle()}
	if err := x.app.s.saveAgent(t.Context(), draft); !errors.Is(err, agent.ErrAmbiguous) {
		t.Fatalf("a third record: %v", err)
	}
}

// TestAgentChoices: every value an agent could get, with why it may not (AG-9, PX-12), and no value itself.
func TestAgentChoices(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	vault := x.app.s.personal()
	x.token(vault.String(), "GitHub")
	f.phone.put(vault, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "bank", TOTP: &items.TOTP{Secret: []byte("12345678901234567890")},
		Fields: []items.Field{{Kind: items.KindUsername, Value: "me"}, {Kind: items.KindPassword, Value: "kurz"},
			{Kind: items.KindHidden, Label: "PUK", Value: strings.Repeat("9", 20)}, {Kind: items.KindHidden, Label: "leer"},
			{Kind: items.KindHidden, Label: "16", Value: strings.Repeat("9", 16)}, {Kind: items.KindHidden, Label: "PUK", Value: "9"}}})
	f.phone.put(vault, logs.NewID(), &items.Plain{Type: items.TypeTOTP, Title: "Nur Code", TOTP: &items.TOTP{Secret: []byte("12345678901234567890")}})
	f.phone.put(vault, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Zettel"})
	f.phone.put(vault, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "weg", Trashed: 1})
	_, err := x.b.SyncNow()
	must(t, err)
	got, err := x.b.GetAgentChoices(vault.String())
	must(t, err)
	b, err := json.Marshal(got)
	must(t, err)
	for i := range got {
		got[i].ItemID = ""
	}
	if text := string(b); strings.Contains(text, "tok-123") || strings.Contains(text, "kurz") || strings.Contains(text, "9999") {
		t.Fatalf("a value: %s", text)
	}
	b, _ = json.Marshal(got)
	want := `[{"itemId":"","title":"bank","fields":[{"name":"","short":true},{"name":"username","short":true},` +
		`{"name":"password","short":true},{"name":"PUK","short":false},{"name":"16","short":false}],"totp":true,"foreign":false,"brokerId":"","broker":"","role":null},` +
		`{"itemId":"","title":"GitHub","fields":[{"name":"","short":false},{"name":"api-key","short":false}],"totp":false,"foreign":false,"brokerId":"","broker":"","role":null},` +
		`{"itemId":"","title":"Nur Code","fields":[],"totp":true,"foreign":false,"brokerId":"","broker":"","role":null}]`
	if string(b) != want {
		t.Fatalf("choices\n%s\nwant\n%s", b, want)
	}
	f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: "von Bob",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "tok-123-not-a-secret"}}})
	_, err = x.b.SyncNow()
	must(t, err)
	if got, err = x.b.GetAgentChoices(f.shared.String()); err != nil || len(got) != 2 || !got[0].Foreign || !got[1].Foreign {
		t.Fatalf("bob's: %+v %v", got, err)
	}
	// Only saving it in the editor checks it (04 IT-18), not the trash and not an older version.
	i := slices.IndexFunc(got, func(c AgentChoice) bool { return c.Title == "von Bob" })
	item := got[i].ItemID
	foreign := func(step string, err error, want bool) {
		t.Helper()
		must(t, err)
		got, err := x.b.GetAgentChoices(f.shared.String())
		must(t, err)
		if i := slices.IndexFunc(got, func(c AgentChoice) bool { return c.ItemID == item }); got[i].Foreign != want {
			t.Errorf("%s: foreign %v", step, !want)
		}
	}
	_, err = x.b.TrashItems([]string{item})
	must(t, err)
	foreign("restored", x.b.RestoreItem(item), true)
	d, err := x.b.GetItem(item)
	must(t, err)
	draft := ItemDraft{Type: items.TypeAPIKey, Title: "von Bob", Fields: []DraftField{{ID: ptr(d.Fields[0].ID), Kind: items.KindAPIKey}}}
	for _, draft.Versions = range []uint64{0, d.Versions - 1} {
		foreign("saved without the editor or on an older version", x.b.UpdateItem(item, draft), true)
		d, err = x.b.GetItem(item)
		must(t, err)
		draft.Fields[0].ID = ptr(d.Fields[0].ID)
	}
	draft.Versions = d.Versions
	foreign("saved", x.b.UpdateItem(item, draft), false)
	_, err = x.b.TrashItems([]string{item})
	must(t, err)
	foreign("own restored", x.b.RestoreItem(item), false)
	foreign("older version", x.b.RestoreVersion(item, 0), true)
	foreign("own older version", x.b.RestoreVersion(item, d.Versions), false)
	foreign("older version again", x.b.RestoreVersion(item, 0), true)
	// The personal copy of a draft: a check only with what the editor showed.
	d, err = x.b.GetItem(item)
	must(t, err)
	draft.Fields[0].ID = ptr(d.Fields[0].ID)
	for versions, want := range map[uint64]bool{d.Versions: false, d.Versions - 1: true, 0: true} {
		draft.Versions = versions
		id, err := x.b.SaveToPersonal(item, draft)
		must(t, err)
		got, err := x.b.GetAgentChoices(vault.String())
		must(t, err)
		if i := slices.IndexFunc(got, func(c AgentChoice) bool { return c.ItemID == id }); got[i].Foreign != want {
			t.Errorf("personal copy, %d versions shown: foreign %v", versions, !want)
		}
	}
	for _, id := range []string{"x", logs.NewID().String()} {
		_, err = x.b.GetAgentChoices(id)
		wantCode(t, err, CodeNotFound)
	}
	x.app.s.stopped = map[logs.ID]sync.Contradiction{vault: {}}
	_, err = x.b.GetAgentChoices(vault.String())
	wantCode(t, err, CodeNotFound)
}

// TestChangeAgentSecret: the phone changes one secret at a time and leaves the others as they are, also one whose item is
// gone. Nothing is written over a record that changed since.
func TestChangeAgentSecret(t *testing.T) {
	w, x := paired(t)
	w.agentOf(t)
	_, err := x.b.SyncNow()
	must(t, err)
	m := NewMobile(x.app)
	now := func() AgentView {
		t.Helper()
		list, err := x.b.GetAgents()
		must(t, err)
		return list[0]
	}
	a := now()
	before := a.Secrets
	item := x.token(a.VaultID, "GitHub")
	d := &AgentSecretDraft{Handle: "github", ItemID: item, Hosts: []string{"api.github.com"}, WindowSeconds: 900}
	must(t, m.ChangeAgentSecret(a.ID, a.Revision, "", d))
	for _, err := range []error{m.ChangeAgentSecret(a.ID, a.Revision, "github", nil), m.SetAgentExpiry(a.ID, a.Revision, 30)} {
		wantCode(t, err, CodeChanged)
	}
	a = now()
	if len(a.Secrets) != len(before)+1 || a.Name != "claude-ci" || a.ExpiresAt != "" {
		t.Fatalf("added %+v", a)
	}
	wantCode(t, m.ChangeAgentSecret(a.ID, a.Revision, "", d), CodeInvalid) // the handle is taken
	for _, h := range []string{"a", "zz"} {                                // no such secret, sorted before and after the others
		wantCode(t, m.ChangeAgentSecret(a.ID, a.Revision, h, nil), CodeInvalid)
	}
	wantCode(t, m.ChangeAgentSecret(a.ID, a.Revision, "github", &AgentSecretDraft{Handle: "github", ItemID: item, WindowSeconds: 900}),
		CodeInvalid) // no host
	wantCode(t, m.ChangeAgentSecret(a.ID, a.Revision, "github", &AgentSecretDraft{Handle: before[0].Handle, BrokerID: logs.NewID().String(), Role: "x", WindowSeconds: 900}), CodeInvalid)
	wantCode(t, m.ChangeAgentSecret("", "", "", d), CodeNotFound)
	wantCode(t, m.SetAgentExpiry(a.ID, a.Revision, maxExpiresDays+1), CodeInvalid)
	if now().Revision != a.Revision {
		t.Fatal("a refused change was written")
	}

	must(t, x.trash(before[0].ItemID)) // does not hold up a change of the other one
	gone := &AgentSecretDraft{Handle: "gone", ItemID: before[0].ItemID, Hosts: []string{"example.org"}, WindowSeconds: 900}
	if m.ChangeAgentSecret(a.ID, a.Revision, "", gone) == nil || now().Revision != a.Revision {
		t.Fatal("a new access to an item in the trash")
	}
	d.Handle, d.Hosts, d.Plain = "gh", append(d.Hosts, "github.com"), true
	must(t, m.ChangeAgentSecret(a.ID, a.Revision, "github", d))
	a = now()
	i := slices.IndexFunc(a.Secrets, func(s AgentSecretView) bool { return s.Handle == "gh" })
	if len(a.Secrets) != len(before)+1 || i < 0 || a.Secrets[i].Destination != "api.github.com, github.com" || !a.Secrets[i].Plain ||
		a.Secrets[i].WindowSeconds != 900 || slices.ContainsFunc(a.Secrets, func(s AgentSecretView) bool { return s.Handle == "github" }) {
		t.Fatalf("changed %+v", a.Secrets)
	}
	must(t, m.SetAgentExpiry(a.ID, a.Revision, 30))
	if a = now(); a.ExpiresAt == "" {
		t.Fatal("no end")
	}
	for _, s := range before {
		must(t, m.ChangeAgentSecret(a.ID, a.Revision, s.Handle, nil))
		a = now()
	}
	if len(a.Secrets) != 1 || a.Secrets[0].Handle != "gh" || a.ExpiresAt == "" {
		t.Fatalf("removed %+v", a)
	}
	wantCode(t, m.ChangeAgentSecret(a.ID, a.Revision, "gh", nil), CodeInvalid) // the last one
	must(t, m.SetAgentExpiry(a.ID, a.Revision, 0))
	if a = now(); a.ExpiresAt != "" {
		t.Fatal("still an end")
	}

	// Another device takes rights away and this one learns it from its own refused change: the second try, over what it
	// then shows, does not bring them back.
	k, err := parseItemID(a.ID)
	must(t, err)
	rec := *x.app.s.entries[k].plain.Agent
	rec.Secrets = slices.Clone(rec.Secrets)
	rec.Secrets[0].Hosts, rec.Secrets[0].Plain = []string{"github.com"}, false
	w.phone.put(k.vault, k.item, &items.Plain{Type: items.TypeAgent, Title: "neu", Agent: &rec})
	wantCode(t, m.SetAgentExpiry(a.ID, a.Revision, 30), CodeChanged)
	must(t, m.SetAgentExpiry(a.ID, now().Revision, 30))
	if a = now(); a.Name != "neu" || a.ExpiresAt == "" || a.Secrets[0].Plain || a.Secrets[0].Destination != "github.com" {
		t.Fatalf("rights came back: %+v", a)
	}
}
