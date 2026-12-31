package vaultapp

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const brokerRules = `{"v":1,"audience":"https://broker.example.org","issuers":[{"name":"idp","issuer":"https://idp.example.org",` +
	`"jwks_url":"https://idp.example.org/jwks"}],"ssh_cas":[{"name":"prod","key":"symbolon://broker/ssh-ca"}],"roles":[],"agent_roles":[` +
	`{"name":"web","ttl":"30m","ssh":{"ca":"prod","principals":["deploy"],"hosts":[{"name":"web-02.example.org","keys":["%[1]s"]},` +
	`{"name":"web-01.example.org","keys":["%[1]s"]}]}},` +
	`{"name":"idp","oauth2":{"token_url":"https://idp.example.org/token","client_id":"agent","client_secret":"symbolon://broker/x"}}]}`

func (x *desk) rules(vault, title, text string) string {
	x.w.t.Helper()
	id, err := x.b.CreateItem(vault, ItemDraft{Type: "api-key", Title: title, Fields: []DraftField{{Kind: "api-key", Value: &text}}})
	must(x.w.t, err)
	return id
}

// brokerDesk is a paired desk whose secrets vault "broker" has an SSH key and valid rules, and a machine that waits.
func brokerDesk(t *testing.T) (w *world, x *desk, vault string, r *machine.Request) {
	w, x = paired(t)
	vault, err := x.b.CreateVault("broker", "secrets", "")
	must(t, err)
	_, k := x.sshKeyItem("host")
	x.token(vault, "ssh-ca")
	x.rules(vault, brokerPolicy, fmt.Sprintf(brokerRules, k.AuthorizedKey("")))
	return w, x, vault, w.waiting(t, "broker")
}

func (x *desk) onlyBroker() BrokerView {
	x.w.t.Helper()
	list, err := x.b.GetBrokers()
	must(x.w.t, err)
	if len(list) != 1 {
		x.w.t.Fatalf("brokers %+v", list)
	}
	return list[0]
}

// TestSetUpBroker (22 BR-1, 05 MA-6): the command for the broker's host, the vaults it can be given, the grant and what the
// list says about it.
func TestSetUpBroker(t *testing.T) {
	w, x, vault, r := brokerDesk(t)
	command, err := x.b.OpenAgentWindow(true)
	must(t, err)
	_, err = x.b.CopyAgentCommand(true)
	must(t, err)
	if x.clip.get() != command || !strings.HasPrefix(command, "sudo -u symbolon-broker env SYMBOLON_HOME=/var/lib/symbolon-broker sh -c "+
		"'symbolon machine init --server "+origin+" ") || !strings.HasSuffix(command,
		" --name broker && symbolon machine accept --name broker' && sudo systemctl restart symbolon-broker") {
		t.Fatalf("command %q", command)
	}
	if list, err := x.b.GetBrokers(); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("no broker: %v %v", list, err)
	}
	shared, err := x.b.CreateVault("Haus", "shared", "")
	must(t, err)
	vaults, err := x.b.GetBrokerVaults()
	must(t, err)
	if len(vaults) != 1 || vaults[0].VaultID != vault || vaults[0].Vault != "broker" || len(vaults[0].Items) != 2 ||
		vaults[0].Items[0].Title != brokerPolicy || vaults[0].Items[1].Title != "ssh-ca" {
		t.Fatalf("vaults %+v", vaults)
	}
	wantCode(t, x.b.SaveBroker(vault), CodeNotFound) // no machine compared
	must(t, x.b.CompareAgentMachine(r.Machine.String(), r.Fingerprint()))
	for _, v := range []string{shared, w.phone.personal().String(), "x", ""} {
		wantCode(t, x.b.SaveBroker(v), CodeNotFound)
	}
	if n := len(w.srv.Session(w.phone.acct()).Machines()); n != 0 {
		t.Fatalf("%d machines registered for a refused vault", n)
	}
	waits := slices.Clone(w.net.asking)
	w.net.asking = nil
	wantCode(t, x.b.SaveBroker(vault), CodeNotFound) // it gave up meanwhile
	if list, err := x.b.GetBrokers(); err != nil || len(list) != 0 {
		t.Fatalf("a machine that does not wait: %+v %v", list, err)
	}
	w.net.asking = slices.Clone(waits)
	for i := 1; ; i++ { // whatever breaks off can be repeated, and the app does not call it done
		w.net.failAt = w.net.calls + i
		err := x.b.SaveBroker(vault)
		w.net.failAt = 0
		if err == nil {
			break
		}
		if len(w.net.asking) == 0 {
			t.Fatalf("call %d: %v, but the machine has its answer", i, err)
		}
	}
	id, _ := parseID(vault)
	epoch := x.app.s.eng.VaultLog(id).Epoch()
	w.net.asking = waits
	wantCode(t, x.b.SaveBroker(vault), CodeNotFound) // the comparison counts once
	wantCode(t, x.b.SaveBroker("x"), CodeNotFound)
	if x.app.s.eng.VaultLog(id).Epoch() != epoch {
		t.Fatal("granted twice")
	}
	w.net.asking = nil
	w.net.failAt = w.net.calls + 1
	if list, err := x.b.GetBrokers(); err == nil {
		t.Fatalf("without the server: %+v", list)
	}
	w.net.failAt = w.net.calls + 1
	if list, err := x.b.GetAgentChoices(vault); err == nil {
		t.Fatalf("choices without the server: %+v", list)
	}
	w.net.failAt = 0
	if len(w.net.asking) != 0 || len(w.srv.MachineEnvelopes(id, r.Machine)) != 1 {
		t.Fatal("the machine waits or has no key")
	}
	b := x.onlyBroker()
	if b.MachineID != r.Machine.String() || b.Fingerprint != r.Fingerprint() || b.VaultID != vault || !b.Active || !b.Valid ||
		b.PolicyID == "" || len(b.Items) != 2 || len(b.Roles) != 2 {
		t.Fatalf("broker %+v", b)
	}
	if ro := b.Roles[0]; ro.Name != "idp" || ro.SSH || ro.Hosts == nil || len(ro.Hosts) != 0 || ro.MaxSeconds != 900 {
		t.Fatalf("token role %+v", ro)
	}
	if ro := b.Roles[1]; ro.Name != "web" || !ro.SSH || ro.MaxSeconds != 1800 ||
		!slices.Equal(ro.Hosts, []string{"web-01.example.org", "web-02.example.org"}) {
		t.Fatalf("ssh role %+v", ro)
	}

	// The rules: another item with the title makes them ambiguous, one that the broker refuses gives nothing. Other vaults and
	// other items in the trash do not count.
	x.rules(w.phone.personal().String(), brokerPolicy, "{}")
	must(t, x.b.MoveToTrash(x.rules(vault, "alt", "{}")))
	if b := x.onlyBroker(); !b.Valid {
		t.Fatalf("not the only policy %+v", b)
	}
	second := x.rules(vault, brokerPolicy, "{}")
	if b := x.onlyBroker(); b.PolicyID != "" || b.Valid || len(b.Roles) != 0 {
		t.Fatalf("two policies %+v", b)
	}
	first := b.PolicyID
	must(t, x.b.MoveToTrash(first))
	if b := x.onlyBroker(); b.PolicyID != second || b.Valid || b.Roles == nil || len(b.Roles) != 0 {
		t.Fatalf("invalid policy %+v", b)
	}
	must(t, x.b.MoveToTrash(second))
	if b := x.onlyBroker(); b.PolicyID != "" || b.Valid {
		t.Fatalf("no policy %+v", b)
	}
	w.net.down = client.ErrUnavailable
	_, err = x.b.GetBrokers()
	wantCode(t, err, CodeUnavailable)
}

// TestAgentWithBroker (23 AG-17): an agent gets a role of the broker's rules, for its hosts only, with the key of the grant;
// a role that has left the rules stays as it is.
func TestAgentWithBroker(t *testing.T) {
	w, x, vault, r := brokerDesk(t)
	personal := w.phone.personal().String()
	must(t, x.b.CompareAgentMachine(r.Machine.String(), r.Fingerprint()))
	must(t, x.b.SaveBroker(vault))
	broker := r.Machine.String()

	choices, err := x.b.GetAgentChoices(personal)
	must(t, err)
	n := len(choices)
	if n < 2 || choices[n-1].BrokerID != broker || choices[n-1].Title != "web" || !choices[n-1].Role.SSH || choices[n-1].Fields == nil ||
		choices[n-1].Broker != "broker ("+r.Fingerprint()[:9]+")" ||
		choices[n-2].Role.Name != "idp" || slices.ContainsFunc(choices[:n-2], func(c AgentChoice) bool { return c.Role != nil }) {
		t.Fatalf("choices %+v", choices)
	}

	a := w.waiting(t, "agent")
	must(t, x.b.CompareAgentMachine(a.Machine.String(), a.Fingerprint()))
	ssh := AgentSecretDraft{Handle: "web", BrokerID: broker, Role: "web", Hosts: []string{"Web-01.example.org "}, WindowSeconds: 1800}
	token := AgentSecretDraft{Handle: "idp", BrokerID: broker, Role: "idp", Hosts: []string{"api.example.org"}, WindowSeconds: 900,
		Allow: []AgentRule{{Methods: []string{"GET"}, Path: "/**"}}}
	draft := func(s ...AgentSecretDraft) AgentDraft {
		return AgentDraft{Name: "build", VaultID: personal, Secrets: s}
	}
	for name, change := range map[string]func(s *AgentSecretDraft){
		"another host":     func(s *AgentSecretDraft) { s.Hosts = []string{"web-01.example.org", "db.example.org"} },
		"no host":          func(s *AgentSecretDraft) { s.Hosts = nil },
		"another role":     func(s *AgentSecretDraft) { s.Role = "db" },
		"another machine":  func(s *AgentSecretDraft) { s.BrokerID = a.Machine.String() },
		"a lower id":       func(s *AgentSecretDraft) { s.BrokerID = strings.Repeat("0", 32) },
		"a higher id":      func(s *AgentSecretDraft) { s.BrokerID = strings.Repeat("f", 32) },
		"longer than role": func(s *AgentSecretDraft) { s.WindowSeconds = 1801 },
		"no window":        func(s *AgentSecretDraft) { s.WindowSeconds = 0 },
		"negative window":  func(s *AgentSecretDraft) { s.WindowSeconds = -300 },
		"rules for an SSH": func(s *AgentSecretDraft) { s.Allow = token.Allow },
	} {
		s := ssh
		change(&s)
		if err := x.b.SaveAgent(draft(token, s)); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	must(t, x.b.SaveAgent(draft(ssh, token)))
	agents, err := x.b.GetAgents()
	must(t, err)
	if s := agents[0].Secrets; len(s) != 2 || s[0].Handle != "idp" || s[0].BrokerID != broker || s[0].SSH || s[1].BrokerID != broker ||
		!s[1].SSH || s[1].Secret != "web" || s[1].Destination != "web-01.example.org" || s[1].WindowSeconds != 1800 {
		t.Fatalf("secrets %+v", s)
	}
	k, err := parseItemID(agents[0].ID)
	must(t, err)
	kid := r.Bundle.Kid()
	if got := x.app.s.entries[k].plain.Agent.Secrets[1].Broker; got.Machine != items.ID(r.Machine) || !slices.Equal(got.Kid, kid[:]) ||
		got.Role != "web" || !got.SSH {
		t.Fatalf("broker %+v", got)
	}

	// A change of what the record has is checked against the rules as well.
	edit := func(change func(s *AgentSecretDraft)) AgentDraft {
		s := ssh
		change(&s)
		return AgentDraft{AgentID: agents[0].ID, Revision: agents[0].Revision, Name: "build", ExpiresDays: -1, Secrets: []AgentSecretDraft{s}}
	}
	for _, change := range []func(s *AgentSecretDraft){
		func(s *AgentSecretDraft) { s.Hosts = []string{"db.example.org"} }, func(s *AgentSecretDraft) { s.WindowSeconds = 3600 },
	} {
		wantCode(t, x.b.SaveAgent(edit(change)), CodeInvalid)
	}
	must(t, x.b.SaveAgent(edit(func(s *AgentSecretDraft) { s.WindowSeconds = 300 })))
	agents, err = x.b.GetAgents()
	must(t, err)
	must(t, x.b.SaveAgent(edit(func(*AgentSecretDraft) {})))
	agents, err = x.b.GetAgents()
	must(t, err)

	// The rules are gone: what the record has stays, nothing new.
	must(t, x.b.MoveToTrash(x.onlyBroker().PolicyID))
	for _, change := range []func(s *AgentSecretDraft){
		func(s *AgentSecretDraft) { s.Handle = "web2" }, func(s *AgentSecretDraft) { s.Handle = "a" },
		func(s *AgentSecretDraft) { s.Role = "idp" }, func(s *AgentSecretDraft) { s.Role = "zz" }, func(s *AgentSecretDraft) { s.BrokerID = "0" },
		func(s *AgentSecretDraft) { s.BrokerID = a.Machine.String() }, func(s *AgentSecretDraft) { s.WindowSeconds = 300 },
		func(s *AgentSecretDraft) { s.Hosts = []string{"web-02.example.org"} },
	} {
		wantCode(t, x.b.SaveAgent(edit(change)), CodeInvalid)
	}
	must(t, x.b.SaveAgent(edit(func(*AgentSecretDraft) {})))
	if got := x.app.s.entries[k].plain.Agent.Secrets; len(got) != 1 || !got[0].SSH() {
		t.Fatalf("kept %+v", got)
	}
}

// TestRemoveBroker (05 MA-5): the server stops the machine first, the vault gets a new key, and a removal that broke off can be
// repeated. An agent is no broker.
func TestRemoveBroker(t *testing.T) {
	w, x, first, r := brokerDesk(t)
	_, err := x.b.CreateVault("andere", "secrets", "")
	must(t, err)
	vaults, err := x.b.GetBrokerVaults()
	must(t, err)
	other, vault := vaults[0].VaultID, vaults[1].VaultID
	if vault != first {
		_, k := x.sshKeyItem("host 2")
		x.rules(vault, brokerPolicy, fmt.Sprintf(brokerRules, k.AuthorizedKey("")))
	}
	must(t, x.b.CompareAgentMachine(r.Machine.String(), r.Fingerprint()))
	must(t, x.b.SaveBroker(vault))
	id, _ := parseID(vault)
	otherID, _ := parseID(other)
	epoch, still := x.app.s.eng.VaultLog(id).Epoch(), x.app.s.eng.VaultLog(otherID).Epoch()
	for _, m := range []string{"x", logs.NewID().String()} {
		wantCode(t, x.b.RemoveBroker(m), CodeNotFound)
	}
	offered := func() bool {
		t.Helper()
		choices, err := x.b.GetAgentChoices(vault)
		must(t, err)
		return slices.ContainsFunc(choices, func(c AgentChoice) bool { return c.Role != nil })
	}
	if !offered() {
		t.Fatal("setup: no roles")
	}
	w.srv.SetRole(id, w.phone.acct(), memserver.RoleRead) // the server refuses the new key
	if x.b.RemoveBroker(r.Machine.String()) == nil {
		t.Fatal("removed without a new key")
	}
	if b := x.onlyBroker(); b.Active {
		t.Fatal("the server still accepts the machine")
	}
	if offered() {
		t.Fatal("a removed broker is offered")
	}
	w.srv.SetRole(id, w.phone.acct(), memserver.RoleAdmin)
	must(t, x.b.RemoveBroker(r.Machine.String()))
	if list, err := x.b.GetBrokers(); err != nil || len(list) != 0 {
		t.Fatalf("brokers %+v %v", list, err)
	}
	if e := x.app.s.eng.VaultLog(id).Epoch(); e <= epoch {
		t.Fatalf("epoch %d after %d", e, epoch)
	}
	if e := x.app.s.eng.VaultLog(otherID).Epoch(); e != still {
		t.Fatal("a vault that the machine never read got a new key")
	}
	wantCode(t, x.b.RemoveBroker(r.Machine.String()), CodeNotFound)
}

// TestStoppedBroker (04 HD-11): a vault whose log and items contradict each other takes no broker, and what it says about
// one gives no agent anything new. The broker stays in the list, so that it can be removed.
func TestStoppedBroker(t *testing.T) {
	w, x, vault, r := brokerDesk(t)
	must(t, x.b.CompareAgentMachine(r.Machine.String(), r.Fingerprint()))
	must(t, x.b.SaveBroker(vault))
	a := w.waiting(t, "agent")
	must(t, x.b.CompareAgentMachine(a.Machine.String(), a.Fingerprint()))
	id, _ := parseID(vault)
	x.app.s.stopped = map[logs.ID]sync.Contradiction{id: {}, w.phone.personal(): {}}
	if vaults, err := x.b.GetBrokerVaults(); err != nil || len(vaults) != 0 {
		t.Fatalf("vaults %+v %v", vaults, err)
	}
	delete(x.app.s.stopped, w.phone.personal())
	personal := w.phone.personal().String()
	choices, err := x.b.GetAgentChoices(personal)
	must(t, err)
	if slices.ContainsFunc(choices, func(c AgentChoice) bool { return c.Role != nil }) {
		t.Fatalf("choices %+v", choices)
	}
	wantCode(t, x.b.SaveAgent(AgentDraft{Name: "build", VaultID: personal, Secrets: []AgentSecretDraft{{Handle: "web",
		BrokerID: r.Machine.String(), Role: "web", Hosts: []string{"web-01.example.org"}, WindowSeconds: 300}}}), CodeInvalid)
	x.onlyBroker()
}

// TestForeignBroker (05 MA-6, 23 AG-17): a member of a shared vault grants a machine and writes rules there. Nothing of it
// counts as a broker of this account, which never compared the machine.
func TestForeignBroker(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	_, k := x.sshKeyItem("host")
	m := f.bob.grantMachine(f.shared)
	f.srv.RegisterAgent(m, f.phone.acct(), crypto.GenerateAuthorityKeys().Bundle()) // the server plays along
	f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: brokerPolicy,
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: fmt.Sprintf(brokerRules, k.AuthorizedKey(""))}}})
	_, err := x.b.SyncNow()
	must(t, err)
	if x.access(f.shared.String()).Machines != 1 {
		t.Fatal("setup: no machine in the shared vault")
	}
	if list, err := x.b.GetBrokers(); err != nil || len(list) != 0 {
		t.Fatalf("brokers %+v %v", list, err)
	}
	personal := f.phone.personal().String()
	choices, err := x.b.GetAgentChoices(personal)
	must(t, err)
	if slices.ContainsFunc(choices, func(c AgentChoice) bool { return c.Role != nil }) {
		t.Fatalf("choices %+v", choices)
	}
	a := f.waiting(t, "agent")
	must(t, x.b.CompareAgentMachine(a.Machine.String(), a.Fingerprint()))
	wantCode(t, x.b.SaveAgent(AgentDraft{Name: "build", VaultID: personal, Secrets: []AgentSecretDraft{{Handle: "web",
		BrokerID: m.String(), Role: "web", Hosts: []string{"web-01.example.org"}, WindowSeconds: 300}}}), CodeInvalid)
	wantCode(t, x.b.RemoveBroker(m.String()), CodeNotFound)
}
