package vaultapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// mover is a family whose app holds the personal items Mail and A.
type mover struct {
	*family
	*desk
	pv logs.ID
}

func newMover(t *testing.T) *mover {
	m := &mover{family: newFamily(t)}
	m.pv = m.phone.personal()
	for _, title := range []string{"Mail", "A"} {
		m.note(m.phone, m.pv, title)
	}
	m.desk = m.family.desk()
	m.pair()
	return m
}

// carol is another member of bob's org.
func (m *mover) carol() *other {
	c, org := m.account("carol", "carol-phone"), m.bob.eng.State().Orgs[0].Org.Org
	inv, err := m.bob.eng.Invite(m.ctx, org)
	must(m.t, err)
	must(m.t, c.eng.JoinOrg(m.ctx, inv))
	_, err = m.bob.eng.SyncOrg(m.ctx, org)
	must(m.t, err)
	must(m.t, m.bob.eng.AddMember(m.ctx, m.bob.d, org, c.acct()))
	return c
}

func (m *mover) note(o *other, v logs.ID, title string) string {
	id := logs.NewID()
	o.put(v, id, &items.Plain{Type: items.TypeNote, Title: title})
	return itemID(key{vault: v, item: id})
}

func (m *mover) synced() {
	m.t.Helper()
	_, err := m.b.SyncNow()
	must(m.t, err)
}

func (m *mover) idsOf(titles ...string) []string {
	out := make([]string, 0, len(titles))
	for _, title := range titles {
		out = append(out, m.idOf(title))
	}
	return out
}

// target plans and returns what the plan says of a vault.
func (m *mover) target(v logs.ID, move bool, ids ...string) TransferTarget {
	m.t.Helper()
	p, err := m.b.PlanTransfer(ids, move)
	must(m.t, err)
	i := slices.IndexFunc(p.Targets, func(x TransferTarget) bool { return x.VaultID == v.String() })
	if i < 0 {
		m.t.Fatalf("%s is no target of %+v", v, p)
	}
	return p.Targets[i]
}

func stays(l Leaving) string {
	out := make([]string, 0, len(l.Stays))
	for _, i := range l.Stays {
		out = append(out, i.Title+" "+i.Reason)
	}
	return strings.Join(out, ", ")
}

// places says where the items of a result are.
func (m *mover) places(r TransferResult) string {
	out := make([]string, 0, len(r.Items))
	for _, i := range r.Items {
		k, _ := parseItemID(i.ID)
		s := m.app.s.titleOf(k) + " " + i.Place
		if i.Open {
			s += " open"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// wantTitles compares the titles of the live items of a vault.
func (m *mover) wantTitles(v logs.ID, want string) {
	m.t.Helper()
	list, err := m.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: v.String()}})
	must(m.t, err)
	titles := make([]string, 0, len(list))
	for _, i := range list {
		titles = append(titles, i.Title)
	}
	if got := strings.Join(titles, ", "); got != want {
		m.t.Errorf("%s holds %q, want %q", v, got, want)
	}
}

// TestRule_MV8_Plan: the plan names who reads the target and who loses the items, whose vault it is, what stays and why, and what
// has to be set up again, and asks the server nothing.
func TestRule_MV8_Plan(t *testing.T) {
	m := newMover(t)
	m.agentOf(t)
	must(t, m.phone.eng.SyncVaultLog(m.ctx, m.secrets))
	m.phone.grantMachine(m.secrets)
	carol := m.carol()
	own := m.bob.vault(nil, "Carols", sync.Share{Account: m.phone.acct(), Role: logs.RoleAdmin})
	must(t, m.bob.eng.Grant(m.ctx, m.bob.d, own, []sync.Share{{Account: carol.acct(), Role: logs.RoleRead, Until: m.now() + 86400}}))
	m.sshKeyItem("server")
	m.synced()
	must(t, m.b.SetItemAutoType(m.idOf("Mail"), "{PASSWORD}"))
	bob := m.app.s.personName(m.bob.acct())
	team := m.app.s.orgName(m.bob.eng.State().Orgs[0].Org.Org)

	calls := m.net.calls
	got := m.target(m.shared, true, m.idsOf("Mail", "forgejo token", "server", "DB_PASSWORD", "WLAN Familie")...)
	if m.net.calls != calls {
		t.Errorf("%d requests", m.net.calls-calls)
	}
	if got.Name != "Familie" || got.Owner != bob || got.OfOrg || got.Blocked != "" || got.NoReturn || got.Until != nil ||
		!slices.Equal(got.Readers, []VaultReader{{m.bob.acct().String(), bob}}) || got.Machines != 0 ||
		!slices.Equal(got.Shown, []string{m.bob.acct().String()}) || stays(got.Leaving) != "WLAN Familie there" || len(got.Losers) != 0 ||
		!reflect.DeepEqual(got.Sources, []SourceVault{{m.pv.String(), "Persönlich", 3}, {m.secrets.String(), "prod", 1}}) ||
		!reflect.DeepEqual(got.Setup, []SetupAgain{{"agent", "claude-ci"}, {"auto-type", "Mail"}, {"ssh-key", "server"}, {"machines", "prod"}}) ||
		!reflect.DeepEqual(got.Steps, [][]string{m.idsOf("Mail", "forgejo token", "server"), m.idsOf("DB_PASSWORD")}) {
		t.Errorf("into the family: %+v", got)
	}
	// Nobody has to set up an agent again that asks for something else, goes through a broker or is in the trash.
	if got = m.target(m.shared, true, m.idOf("Mail")); !reflect.DeepEqual(got.Setup, []SetupAgain{{"auto-type", "Mail"}}) {
		t.Errorf("setup %+v", got.Setup)
	}
	if b, err := json.Marshal(got); err != nil || strings.Count(string(b), "null") != 1 || got.Until != nil { // the apps expect lists
		t.Errorf("%s, %v", b, err)
	}
	if got = m.target(own, true, m.idOf("Mail")); got.Until != nil {
		t.Errorf("the end of carol's access: %v", *got.Until)
	}
	token, err := m.app.s.item(m.idOf("forgejo token"))
	must(t, err)
	agents, err := m.b.GetAgents()
	must(t, err)
	a, err := m.app.s.item(agents[0].ID)
	must(t, err)
	viaBroker := *a.plain
	viaBroker.Agent = &items.AgentRecord{Secrets: []items.AgentSecret{{Item: items.ID(token.item), Broker: &items.AgentBroker{}}}}
	elsewhere := key{m.shared, a.item}
	for _, e := range []*entry{token, a} {
		if releases(&entry{key: a.key, plain: &viaBroker}, e) || releases(&entry{key: elsewhere, plain: a.plain}, e) || releases(a, e) != (e == token) {
			t.Errorf("releases %s", e.plain.Title)
		}
	}
	must(t, m.trash(agents[0].ID))
	must(t, m.trash(m.idOf("A")))
	if got = m.target(m.shared, true, m.idOf("forgejo token")); len(got.Setup) != 0 {
		t.Errorf("setup %+v", got.Setup)
	}
	got = m.target(m.secrets, false, m.idsOf("WLAN Familie")...)
	if got.Owner != "" || len(got.Readers) != 0 || got.Machines != 1 || len(got.Shown) != 1 || len(got.Losers)+len(got.Setup) != 0 {
		t.Errorf("a copy for a machine: %+v", got)
	}
	got = m.target(m.teamVlt, true, m.idOf("Mail"))
	if got.Owner != team || !got.OfOrg || got.Blocked != staysReadOnly || len(got.Steps) != 0 {
		t.Errorf("a vault to read: %+v", got)
	}
	// Carol loses what bob keeps, and only for the items that go.
	m.note(m.bob, own, "B")
	m.synced()
	if got = m.target(m.shared, true, m.idOf("B")); !slices.Equal(got.Losers, []string{m.app.s.personName(carol.acct())}) {
		t.Errorf("losers %v", got.Losers)
	}
	if got = m.target(m.pv, true, m.idsOf("WLAN Familie", "B")...); len(got.Losers) != 2 {
		t.Errorf("losers %v", got.Losers)
	}
	teamItem := m.idOf("WLAN ")
	if got = m.target(m.pv, true, m.idOf("B"), teamItem); stays(got.Leaving) != "WLAN  read-only" {
		t.Errorf("mixed: %+v", got)
	}
	for _, move := range []bool{true, false} {
		p, err := m.b.PlanTransfer([]string{teamItem}, move)
		must(t, err)
		if !p.ReadOnly || slices.ContainsFunc(p.Targets, func(x TransferTarget) bool { return x.VaultID == m.teamVlt.String() }) {
			t.Errorf("only to read: %+v", p)
		}
		if got = m.target(m.pv, move, teamItem); got.Blocked != "" || len(got.Steps) != 1 { // it can still be copied
			t.Errorf("only to read: %+v", got)
		}
	}
	if got = m.target(m.pv, true, teamItem, m.idOf("Mail")); got.Blocked != staysReadOnly {
		t.Errorf("blocked %q", got.Blocked)
	}
	_, err = m.b.PlanTransfer([]string{"nope"}, true)
	wantCode(t, err, CodeNotFound)
	_, err = m.b.PlanTrash(nil)
	wantCode(t, err, CodeNotFound)
	m.app.s.local = errEarly
	_, err = m.b.PlanTransfer(m.idsOf("Mail"), true)
	wantCode(t, err, CodeUnavailable)
	_, err = m.b.PlanTrash(m.idsOf("Mail"))
	wantCode(t, err, CodeUnavailable)
}

// TestRule_MV6_Plan: an org that forbids exports keeps its items, a grant with an end says when, and what this client does not
// understand stays.
func TestRule_MV6_Plan(t *testing.T) {
	m := newMover(t)
	org := m.bob.eng.State().Orgs[0].Org.Org
	p := logs.DefaultPolicy()
	p.Export = false
	_, err := m.bob.eng.SetPolicy(m.ctx, m.bob.d, org, p)
	must(t, err)
	until := m.now() + 86400
	v := m.bob.vault(&org, "Firma", sync.Share{Account: m.phone.acct(), Role: logs.RoleWrite, Until: until})
	m.synced()
	got := m.target(v, true, m.idOf("Mail"))
	if !got.NoReturn || got.Until == nil || *got.Until != iso(time.Unix(int64(until), 0)) || got.Blocked != "" {
		t.Errorf("into the org: %+v", got)
	}
	if got = m.target(m.pv, false, m.idOf("WLAN Firma")); got.Blocked != staysNoCopies {
		t.Errorf("out of the org: %+v", got)
	}
	e, err := m.app.s.item(m.idOf("A"))
	must(t, err)
	odd := *e
	odd.plain = &items.Plain{}
	m.app.s.entries[e.key] = &odd
	id := itemID(e.key)
	if got = m.target(m.shared, true, id); got.Blocked != staysUnsupported {
		t.Errorf("unsupported: %+v", got)
	}
	trash, err := m.b.PlanTrash([]string{id, m.idOf("Mail"), m.idOf("WLAN Familie")})
	must(t, err)
	if len(trash.Stays) != 1 || trash.Stays[0].Reason != staysUnsupported || len(trash.Items) != 2 || len(trash.Losers) != 1 {
		t.Errorf("trash: %+v", trash)
	}
	r, err := m.b.TrashItems([]string{id, m.idOf("Mail")})
	if err != nil || len(r.Kept) != 1 || r.Kept[0].Code != string(CodeNotFound) {
		t.Errorf("trash: %+v, %v", r, err)
	}
}

// TestTransfer: a move takes the star along and the SSH key out of the agent, the same again finds the copy, and a copy leaves
// everything.
func TestTransfer(t *testing.T) {
	m := newMover(t)
	must(t, m.star(true, "Mail"))
	starred := func(v logs.ID) {
		t.Helper()
		m.wantFavorites("Mail")
		if list, err := m.b.ListItems(ListQuery{Scope: ListScope{Kind: "favorites"}}); err != nil || list[0].VaultID != v.String() {
			t.Errorf("the star: %+v, %v", list, err)
		}
	}
	ids := m.idsOf("Mail", "A")
	to := m.target(m.shared, false, ids...)
	r, err := m.b.TransferItems(to.Steps[0], to.VaultID, false, to.Shown)
	if err != nil || m.places(r) != "Mail target, A target" || r.Code != "" || !r.Retry {
		t.Fatalf("copy: %+v, %v", r, err)
	}
	starred(m.pv)
	m.wantTitles(m.pv, "A, Mail")
	calls := m.net.calls
	r, err = m.b.TransferItems(to.Steps[0], to.VaultID, true, to.Shown)
	if err != nil || m.places(r) != "Mail target, A target" || m.net.calls == calls {
		t.Fatalf("move: %+v, %v", r, err)
	}
	m.wantTitles(m.pv, "")
	m.wantTitles(m.shared, "A, Mail, WLAN Familie")
	starred(m.shared)
	for _, c := range []struct {
		ids  []string
		to   string
		code Code
	}{
		{m.idsOf("Mail", "DB_PASSWORD"), m.pv.String(), CodeInvalid},
		{m.idsOf("Mail"), m.shared.String(), CodeInvalid},
		{m.idsOf("Mail"), "nope", CodeChanged}, // a vault that is gone
	} {
		_, err := m.b.TransferItems(c.ids, c.to, true, nil)
		wantCode(t, err, c.code)
	}
	// The items are in the trash by now, and the step goes on with the others.
	calls = m.net.calls
	r, err = m.b.TransferItems(append(ids, "nope"), to.VaultID, true, to.Shown)
	if err != nil || m.places(r) != "Mail gone, A gone, 00000000 gone" || r.Code != "" || m.net.calls != calls {
		t.Errorf("%+v, %v", r, err)
	}
	m.note(m.phone, m.pv, "B")
	m.synced()
	r, err = m.b.TransferItems(append(m.idsOf("B"), ids[0]), to.VaultID, true, to.Shown)
	if err != nil || m.places(r) != "Mail gone, B target" {
		t.Errorf("%+v, %v", r, err)
	}
	id, _ := m.sshKeyItem("server")
	must(t, m.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	c := m.dial()
	before := c.identities()
	_, err = m.b.TransferItems([]string{id}, to.VaultID, true, to.Shown)
	if must(t, err); before != 1 || c.identities() != 0 {
		t.Errorf("%d keys before, %d after", before, c.identities())
	}
}

// TestRule_MV8_Changed: a reader that the plan did not show stops the step before anything is written, and so does the end of the
// right to write, which the app then knows. The star stays.
func TestRule_MV8_Changed(t *testing.T) {
	m := newMover(t)
	must(t, m.star(true, "Mail"))
	to := m.target(m.shared, true, m.idOf("Mail"))
	carol := m.carol()
	must(t, m.bob.eng.Grant(m.ctx, m.bob.d, m.shared, []sync.Share{{Account: carol.acct(), Role: logs.RoleRead}}))
	heads := m.heads(m.shared)
	for _, move := range []bool{false, true} {
		r, err := m.b.TransferItems(to.Steps[0], to.VaultID, move, to.Shown)
		if err != nil || r.Code != string(CodeChanged) || r.Retry || m.places(r) != "Mail source open" || m.heads(m.shared) != heads {
			t.Fatalf("%+v, %v", r, err)
		}
		m.wantFavorites("Mail")
	}
	again := m.target(m.shared, true, m.idOf("Mail"))
	if len(again.Readers) != 2 || len(again.Shown) != 2 {
		t.Fatalf("the new plan: %+v", again)
	}
	m.bob.demotes(m.shared, m.phone.acct())
	r, err := m.b.TransferItems(to.Steps[0], to.VaultID, true, again.Shown)
	if err != nil || r.Code != string(CodeWriteLost) || r.Retry {
		t.Fatalf("%+v, %v", r, err)
	}
	if got := m.target(m.shared, true, m.idOf("Mail")); got.Blocked != staysReadOnly {
		t.Errorf("still offered: %+v", got)
	}
}

// TestRule_MV6_StoppedVault: the items of a stopped vault are copied to a vault of one's own, and not without the user knowing it.
func TestRule_MV6_StoppedVault(t *testing.T) {
	m := newMover(t)
	m.synced()
	before := m.target(m.pv, false, m.idOf("WLAN Familie"))
	m.contradicts(m.desk, "Neu")
	r, err := m.b.TransferItems(before.Steps[0], before.VaultID, false, before.Shown)
	if err != nil || r.Code != string(CodeChanged) || m.places(r) != "WLAN Familie source open" {
		t.Fatalf("%+v, %v", r, err)
	}
	if got := m.target(m.pv, true, m.idsOf("Mail", "WLAN Familie")...); got.Blocked != staysStopped {
		t.Errorf("move: %+v", got)
	}
	if got := m.target(m.shared, false, m.idsOf("Mail", "WLAN Familie")...); got.Blocked != staysStopped {
		t.Errorf("into it: %+v", got)
	}
	again := m.target(m.pv, false, m.idOf("WLAN Familie"))
	if !slices.Equal(again.Shown, []string{m.shared.String()}) {
		t.Fatalf("plan %+v", again)
	}
	r, err = m.b.TransferItems(again.Steps[0], again.VaultID, false, again.Shown)
	if err != nil || r.Code != "" || m.places(r) != "WLAN Familie target" {
		t.Fatalf("%+v, %v", r, err)
	}
	m.wantTitles(m.pv, "A, Mail, WLAN Familie")
	p, err := m.b.PlanTrash(m.idsOf("Neu", "Mail"))
	if err != nil || stays(p.Leaving) != "Neu stopped" {
		t.Errorf("trash: %+v, %v", p, err)
	}
}

// TestTransferAttachment: an item with attachments is a step of its own. Once its copy may exist, nothing offers the step again
// (04 MV-4). A full server is named, and trying again does not help there.
func TestTransferAttachment(t *testing.T) {
	m := newMover(t)
	m.dt.openPath = filepath.Join(t.TempDir(), "a.txt")
	must(t, os.WriteFile(m.dt.openPath, bytes.Repeat([]byte("x"), 100), 0o600))
	_, err := m.b.AddAttachment(m.idOf("Mail"))
	must(t, err)
	to := m.target(m.shared, true, m.idsOf("A", "Mail")...)
	if !reflect.DeepEqual(to.Steps, [][]string{m.idsOf("Mail"), m.idsOf("A")}) {
		t.Fatalf("steps %v", to.Steps)
	}
	m.net.onPutHead = func() { m.net.down = client.ErrUnavailable }
	r, err := m.b.TransferItems(to.Steps[0], to.VaultID, true, to.Shown)
	m.net.onPutHead, m.net.down = nil, nil
	if err != nil || r.Code != string(CodeSavedUnread) || m.places(r) != "Mail unknown" {
		t.Fatalf("%+v, %v", r, err)
	}
	// Without attachments the same step finds the copy.
	m.net.onPutHead = func() { m.net.down = client.ErrUnavailable }
	for _, want := range []string{"A unknown open", "A both open"} {
		r, err = m.b.TransferItems(to.Steps[1], to.VaultID, true, to.Shown)
		if err != nil || m.places(r) != want {
			t.Fatalf("%+v, %v; want %s", r, err, want)
		}
		m.net.onPutHead, m.net.down, m.net.noHeads = nil, nil, m.pv
	}
	mail := m.idsOf("Mail")
	if r, err = m.b.TransferItems(mail, m.secrets.String(), false, m.target(m.secrets, false, mail...).Shown); err != nil || m.places(r) != "Mail target" {
		t.Errorf("%+v, %v", r, err)
	}
	for err, want := range map[error]bool{nil: true, client.ErrUnavailable: true, client.ErrStorageFull: false, sync.ErrForbidden: false} {
		if repeatable(err) != want {
			t.Errorf("again after %v: %t", err, !want)
		}
	}
}

// TestRule_MV7_Agent: an agent record goes to no other vault, neither asked alone nor among others, also if somebody else wrote it
// into a shared vault; its machine goes on.
func TestRule_MV7_Agent(t *testing.T) {
	m := newMover(t)
	ag := m.agentOf(t)
	kid := ag.Identity().Keys().Kid()
	foreign := logs.NewID()
	m.bob.put(m.shared, foreign, &items.Plain{Type: items.TypeAgent, Title: "von Bob",
		Agent: &items.AgentRecord{ID: items.ID(ag.Identity().ID()), Kid: kid[:], Secrets: []items.AgentSecret{{Handle: "x", Item: items.ID(logs.NewID()),
			Hosts: []string{"api.example.org"}, Allow: []items.AgentRule{{Methods: []string{"GET"}, Path: "/**"}}}}}})
	m.synced()
	agents, err := m.b.GetAgents()
	must(t, err)
	for id, to := range map[string]logs.ID{agents[0].ID: m.shared, itemID(key{vault: m.shared, item: foreign}): m.pv} {
		for _, move := range []bool{true, false} {
			if got := m.target(to, move, id); got.Blocked != staysUnsupported || len(got.Steps) != 0 {
				t.Errorf("offered: %+v", got)
			}
			r, err := m.b.TransferItems([]string{id}, to.String(), move, m.target(to, move, id).Shown)
			if err != nil || r.Items[0].Place != "source" || r.Code != string(CodeChanged) {
				t.Errorf("%+v, %v", r, err)
			}
		}
	}
	list, err := m.app.s.conn.ListMachines(m.ctx)
	must(t, err)
	if len(list) != 1 || list[0].Revoked {
		t.Errorf("machines %+v", list)
	}
}

// TestRule_KS5_Transfer: a lock breaks a step off, and its result does not outlive it.
func TestRule_KS5_Transfer(t *testing.T) {
	m := newMover(t)
	st := m.stalling()
	to := m.target(m.shared, true, m.idOf("Mail"))
	st.arm("PutHead", 1, true)
	reached, err := m.lockDuring(st, func() error {
		r, err := m.b.TransferItems(to.Steps[0], to.VaultID, true, to.Shown)
		if r.Items != nil {
			t.Errorf("result %+v", r)
		}
		return err
	})
	if !reached {
		t.Fatal("not reached")
	}
	wantCode(t, err, CodeLocked)
}

// TestTrashItems: several items go through one head per vault; what cannot go is named, and the rest goes all the same. An agent
// whose machine could not be ended stays (23 AG-5).
func TestTrashItems(t *testing.T) {
	m := newMover(t)
	m.agentOf(t)
	m.note(m.bob, m.shared, "B")
	m.synced()
	agents, err := m.b.GetAgents()
	must(t, err)
	p, err := m.b.PlanTrash(m.idsOf("Mail", "A", "B", "WLAN Familie"))
	if err != nil || len(p.Items) != 4 || len(p.Losers) != 1 || len(p.Sources) != 2 || p.Sources[0].Count != 2 || p.Sources[1].Count != 2 {
		t.Fatalf("plan %+v, %v", p, err)
	}
	own, shared := m.heads(m.pv), m.heads(m.shared)
	m.net.failAt = m.net.calls + 1
	r, err := m.b.TrashItems(append(m.idsOf("Mail", "A", "WLAN ", "B"), agents[0].ID))
	if err != nil || len(r.Kept) != 2 || r.Kept[0].Title != "claude-ci" || r.Kept[1].Code != string(CodeWriteLost) {
		t.Fatalf("%+v, %v", r, err)
	}
	if m.heads(m.pv) != own+1 || m.heads(m.shared) != shared+1 || m.inBin() != 3 {
		t.Errorf("%d and %d heads, %d in the trash", m.heads(m.pv)-own, m.heads(m.shared)-shared, m.inBin())
	}
	// The machine goes on and the vault takes no head: nothing went, so the call fails and leaves the findings; then it goes.
	gen := m.app.s.gen
	m.net.failAt, m.net.noHeads = m.net.calls+1, m.pv
	_, err = m.b.TrashItems(append(m.idsOf("forgejo token"), agents[0].ID))
	if wantCode(t, err, CodeUnknown); m.app.s.gen != gen {
		t.Error("indexed anew")
	}
	m.net.noHeads = logs.ID{}
	must(t, m.trash(agents[0].ID))
	// The server takes the head and then withholds it: saved, and said so, unless there is something to say of other items.
	m.app.agent = nil // a phone has none
	hides := func() { m.net.onPutHead, m.net.hide = nil, []logs.ID{m.shared} }
	m.net.onPutHead = hides
	wantCode(t, m.trash(m.idOf("WLAN Familie")), CodeSavedUnread)
	m.net.hide = nil
	m.note(m.bob, m.shared, "C")
	m.synced()
	m.net.onPutHead = hides
	r, err = m.b.TrashItems(m.idsOf("C", "WLAN "))
	if err != nil || len(r.Kept) != 1 || r.Kept[0].Title != "WLAN " {
		t.Errorf("%+v, %v", r, err)
	}
}
