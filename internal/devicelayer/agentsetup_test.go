package devicelayer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
)

// machineDesk is the server's machine requests; fail names the call that fails.
type machineDesk struct {
	machineList
	listed []client.MachineRequest
	calls  []string
	fail   string
}

func (m *machineDesk) call(name string) error {
	m.calls = append(m.calls, name)
	if m.fail == name {
		return errors.New("no " + name)
	}
	return nil
}

func (m *machineDesk) OpenMachineWindow(context.Context) error { return m.call("window") }
func (m *machineDesk) ListMachineRequests(context.Context) ([]client.MachineRequest, error) {
	return m.listed, m.call("list")
}
func (m *machineDesk) RegisterMachine(context.Context, logs.ID, *crypto.Bundle) error {
	return m.call("register")
}
func (m *machineDesk) GrantMachine(context.Context, logs.ID, logs.ID) error { return m.call("grant") }
func (m *machineDesk) CompleteMachineRequest(_ context.Context, _ logs.ID, answer []byte) error {
	return m.call("complete " + string(answer[2:7]))
}

// asking returns the request of a new machine.
func asking(t *testing.T, name string) *machine.Request {
	t.Helper()
	p, err := machine.Prepare(platform())
	must(t, err)
	r, err := p.Request(name)
	must(t, err)
	return r
}

// TestWaitingMachines (05 MA-7): what does not decode or is filed under another machine is left out.
func TestWaitingMachines(t *testing.T) {
	a, b := asking(t, "build"), asking(t, "other")
	m := &machineDesk{listed: []client.MachineRequest{{Machine: a.Machine, Request: []byte(a.Encode())},
		{Machine: a.Machine, Request: []byte(b.Encode())}, {Machine: b.Machine, Request: []byte("x")}}}
	got, err := WaitingMachines(t.Context(), m)
	if err != nil || len(got) != 1 || got[0].Machine != a.Machine || got[0].Name != "build" {
		t.Fatalf("%+v %v", got, err)
	}
	m.fail = "list"
	if _, err := WaitingMachines(t.Context(), m); err == nil {
		t.Fatal("a failed list")
	}
}

// TestMachineInit: the command names the server, the account and its fingerprint.
func TestMachineInit(t *testing.T) {
	w := newWorld(t)
	acct, fp := w.d.Log().Account().String(), crypto.Fingerprint(w.d.Log().GenesisKid())
	for handle, want := range map[string]string{"me": "me", "": acct} {
		if got := w.session().MachineInit("https://s", handle, "build"); got !=
			"symbolon machine init --server https://s --account "+want+" --trust "+fp+" --name build" {
			t.Errorf("%q: %s", handle, got)
		}
	}
}

// TestRegisterAgent (23 AG-1): register, pin, record, answer, in this order; what fails ends it.
func TestRegisterAgent(t *testing.T) {
	w := newWorld(t)
	s, r := w.session(), asking(t, "build")
	for _, c := range []struct {
		fail  string
		waits bool
		want  []string
	}{
		{"register", true, []string{"register"}}, {"write", true, []string{"register", "write"}},
		{"write", false, []string{"register", "write"}},
		{"complete agent", true, []string{"register", "write", "complete agent"}},
		{"", false, []string{"register", "write"}}, {"", true, []string{"register", "write", "complete agent"}},
	} {
		m := &machineDesk{fail: c.fail}
		err := s.RegisterAgent(w.ctx, m, r, c.waits, func() error {
			if _, ok := w.eng.MachinePin(r.Machine); !ok {
				t.Error("written before the pin")
			}
			return m.call("write")
		})
		if (err != nil) != (c.fail != "") || !slices.Equal(m.calls, c.want) {
			t.Errorf("fail %q: %v %v", c.fail, m.calls, err)
		}
	}
	if known, err := s.Compared(r.Machine, r.Bundle); !known || err != nil {
		t.Fatalf("the compared machine: %v %v", known, err)
	}
	other := asking(t, "build")
	if _, err := s.Compared(r.Machine, other.Bundle); !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatalf("another key: %v", err)
	}
	if known, err := s.Compared(other.Machine, other.Bundle); known || err != nil {
		t.Fatalf("a new machine: %v %v", known, err)
	}
	if err := s.RegisterAgent(w.ctx, &machineDesk{}, &machine.Request{Machine: r.Machine, Bundle: other.Bundle}, false,
		func() error { t.Error("written"); return nil }); err == nil {
		t.Fatal("another key registered")
	}
}

// TestAgentBuild (04 SY-3a): a record is replaced only as the user saw it, and its other content stays.
func TestAgentBuild(t *testing.T) {
	w := newWorld(t)
	id := logs.NewID()
	record := func(n byte) *items.AgentRecord {
		return &items.AgentRecord{ID: items.ID{9}, Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "h",
			Item: items.ID{n}, Hosts: []string{"api.example.org"}}}}
	}
	write := func(b Build) error { return w.session().WriteItem(w.ctx, w.secrets, id, true, b) }
	seen := func() items.Triple {
		x, _ := w.eng.VaultState(w.secrets).Lookup(items.ID(id))
		return x
	}
	must(t, write(AgentBuild("bot", record(1), items.Triple{})))
	before := seen()
	must(t, write(func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := cur.Plain()
		if err != nil {
			return nil, err
		}
		q := *p
		q.Notes = "keep"
		return &q, nil
	}))
	if err := write(AgentBuild("bot2", record(2), before)); !errors.Is(err, ErrItemChanged) {
		t.Fatalf("over a change: %v", err)
	}
	must(t, write(AgentBuild("bot2", record(2), seen())))
	rev, err := w.eng.Open(w.secrets, id)
	must(t, err)
	p, err := rev.Plain()
	must(t, err)
	if p.Title != "bot2" || p.Notes != "keep" || p.Agent.Secrets[0].Item != (items.ID{2}) {
		t.Fatalf("replaced record %+v", p)
	}

	f, ok, err := w.session().AgentOf([]logs.ID{w.personal(), w.secrets}, logs.ID{9})
	if err != nil || !ok || f.Vault != w.secrets || f.Item != id || f.Name != "bot2" {
		t.Fatalf("found %+v %v %v", f, ok, err)
	}
	if _, ok, err := w.session().AgentOf([]logs.ID{w.personal()}, logs.ID{9}); ok || err != nil {
		t.Fatalf("found elsewhere: %v %v", ok, err)
	}
	w.putPlain(w.eng, w.d, w.secrets, p)
	if _, ok, err := w.session().AgentOf([]logs.ID{w.secrets}, logs.ID{9}); ok || !errors.Is(err, agent.ErrAmbiguous) {
		t.Fatalf("two records: %v %v", ok, err)
	}
}

// TestCheckAgentSecret (23 AG-9, AG-23, PX-12): what no request would get is refused before the record names it.
func TestCheckAgentSecret(t *testing.T) {
	w := newWorld(t)
	put := func(v logs.ID, p *items.Plain) items.ID {
		t.Helper()
		id := logs.NewID()
		must(t, w.session().WriteItem(w.ctx, v, id, true, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
			return p, nil
		}))
		return items.ID(id)
	}
	field := func(value string) []items.Field { return []items.Field{{Kind: items.KindAPIKey, Value: value}} }
	token := put(w.secrets, &items.Plain{Type: items.TypeAPIKey, Title: "token", Fields: field(strings.Repeat("x", 16))})
	long := put(w.secrets, &items.Plain{Type: items.TypeAPIKey, Title: "long", Fields: field(strings.Repeat("x", 40))})
	pin := put(w.secrets, &items.Plain{Type: items.TypeLogin, Title: "pin", Fields: []items.Field{{Kind: items.KindPassword, Value: strings.Repeat("x", 15)}},
		TOTP: &items.TOTP{Secret: []byte("12345678901234567890")}})
	for name, c := range map[string]struct {
		sec   items.AgentSecret
		short bool
		want  error
	}{
		"token":      {items.AgentSecret{Item: token}, false, nil},
		"long":       {items.AgentSecret{Item: long}, false, nil},
		"long text":  {items.AgentSecret{Item: long, Plain: true}, false, nil},
		"field":      {items.AgentSecret{Item: token, Field: items.KindAPIKey}, false, nil},
		"no field":   {items.AgentSecret{Item: token, Field: "x"}, false, agent.ErrSecretItem},
		"no code":    {items.AgentSecret{Item: token, TOTP: true, Plain: true}, false, agent.ErrSecretItem},
		"code":       {items.AgentSecret{Item: pin, TOTP: true, Plain: true}, false, nil},
		"short":      {items.AgentSecret{Item: pin}, true, ErrSecretShort},
		"short text": {items.AgentSecret{Item: pin, Plain: true}, true, nil},
	} {
		if short, err := w.session().CheckAgentSecret(w.secrets, c.sec); short != c.short || !errors.Is(err, c.want) {
			t.Errorf("%s: %v %v", name, short, err)
		}
	}
	if _, err := w.session().CheckAgentSecret(w.secrets, items.AgentSecret{}); err == nil {
		t.Error("an item that does not exist")
	}
	w.bobWrites()
	_, err := w.eng.SyncVault(w.ctx, w.shared)
	must(t, err)
	foreign := 0
	for _, x := range w.eng.VaultState(w.shared).Triples() {
		if _, err := w.session().CheckAgentSecret(w.shared, items.AgentSecret{Item: x.Item, Plain: true}); errors.Is(err, ErrSecretAuthor) {
			foreign++
		}
	}
	if foreign != 1 {
		t.Errorf("%d items of bob refused", foreign)
	}
}
