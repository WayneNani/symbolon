package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// registerAgent lets a new machine wait in 'machine init' under the name machine while c registers it with args; it
// returns the machine and what the registration printed.
func registerAgent(t *testing.T, w *world, c *cli, machine string, args ...string) (*cli, result) {
	t.Helper()
	st := c.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	m := w.cli()
	var reg result
	w.onSleep = func() bool {
		reg = c.run(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n",
			append(append([]string{"agent", "register"}, args...), machine)...)
		return false
	}
	m.run("", "machine", "init", "--server", origin, "--account", acct, "--trust", statusField(st, "Account fingerprint"),
		"--name", machine)
	w.onSleep = nil
	return m, reg
}

// TestAgentInSharedVault (23 AG-6, AG-9): an agent registered in a vault that another account shared is found again:
// its requests are listed and approved, and it is revoked.
func TestAgentInSharedVault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	b.must("", "org", "create", "fam")
	joinOrg(b, a, "fam")
	b.must("", "vault", "create", "--shared", "ci")
	b.must("", "vault", "create", "--shared", "readonly")
	b.must("", "share", "ci", "--with", "alice", "--role", "write")
	b.must("", "share", "readonly", "--with", "alice", "--role", "read")
	a.must("tok-123-not-a-secret\n", "item", "add", "--vault", "ci", "--type", "api-key", "--title", "token", "--key")
	b.must("tok-456-not-a-secret\n", "item", "add", "--vault", "ci", "--type", "api-key", "--title", "bobs", "--key")
	b.must("tok-789-not-a-secret\n", "item", "add", "--vault", "readonly", "--type", "api-key", "--title", "token", "--key")

	// What could never be approved is not registered.
	for i, tc := range []struct {
		want string
		args []string
	}{
		{"was written by another account", []string{"--vault", "ci", "--secret", "t=bobs@api.example.org+plain"}},
		{"may only read readonly", []string{"--vault", "readonly", "--secret", "t=token@api.example.org+plain"}},
		{"no item", []string{"--vault", "ci", "--secret", "t=nothing@api.example.org"}},
	} {
		if _, r := registerAgent(t, w, a, fmt.Sprintf("refused%d", i), tc.args...); r.code == 0 ||
			!strings.Contains(r.err, tc.want) {
			t.Fatalf("register %v: %+v, want %q", tc.args, r, tc.want)
		}
	}
	if len(w.mbundles) != 0 {
		t.Fatal("a refused agent has a machine")
	}
	// Only 'item edit' checks what bob wrote (04 IT-18).
	checked := func(want bool) {
		t.Helper()
		x := openDeviceForTest(t, a)
		v, err := x.resolveVault("ci")
		noErr(t, err)
		id, _, err := x.findItem(v, "bobs")
		noErr(t, err)
		if _, err := x.layer().CheckAgentSecret(v, items.AgentSecret{Item: items.ID(id)}); errors.Is(err, devicelayer.ErrSecretAuthor) == want {
			t.Errorf("checked %v: %v", !want, err)
		}
	}
	a.must("", "item", "rm", "bobs", "--vault", "ci")
	a.must("", "trash", "restore", "bobs", "--vault", "ci")
	checked(false)
	a.must("", "item", "edit", "bobs", "--vault", "ci", "--tag", "seen")
	checked(true)
	a.must("", "item", "restore", "bobs", "--rev", "0", "--vault", "ci")
	checked(false)
	b.must("", "item", "edit", "bobs", "--vault", "ci", "--tag", "changed")
	a.must("", "item", "restore", "bobs", "--rev", "3", "--vault", "ci") // what alice saved
	checked(true)

	m, r := registerAgent(t, w, a, "runner", "--vault", "ci", "--name", "bot", "--secret", "t=token@api.example.org+plain")
	if r.code != 0 {
		t.Fatalf("register: %+v", r)
	}
	var machine logs.ID
	for id := range w.mbundles {
		machine = id
	}
	// Bob's record with the same name is not alice's agent.
	record := func(title string, id byte) *items.Plain {
		return &items.Plain{Type: items.TypeAgent, Title: title, Agent: &items.AgentRecord{ID: items.ID{id},
			Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "h", Item: items.ID{1}, Hosts: []string{"a.example.org"}}}}}
	}
	writeRaw(t, b, "ci", record("bot", 7))
	// What bob wrote about alice's machine ends nothing when she deletes it (AG-5).
	for _, rm := range [][]string{{"item", "rm", "other"}, {"trash", "purge", "other", "--yes"}, {"item", "rm", "other", "--purge", "--yes"}} {
		if rm[0] == "item" {
			p := record("other", 0)
			p.Agent.ID = items.ID(machine)
			writeRaw(t, b, "ci", p)
		}
		a.must("", append(rm, "--vault", "ci")...)
		if rm[0] == "item" && len(rm) == 3 {
			a.fail("cannot be restored", "", "trash", "restore", "other", "--vault", "ci")
		}
	}
	w.onSleep = func() bool {
		id := requestLine.FindStringSubmatch(a.must("", "agent", "list"))
		if id == nil {
			t.Error("the request is not listed")
			return false
		}
		a.must("yes\n", "agent", "approve", id[1])
		return false
	}
	if out := m.must("", "agent", "request", "--host", "api.example.org", "t"); out != "tok-123-not-a-secret\n" {
		t.Fatalf("value %q", out)
	}
	w.onSleep = nil

	// A second record in another vault would make every request ambiguous (AG-6 d).
	a.must("tok-123-not-a-secret\n", "item", "add", "--type", "api-key", "--title", "token", "--key")
	a.fail(`already the agent "bot" in vault ci`, "", "agent", "register", "--secret", "t=token@api.example.org",
		shortID(machine))
	// alice revokes her agent also after bob saved its record, and a record of her own whose machine is gone.
	b.must("", "item", "edit", "--vault", "ci", "--tag", "seen", agentItemOf(t, b, "ci", machine))
	a.must("", "agent", "revoke", "bot")
	writeRaw(t, a, "ci", record("old", 8))
	a.must("", "agent", "revoke", "old")
	a.fail("0 agents match", "", "agent", "revoke", "bot")
	m, r = registerAgent(t, w, a, "runner2", "--vault", "ci", "--name", "bot2", "--secret", "t=token@api.example.org+plain")
	if r.code != 0 {
		t.Fatalf("register: %+v", r)
	}
	a.must("", "item", "edit", "bot2", "--vault", "ci", "--tag", "seen")
	a.fail("cannot be restored", "", "item", "restore", "bot2", "--rev", "0", "--vault", "ci")
	a.must("", "item", "rm", "bot2", "--vault", "ci", "--purge", "--yes") // her own record takes the machine along
	m.fail("not found", "", "agent", "request", "--host", "api.example.org", "t")
	hasAll(t, "bob's agent", b.must("", "item", "list", "--vault", "ci"), "bot")
}

// TestReadVaults (23 AG-6, 13 PO-4): a vault that the policy of its org refuses does not stop the agents of the others.
func TestReadVaults(t *testing.T) {
	t.Parallel()
	w, a, m := agentSetupWith(t, func(a *cli) {
		a.must("", "org", "create", "team")
		a.must("", "vault", "create", "--org", "team", "ops")
		a.must("", "vault", "create", "prod")
	}, "t=forgejo token@api.example.org+plain")
	x := (&teamCLI{w: w}).teamDevice(t, a)
	org, err := x.resolveOrg("team")
	noErr(t, err)
	setRawPolicy(t, x, org, map[string]any{"require_x": true})
	w.onSleep = func() bool {
		id := requestLine.FindStringSubmatch(a.must("", "agent", "list"))
		if id == nil {
			t.Error("the request is not listed")
			return false
		}
		a.must("", "agent", "approve", "--yes", id[1])
		return false
	}
	m.must("", "agent", "request", "--host", "api.example.org", "t")
	x = (&teamCLI{w: w}).teamDevice(t, a)
	all, err := x.agentVaults()
	noErr(t, err)
	read, err := x.readVaults()
	noErr(t, err)
	prod, err := x.resolveVault("prod")
	noErr(t, err)
	if len(all) != 3 || len(read) != 2 || slices.Contains(read, all[1]) == slices.Contains(read, all[2]) {
		t.Fatalf("vaults %v, read %v", all, read)
	}
	x.waiting[prod] = logs.ErrAnchorPending
	if read, err = x.readVaults(); err != nil || len(read) != 1 || read[0] != x.personal() {
		t.Fatalf("a waiting vault is read: %v %v", read, err)
	}
}

// agentItemOf returns the id of the item with the record of a machine.
func agentItemOf(t *testing.T, c *cli, vault string, machine logs.ID) string {
	t.Helper()
	x := openDeviceForTest(t, c)
	v, err := x.resolveVault(vault)
	noErr(t, err)
	es, err := x.entries(v)
	noErr(t, err)
	for _, en := range es {
		if en.plain != nil && en.plain.Agent != nil && logs.ID(en.plain.Agent.ID) == machine {
			return en.id.String()
		}
	}
	t.Fatal("no record of the machine")
	return ""
}
