package main

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// foreignVault lets c share a new vault with a login and an SSH key with an account that never accepted c: the server
// lets c read that account's log, as a malicious server can for an account of its own.
func (c *cli) foreignVault(name, with string) string {
	c.w.t.Helper()
	c.must("", "vault", "create", "--shared", name)
	c.must("pw\n", "item", "add", "--vault", name, "--type", "login", "--title", "GitHub", "--url", "https://github.com",
		"--password")
	c.must("", "ssh-key", "generate", "--vault", name, "--title", "deploy")
	id := ""
	for _, l := range strings.Split(c.must("", "vault", "list"), "\n") {
		if strings.HasPrefix(l, name+" ") {
			id = strings.Fields(l)[1]
		}
	}
	for _, v := range openDeviceForTest(c.w.t, c).mustDirectory() {
		if v.ID.String() == id {
			c.w.srv.SetRole(v.ID, c.w.handles[with], "write")
		}
	}
	c.must("", "share", name, "--with", with, "--role", "write")
	return id
}

func (x *device) mustDirectory() []devicelayer.Vault {
	dir, err := x.directory()
	if err != nil {
		panic(err)
	}
	return dir
}

// TestForeignVaultWaits (05 SH-11): a vault shared by an account that the user did not accept is in no list, search,
// export, health check or SSH agent, and ordinary commands say nothing about it; 'vault list' shows it separately.
// After 'vault accept' it is a vault like any other.
func TestForeignVaultWaits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, m, b := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	m.initAccount("mallory")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "contact", "add", "bob")
	a.must("pw\n", "item", "add", "--type", "login", "--title", "mine", "--password")
	id := m.foreignVault("home", "alice")
	mallory := w.handles["mallory"].String()

	if r := a.run("", "item", "list"); r.err != "" {
		t.Fatalf("notice: %s", r.err)
	}
	out := a.must("", "vault", "list")
	hasAll(t, "list", out, "Waiting for your acceptance", id, "you: write", mallory, "safety number: ")
	if strings.Contains(out, "home") || strings.Contains(out, "shared with me") {
		t.Fatalf("list: %s", out)
	}
	hasAll(t, "status", a.must("", "status"), "Vaults waiting:      1 ")
	a.fail("not accepted on this device", "", "item", "list", "--vault", id[:8])
	a.fail("vaults that wait for your acceptance", "", "item", "list", "--vault", "home")
	a.fail("not accepted on this device", "", "vault", "release", id)
	a.must("plaintext\n", "account", "export", "--plaintext", "--out", a.home+"/export.json")
	raw, err := os.ReadFile(a.home + "/export.json")
	noErr(t, err)
	if !strings.Contains(string(raw), "mine") || strings.Contains(string(raw), "GitHub") {
		t.Fatal("the export does not hold exactly the own items")
	}
	x := openDeviceForTest(t, a)
	v := x.pending[0]
	if vs, err := x.agentVaults(); err != nil || slices.Contains(vs, v) {
		t.Fatalf("agent vaults %v %v", vs, err)
	}
	if in, err := x.healthInputs(); err != nil || len(in) != 1 {
		t.Fatalf("health inputs %d %v", len(in), err)
	}

	a.fail("usage", "", "vault", "accept")
	a.fail("say who owns", "", "vault", "accept", id)
	a.fail("invalid name", "", "vault", "accept", id, "--name", "a b")
	a.fail("already the name of another contact", "", "vault", "accept", id, "--name", "bob")
	a.fail("no vault named", "", "vault", "accept", "nowhere")
	a.fail("cancelled", "n\n", "vault", "accept", id, "--name", "mal")
	hasAll(t, "decline", a.must("", "vault", "decline", id), "is not used on this device")
	hasAll(t, "accept", a.must("y\n", "vault", "accept", id[:8], "--name", "mal"), "you: write", mallory, "Accepted mal")
	out = a.must("", "vault", "list")
	hasAll(t, "list", out, "home", "owner mal", "(shared with me)")
	if strings.Contains(out, "Waiting") || strings.Contains(a.must("", "status"), "waiting") {
		t.Fatalf("still waits: %s", out)
	}
	hasAll(t, "items", a.must("", "item", "list", "--vault", "home"), "GitHub")
	hasAll(t, "accept again", a.must("", "vault", "accept", "home"), "is accepted")
	a.fail("owner of this vault is accepted", "", "vault", "decline", "home")
	x = openDeviceForTest(t, a)
	if vs, err := x.agentVaults(); err != nil || !slices.Contains(vs, v) {
		t.Fatalf("agent vaults %v %v", vs, err)
	}
}

// TestKnownForeignVault (05 SH-11, migration): a vault in use from before the rule stays, is marked, and goes
// with 'vault decline'.
func TestKnownForeignVault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, m := w.cli(), w.cli()
	a.initAccount("alice")
	m.initAccount("mallory")
	id := m.foreignVault("home", "alice")
	ctx := context.Background()
	x := openDeviceForTest(t, a)
	v := x.pending[0]
	old, err := sync.Open(sync.Config{Transport: x.conn, Store: x.h.syncStore(), StateKey: x.sk, Account: x.d,
		Holder: x.d.Authority(), Server: x.f.Server, Now: x.e.clock})
	noErr(t, err)
	_, err = old.LoadKeyring(ctx, x.d)
	noErr(t, err)
	offer, err := old.VaultOffer(ctx, v)
	noErr(t, err)
	_, err = old.AcceptOwner(ctx, *offer.Owner.Account)
	noErr(t, err)
	_, err = old.LoadVaultKeys(ctx, x.d, v)
	noErr(t, err)
	_, err = old.SyncVault(ctx, v)
	noErr(t, err)
	// A client from before the rule never asked: it only met the owner.
	st := old.State()
	for i := range st.Peers {
		if st.Peers[i].Account == *offer.Owner.Account {
			st.Peers[i].State = sync.PinSeen
		}
	}
	sealed, err := sync.SealState(x.sk, st)
	noErr(t, err)
	noErr(t, x.h.syncStore().Save(sync.StateFile, sealed))

	hasAll(t, "list", a.must("", "vault", "list"), "home", "owner not accepted: symbolon vault accept|decline "+id[:8])
	hasAll(t, "items", a.must("", "item", "list", "--vault", "home"), "GitHub")
	hasAll(t, "decline", a.must("", "vault", "decline", "home"), "home", "no longer used")
	a.fail("not accepted on this device", "", "item", "list", "--vault", id)
	hasAll(t, "list", a.must("", "vault", "list"), "Waiting for your acceptance", id)
	a.fail("no vault named", "", "vault", "decline", "nowhere")
	a.must("y\n", "vault", "accept", id, "--name", "mal")
	hasAll(t, "items", a.must("", "item", "list", "--vault", "home"), "GitHub")
}

// TestWaitingVaultsListed: what a server can list beside an honest offer: a vault of an org this device did not join,
// one whose log does not grant the account, one that does not validate, and more than one command describes.
func TestWaitingVaultsListed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, m := w.cli(), w.cli()
	a.initAccount("alice")
	m.initAccount("mallory")
	m.must("", "org", "create", "club")
	m.must("", "vault", "create", "--org", "club", "ops")
	m.must("", "vault", "create", "--shared", "other")
	x := openDeviceForTest(t, m)
	list := func(name string) string {
		v, err := x.resolveVault(name)
		noErr(t, err)
		w.srv.SetRole(v, w.handles["alice"], "read")
		return v.String()
	}
	list("other") // no grant in the log
	if out := a.must("", "vault", "list"); strings.Contains(out, "Waiting") {
		t.Fatalf("list: %s", out)
	}
	ops := list("ops")
	hasAll(t, "org vault", a.must("", "vault", "list"), ops, "said to belong to the org", "did not join")
	a.fail("did not join", "", "vault", "accept", ops, "--name", "mal")
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindAccount && id.ID == w.handles["mallory"] {
			return nil
		}
		return out
	}
	hasAll(t, "owner withheld", a.must("", "vault", "list"), "cannot be checked")
	other, err := x.resolveVault("other")
	noErr(t, err)
	a.fail("", "", "vault", "accept", other.String(), "--name", "mal")
	w.logTamper = nil
	b := w.cli()
	b.initAccount("bob")
	share := func(real bool) string {
		v, err := x.eng.CreateVault(context.Background(), x.d, logs.VaultShared, nil)
		noErr(t, err)
		w.srv.SetRole(v, w.handles["bob"], "read")
		if real {
			noErr(t, x.eng.Grant(context.Background(), x.d, v, []sync.Share{{Account: w.handles["bob"], Role: logs.RoleRead}}))
		}
		return v.String()
	}
	// Vaults that grant bob nothing are neither listed nor counted, however many the server names.
	for range maxOffers + 2 {
		share(false)
	}
	if out := b.must("", "vault", "list") + b.must("", "status"); strings.Contains(out, "wait") {
		t.Fatalf("empty vaults: %s", out)
	}
	want := map[string]bool{share(true): true}
	out := b.must("", "vault", "list")
	for v := range want {
		hasAll(t, "one real vault", out, "Waiting for your acceptance", v)
	}
	hasAll(t, "status", b.must("", "status"), "Vaults waiting:      1 not used")
	// More real ones than one list shows: the next list goes on.
	for range maxOffers {
		want[share(true)] = true
	}
	hasAll(t, "status", b.must("", "status"), "Vaults waiting:      at least 20 not used")
	args := []string{"vault", "list"}
	for lists := 1; ; lists++ {
		out := b.must("", args...)
		for v := range want {
			if strings.Contains(out, "  "+v+"  you: read") {
				delete(want, v)
			}
		}
		_, rest, more := strings.Cut(out, "symbolon vault list --after ")
		if !more {
			if lists != 2 || len(want) != 0 {
				t.Fatalf("%d lists, not shown: %v", lists, want)
			}
			break
		}
		args = []string{"vault", "list", "--after", strings.TrimSpace(rest)}
	}
	b.fail("full vault id", "", "vault", "list", "--after", "12")
}
