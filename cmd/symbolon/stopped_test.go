package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// lastHeadOf names the last head that x accepted in vault v.
func (x *device) lastHeadOf(v logs.ID) logs.HeadBinding {
	h, some := x.eng.VaultState(v).Head()
	if !some {
		return logs.NoHead()
	}
	return logs.BindHead(logs.HeadRef{Seq: h.Seq, Hash: logs.Hash(h.Hash)})
}

// lowers stores a set-role of an account to read, which names head, unchecked, as a server that lies does.
func (x *device) lowers(t *testing.T, w *world, v, account logs.ID, head logs.HeadBinding) {
	t.Helper()
	l := x.eng.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h, own := last.Hash(), x.d.Log().Account()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, Type: logs.TypeSetRole,
		Body:    logs.VaultSetRoleBody{Principal: account, Role: logs.RoleRead, Head: head},
		Signers: []logs.Signer{{Account: own, Ref: x.d.Log().Head()}}})
	noErr(t, err)
	en = en.Sign(x.d.Identity())
	noErr(t, w.srv.Session(own).AppendLog(context.Background(), last.Log, sync.Append{Seq: en.Seq, Prev: en.Prev,
		Hash: en.Hash(), Bytes: en.Encode()}))
}

// TestContradictingVault (04 HD-11, OI-308): bob, admin of alice's vault, lowers carol with an entry that names the
// change before the last one. Alice's own vault stops, every other command goes on, and the notice says which entry
// contradicts which change and which item is in doubt. Bob is named only after alice compared the safety number.
func TestContradictingVault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, c, "fam")
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "home", "--with", "bob", "--role", "admin")
	a.must("", "share", "home", "--with", "carol", "--role", "write")
	a.must("", "item", "add", "--vault", "home", "--type", "note", "--title", "old")
	x := openDeviceForTest(t, b)
	v, err := x.resolveVault("home")
	noErr(t, err)
	named := x.lastHeadOf(v)
	noErr(t, x.writeItem(context.Background(), v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "ne\x1bw"}))
	own := x.lastHeadOf(v)
	a.must("", "item", "list", "--vault", "home") // alice accepts it
	c.must("", "item", "list", "--vault", "home")
	x.lowers(t, w, v, w.handles["carol"], named)

	r := a.run("", "item", "list")
	if r.code != 0 {
		t.Fatalf("another vault: %+v", r)
	}
	hasAll(t, "alice", r.err, "SECURITY", "vault home", "discards nothing", "new vault", "signed by bob (not compared, "+shortID(w.handles["bob"])+")",
		headLabel(named), headLabel(own), `"ne\\u001bw"`)
	if strings.Contains(r.err, `"old"`) || strings.Contains(r.err, "\x1b") {
		t.Fatalf("stderr %q", r.err)
	}
	a.fail("contradict", "", "item", "add", "--vault", "home", "--type", "note", "--title", "never")
	// Commands over all vaults go on without the stopped one and name it: alice's own and the one shared with carol.
	left := "is left out of the "
	for _, u := range []*cli{a, c} {
		out := filepath.Join(t.TempDir(), "all.json")
		r := u.run("plaintext\n", "account", "export", "--plaintext", "--out", out)
		if _, err := os.Stat(out); err != nil || r.code != int(exitIncomplete) || !strings.Contains(r.err, left+"export") {
			t.Fatalf("account export: %v %+v", err, r)
		}
		if r := u.run("", "account", "export", "--out", out+".sym"); r.code != int(exitIncomplete) || !strings.Contains(r.out, "Export code") {
			t.Fatalf("encrypted account export: %+v", r)
		}
		if r := u.run("plaintext\n", "export", "--format", "csv", "--out", out+".csv"); r.code != int(exitIncomplete) || !strings.Contains(r.out, "Wrote") {
			t.Fatalf("export: %+v", r)
		}
		if r := u.run("", "health", "--no-network"); r.code != int(exitIncomplete) || !strings.Contains(r.err, left+"report") {
			t.Fatalf("health: %+v", r)
		}
	}
	z := openTestDevice(t, a)
	if vs, err := z.exportVaults(""); err != nil || len(vs) != 1 {
		t.Fatalf("export: %v %v", vs, err)
	}
	if _, err := z.exportVaults("home"); err == nil {
		t.Fatal("the stopped vault is exported by its name")
	}
	s, err := z.settings()
	noErr(t, err)
	s.Keys = append(s.Keys, keySetting{Vault: v, Item: logs.ID{1}})
	noErr(t, z.saveSettings(s))
	if keys, notes, err := z.agentKeys(false); err != nil || len(keys) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "not loaded") {
		t.Fatalf("ssh agent: %v %q %v", keys, notes, err)
	}
	hasAll(t, "carol", c.run("", "item", "list").err, "shared vault "+shortID(v), "SECURITY", "in doubt")
	sn, err := openDeviceForTest(t, a).eng.SafetyNumber(w.handles["bob"])
	noErr(t, err)
	a.must("", "contact", "verify", "bob", sn)
	hasAll(t, "verified", a.run("", "item", "list").err, "signed by bob, names")
}

// TestContradictionWording: what is said when nothing is in doubt, when it is not known and when changes are withheld, and
// how changes, items and accounts are named.
func TestContradictionWording(t *testing.T) {
	t.Parallel()
	for want, err := range map[string]error{
		"":                       errInjected,
		"withholds item changes": &items.BarrierError{Err: items.ErrMissing},
		"SECURITY":               &items.BarrierError{Err: items.ErrFork},
	} {
		if got := describeBarrier(err); !strings.HasPrefix(strings.TrimPrefix(got, "the server "), want) || (want == "") != (got == "") {
			t.Errorf("%v: %q", err, got)
		}
	}
	// An operation that a damaged chain ended says that nothing was signed, also if the damage is a contradiction.
	broken := fmt.Errorf("%w: %w", sync.ErrBrokenHeads, &items.BarrierError{Err: items.ErrFork})
	if got := describe(broken); !strings.Contains(got, "signs nothing") {
		t.Errorf("broken %q", got)
	}
	if got := headLabel(logs.NoHead()); got != "none" {
		t.Errorf("label %q", got)
	}
	id := logs.ID{0xab}
	race := fmt.Errorf("%w: %w", sync.ErrRotationPending, &sync.RaceError{Writers: []logs.ID{id}, Err: sync.ErrConflict})
	names := func(ids []logs.ID) string { return "bob of " + shortID(ids[0]) }
	if got := explainWith(race, names); !strings.HasSuffix(got, "changing it all the time: bob of ab000000") {
		t.Errorf("race %q", got)
	}
	if got := explainWith(errInjected, names); got != errInjected.Error() {
		t.Errorf("other error %q", got)
	}
}
