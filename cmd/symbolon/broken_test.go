package main

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// spoil lets x's account store something that is no valid change at the end of a vault, as a member with a client of its
// own can. It returns the end that the server states then.
func (x *device) spoil(t *testing.T, w *world, v logs.ID) logs.HeadBinding {
	t.Helper()
	page, err := w.srv.Session(x.d.Log().Account()).GetHeads(context.Background(), v, 0)
	noErr(t, err)
	last, _ := page.End.Head()
	hash := logs.Hash{0xbb, byte(last.Seq)}
	noErr(t, w.srv.Session(x.d.Log().Account()).PutHead(context.Background(), v, sync.HeadAppend{Seq: last.Seq + 1,
		LogSeq: x.eng.VaultLog(v).Head().Seq, Prev: &last.Hash, Hash: hash, Record: []byte{1}}))
	return logs.BindHead(logs.HeadRef{Seq: last.Seq + 1, Hash: hash})
}

// TestBrokenChain (04 HD-12, OI-308): bob damages the changes of a vault to keep alice from removing him. The other
// commands go on. The removal asks with what is wrong, the end and what the confirmation means; without an answer, or
// with another one than yes, nothing is signed. A yes names exactly the end shown.
func TestBrokenChain(t *testing.T) {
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
	b.must("", "item", "list", "--vault", "home")
	y := openDeviceForTest(t, c)
	v, err := y.resolveVault("home")
	noErr(t, err)
	end := y.spoil(t, w, v)
	id := logs.LogID{Kind: logs.KindVault, ID: v}
	n := len(w.srv.Log(id))

	r := a.run("", "item", "list")
	if r.code != 0 {
		t.Fatalf("another vault: %+v", r)
	}
	hasAll(t, "notice", r.err, "vault home")
	if strings.Contains(r.err, "[y/N]") {
		t.Fatalf("a command that removes nobody asks: %s", r.err)
	}
	a.fail("", "", "item", "list", "--vault", "home")
	for _, in := range []string{"", "n\n", "force\n"} {
		r := a.run(in, "unshare", "home", "--with", "carol")
		if r.code == 0 || len(w.srv.Log(id)) != n {
			t.Fatalf("%q: %+v", in, r)
		}
		full, _ := end.Head()
		hasAll(t, "question", r.err, "vault home do not pass the check", full.Hash.String(), headLabel(end), "final", "new vault",
			"intact for the other members", "[y/N]", "still a member")
	}
	// Bob, admin of alice's vault, knows it only by its id while it does not validate.
	hasAll(t, "bob", b.must("y\n", "unshare", v.String()[:12], "--with", "carol"), "Removed carol")
	named := false
	ens, err := logs.DecodeEntries(w.srv.Log(id)[n:])
	noErr(t, err)
	for _, en := range ens {
		if en.Type == logs.TypeRevoke {
			named = logs.BoundHead(en) == end
		}
	}
	if !named {
		t.Fatal("the removal does not name the end that was shown")
	}
}

// TestRekeyBrokenChain: a removal broke off before the new key, and the changes are damaged since. Every sync leaves it,
// 'vault rekey' asks and completes it.
func TestRekeyBrokenChain(t *testing.T) {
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
	a.must("", "share", "home", "--with", "bob", "--role", "write")
	a.must("", "share", "home", "--with", "carol", "--role", "write")
	hasAll(t, "nothing owed", a.must("", "vault", "rekey", "home"), "Nothing is left to do")
	b.must("", "item", "add", "--vault", "home", "--type", "note", "--title", "old")
	x := openDeviceForTest(t, a)
	v, err := x.resolveVault("home")
	noErr(t, err)
	y := openDeviceForTest(t, b)
	x.revokesOnly(t, w, v, w.handles["carol"])
	b.fail("vault admin changes the key", "", "vault", "rekey", v.String()) // bob is no admin
	y.spoil(t, w, v)
	id := logs.LogID{Kind: logs.KindVault, ID: v}
	n := len(w.srv.Log(id))
	if r := a.run("y\n", "item", "list"); r.code != 0 || len(w.srv.Log(id)) != n {
		t.Fatalf("a sync signed something: %+v", r)
	}
	a.fail("", "n\n", "vault", "rekey", "home")
	hasAll(t, "rekey", a.must("y\n", "vault", "rekey", "home"), "Changed the key of home")
	if len(w.srv.Log(id)) != n+1 {
		t.Fatalf("%d entries", len(w.srv.Log(id))-n)
	}
	a.fail("", "", "vault", "rekey", "nowhere")
	a.fail("", "", "vault", "rekey")
}

// TestRekeyAfterDeviceRemoval (03 AN-2): a device is removed, the question about one vault is declined. The device is
// removed all the same, the notice names the vault, and 'vault rekey' completes it in a later run.
func TestRekeyAfterDeviceRemoval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	b := pairWith(w, a, "alice")
	a.must("", "vault", "create", "ops")
	a.must("", "item", "add", "--vault", "ops", "--type", "note", "--title", "old")
	x := openDeviceForTest(t, a)
	v, err := x.resolveVault("ops")
	noErr(t, err)
	id := logs.LogID{Kind: logs.KindVault, ID: v}
	n := len(w.srv.Log(id))
	x.spoil(t, w, v)
	gone := shortID(openDeviceForTest(t, b).d.Authority())
	r := a.run("y\nn\n", "devices", "rm", gone)
	if r.code != 0 || len(w.srv.Log(id)) != n {
		t.Fatalf("%+v", r)
	}
	hasAll(t, "removal", r.err, "vault ops", "not re-anchored yet", "[y/N]")
	r = a.run("n\n", "vault", "rekey", "ops")
	if r.code == 0 || len(w.srv.Log(id)) != n {
		t.Fatalf("declined: %+v", r)
	}
	hasAll(t, "rekey", a.must("y\n", "vault", "rekey", "ops"), "Changed the key of ops")
	if len(w.srv.Log(id)) != n+1 {
		t.Fatalf("%d entries", len(w.srv.Log(id))-n)
	}
}

// revokesOnly removes an account without the rotation that belongs to it, as a client that broke off.
func (x *device) revokesOnly(t *testing.T, w *world, v, account logs.ID) {
	t.Helper()
	l := x.eng.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h, own := last.Hash(), x.d.Log().Account()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, Type: logs.TypeRevoke,
		Body:    logs.RevokeBody{Principal: account, Head: x.lastHeadOf(v)},
		Signers: []logs.Signer{{Account: own, Ref: x.d.Log().Head()}}})
	noErr(t, err)
	en = en.Sign(x.d.Identity())
	noErr(t, w.srv.Session(own).AppendLog(context.Background(), last.Log, sync.Append{Seq: en.Seq, Prev: en.Prev,
		Hash: en.Hash(), Bytes: en.Encode()}))
}
