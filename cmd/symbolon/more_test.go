package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestInitFailures(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.fail("no input", "", "init", "--server", origin, "--handle", "alice")
	r := a.run("invite\nx\ny\nz\n", "init", "--server", origin, "--handle", "alice")
	if r.code == 0 || !strings.Contains(r.err, "not confirmed") {
		t.Fatalf("unconfirmed codes: %+v", r)
	}
	a.fail("no input", "invite\n", "init", "--server", origin, "--handle", "alice")
	other, err := crypto.FormatCode(crypto.GenerateCode())
	noErr(t, err)
	r = a.run("invite\n"+other+"\n"+other+"\n"+other+"\n", "init", "--server", origin, "--handle", "alice")
	if !strings.Contains(r.err, "not one of the codes") {
		t.Fatalf("foreign code: %s", r.err)
	}
	// Nothing was stored: init works afterwards.
	a.initAccount("alice")
	b := w.cli()
	b.fail("not found", "", "recover", "--server", origin, "--account", "bob")
	a.fail("already holds", "", "recover", "--server", origin, "--account", "alice")
	a.fail("ambiguous", "", "devices", "rm", "")
	a.fail("invalid usage", "", "devices", "rm")
	a.fail("already holds", "", "pair", "--server", origin, "--account", "alice")
	a.fail("already holds", "", "machine", "init", "--server", origin, "--account", strings.Repeat("0", 32),
		"--trust", "0000-0000-0000-0000-0000-0000-0000")
}

func TestUnconfirmedRefusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	r.fail("unconfirmed", "", "pair", "--accept")
	r.fail("unconfirmed", "", "confirm", "--accept")
	r.fail("unconfirmed", "", "devices", "rm", "abcd")
	r.fail("unconfirmed", "", "vault", "create", "prod")
	req := (&machine.Request{Machine: logs.NewID(), Name: "m", Bundle: crypto.GenerateAuthorityKeys().Bundle()}).Encode()
	r.fail("unconfirmed", "", "machine", "approve", "--vault", "prod", req)
	r.fail("unconfirmed", "", "org", "invite", "family")
	// Wrong codes on the confirming side.
	a.fail("checksum", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA\n", "confirm", "--accept")
	a.fail("checksum", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA\n", "pair", "--accept")
	// Declined confirmation: the unconfirmed device times out.
	w.onSleep = func() bool {
		a.fail("cancelled", lastCode(r.out.String(), "Confirmation code")+"\nn\n", "confirm", "--accept")
		return false
	}
	if res := r.run("", "confirm"); res.code == 0 {
		t.Fatal("declined confirmation succeeded")
	}
	if out := r.must("", "status"); !strings.Contains(out, "unconfirmed") {
		t.Fatalf("status: %s", out)
	}
}

func TestMachineFailures(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	approveWith := func(stdin func() string, args ...string) {
		w.onSleep = func() bool {
			a.must(stdin(), append([]string{"machine", "approve", "--vault", "prod"}, args...)...)
			return false
		}
	}
	typed := func() string { return strings.ToLower(lastCode(m.out.String(), "Machine fingerprint")) + "\n" }

	// No machine waits: approve opens the machine window (05 MA-7), says what to run on the machine and waits.
	if r := a.fail("timed out", "", "machine", "approve", "--vault", "prod"); !strings.Contains(r.out, "Machine window open") ||
		!strings.Contains(r.out, "symbolon machine init --server "+origin+" --account alice --trust "+fp+" --name <name>") {
		t.Fatalf("approve without a request: %q", r.out)
	}
	// Approved, but the machine cannot sign in: nothing is stored.
	approveWith(typed)
	w.dialErr = errInjected
	m.fail("injected", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	w.dialErr = nil
	// Nobody approves: the machine gives up after 10 minutes.
	w.onSleep = nil
	m.fail("timed out", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp, "--name", "lonely")
	// The server rewrites the request so that it names another machine id: the admin sees no request.
	other, err := machine.Prepare(make(crypto.Secret, 32))
	noErr(t, err)
	oreq, err := other.Request("web-01")
	noErr(t, err)
	w.mreqTamper = func([]byte) []byte { return []byte(oreq.Encode()) }
	a.fail("timed out", "", "machine", "approve", "--vault", "prod", "lonely")
	w.mreqTamper = nil
	// Two machines wait: the admin must name one.
	owner, err := parseID(acct)
	noErr(t, err)
	w.mreqs[oreq.Machine] = &memRequest{account: owner, request: []byte(oreq.Encode()), poll: []byte("p")}
	a.fail("2 machines wait", "", "machine", "approve", "--vault", "prod")
	a.fail("no vault named", "", "machine", "approve", "--vault", "staging", "lonely")
	a.fail("invalid usage", "", "machine", "approve", "--vault", "prod", "lonely", "extra")
	w.mreqs = map[logs.ID]*memRequest{} // the waiting requests expire

	approveWith(typed)
	m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	m.fail("invalid usage", "", "machine", "accept", "--name", "prod", "extra")
	w.dialErr = errInjected
	m.fail("injected", "", "machine", "accept", "--name", "prod")
	m.fail("injected", "", "read", "symbolon://prod/x")
	w.dialErr = nil
	m.must("", "machine", "accept", "--name", "prod")
	m.fail("no secret", "", "read", "symbolon://prod/x")
	m.fail("no Symbolon device", "", "item", "list")

	// A second vault for the same machine: found by its pin and the registered bundle, no fingerprint typing.
	mid := strings.Fields(statusField(m.must("", "machine", "status"), "Machine"))[0]
	a.must("", "vault", "create", "staging")
	a.must("", "machine", "approve", "--vault", "staging", mid[:8])
	m.fail("0 granted vaults", "", "machine", "accept", "--name", "staging", "--vault", "ffffffff")
	if out := m.must("", "machine", "accept", "--name", "staging"); !strings.Contains(out, "0 secrets") {
		t.Fatalf("accept staging: %s", out)
	}
	a.fail("timed out", "", "machine", "approve", "--vault", "staging", "ffff0000")
	// The server lists another bundle for the pinned machine: a key change, refused.
	id, err := parseID(mid)
	noErr(t, err)
	w.mbundles[id] = crypto.GenerateAuthorityKeys().Bundle()
	a.fail("another key", "", "machine", "approve", "--vault", "staging", mid[:8])
}

// TestReanchor: after a rotation, secrets vaults are re-anchored by the next confirmed device that syncs them
// (03 AN-2); an unconfirmed device cannot and says so.
func TestReanchor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("", "vault", "create", "empty")
	a.must("v1\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	b.must("", "pair", "--server", origin, "--account", "alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")

	a.must("y\n", "devices", "rm", lastCode(b.must("", "status"), "This device"))
	r.must("", "status")
	out := a.must("", "status")
	if !strings.Contains(out, "Notice") {
		t.Fatalf("status after rotation: %s", out)
	}
	if out := r.must("", "read", "symbolon://prod/K"); out != "v1\n" {
		t.Fatalf("read after re-anchoring: %q", out)
	}
	// A fresh device validates the re-anchored vaults from scratch.
	c := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(c.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	c.must("", "pair", "--server", origin, "--account", "alice")
	if out := c.must("", "read", "symbolon://prod/K"); out != "v1\n" {
		t.Fatalf("fresh device: %q", out)
	}
}

// TestNoHomeAndBadFlags runs every command without a usable home and with an unknown flag.
func TestNoHomeAndBadFlags(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cmds := [][]string{{"init", "--server", origin, "--handle", "x"}, {"pair", "--server", origin, "--account", "x"},
		{"pair", "--accept"}, {"confirm"}, {"recover", "--server", origin, "--account", "x"}, {"devices"},
		{"status"}, {"item", "add", "--title", "x"}, {"item", "get", "x"}, {"item", "list"}, {"item", "edit", "x"},
		{"item", "rm", "x"}, {"totp", "x"}, {"vault", "list"}, {"run", "--env", "p", "--", "x"},
		{"read", "symbolon://p/x"}, {"inject", "-i", "-", "-o", "-"}, {"machine", "status"},
		{"machine", "accept", "symbolon-grant:x"}, {"machine", "approve", "--vault", "p", "x"},
		{"machine", "init", "--server", origin, "--account", strings.Repeat("0", 32), "--trust", "x"},
		{"vault", "create", "v"}, {"contact", "list"}, {"org", "members", "o"}, {"group", "set", "o", "g", "me"},
		{"share", "v", "--with", "b"}, {"unshare", "v", "--with", "b"}}
	for _, c := range cmds {
		e := &env{stdin: strings.NewReader("x\n"), stdout: &strings.Builder{}, stderr: &strings.Builder{},
			getenv: func(string) string { return "" }, net: memConnector{w},
			hidden: func(e *env, _ string) (string, error) { return readLine(e.reader()) }}
		if code := run(t.Context(), c, e); code == 0 {
			t.Fatalf("%v succeeded without a home", c)
		}
		e.stderr = &strings.Builder{}
		at := 1
		if c[0] == "item" || c[0] == "machine" {
			at = 2
		}
		if code := run(t.Context(), slices.Insert(slices.Clone(c), at, "--bogus-flag"), e); code != 2 {
			t.Fatalf("%v --bogus-flag: exit %d", c, code)
		}
	}
}

// TestInitFaults sweeps account creation.
func TestInitFaults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := 0
	w.sweep(func() result { n++; return w.cli().tryInit(fmt.Sprintf("user%d", n)) })
}

func TestJournalFile(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	noErr(t, writeFile(a.home+"/journal", "\xff"))
	a.fail("journal does not decode", "", "status")
	noErr(t, writeFile(a.home+"/journal", ""))
	a.must("", "status")
	// A journal whose rotation never reached the server is dropped.
	j := journalFile{V: 1, Saved: []byte{1}, Account: [][]byte{}, Vault: [][]byte{}, Envelopes: []journalEnv{},
		Blobs: []journalBlob{}}
	raw, err := cborMarshal(j)
	noErr(t, err)
	noErr(t, writeFile(a.home+"/journal", string(raw)))
	a.must("", "status")
	if b, _ := os.ReadFile(a.home + "/journal"); len(b) != 0 {
		t.Fatal("stale journal kept")
	}
}

func cborMarshal(v any) ([]byte, error) { return cbor.Marshal(v) }

// TestReanchorStaleIdentity (03 AN-2, OI-37): after a rotation, an entry signed with the superseded identity appears
// in a secrets vault after the position this device validated (as the removed authority, which knows identity 0,
// could append it): the device does not re-anchor that vault and reports logs.ErrStaleIdentity.
func TestReanchorStaleIdentity(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	var code string
	for _, l := range strings.Split(a.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			code = strings.Fields(l)[0]
		}
	}
	a.must("y\n", "devices", "rm", code) // rotation to epoch 1, then re-anchoring (no stale objects yet)
	ctx := context.Background()
	x, err := openDevice(ctx, a.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	noErr(t, err)
	x.e.unlock() // other commands run beside this one
	vault, err := x.resolveVault("prod")
	noErr(t, err)
	// Identity 0, as the removed authority holds it (opened here from its wrap under AK_0).
	l := x.d.Log()
	ak0, held := x.d.AKOf(0)
	if !held {
		t.Fatal("AK_0 not held")
	}
	ep0, _ := l.EpochOf(0)
	envs, err := x.conn.GetEnvelopes(ctx, sync.WrapRecipient(account.BlobIdentity), 0)
	noErr(t, err)
	ad, err := cbor.Marshal(struct {
		Account  logs.ID    `cbor:"account"`
		Epoch    uint64     `cbor:"epoch"`
		Identity crypto.Kid `cbor:"identity"`
	}{l.Account(), 0, ep0.Identity.Kid()})
	noErr(t, err)
	var id0 *crypto.AuthorityKeys
	for _, env := range envs {
		if seed, err := crypto.Unwrap(ak0, "identity", ad, env.Payload); err == nil {
			id0, err = crypto.AuthorityKeysFromSeed(seed)
			noErr(t, err)
		}
	}
	if id0 == nil {
		t.Fatal("identity 0 not found")
	}
	vl := x.eng.VaultLog(vault)
	last, _ := vl.Entry(vl.Len() - 1)
	prev := last.Hash()
	g, _ := l.Entry(0)
	forged, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Seq: vl.Len(), Prev: &prev,
		Type: logs.TypeAnchor, Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: l.Account(), Ref: g.Ref()}}})
	noErr(t, err)
	forged = forged.Sign(id0)
	noErr(t, x.conn.AppendLog(ctx, forged.Log, sync.Append{Seq: forged.Seq, Prev: forged.Prev, Hash: forged.Hash(),
		Bytes: forged.Encode()}))
	// The served log is refused (a ref that goes backwards after the new anchor, SR-3); a stale object before the
	// re-anchor, after the validated position, is refused by AN-2 itself.
	err = x.anchorVault(ctx, vault)
	if !errors.Is(err, logs.ErrStaleIdentity) || !strings.Contains(err.Error(), "not re-anchored") {
		t.Fatalf("re-anchoring over a stale object: %v", err)
	}
	if vl2 := x.eng.VaultLog(vault); vl2.Len() != vl.Len() {
		t.Fatal("anchored anyway")
	}
	// A head by identity 0 at an epoch-0 author position after the accepted head (AN-2 for heads).
	pos, _ := x.eng.Position(vault)
	step, err := x.eng.VaultState(vault).NextHead(id0, pos, items.Author{Account: items.ID(l.Account()),
		Ref: items.LogRef{Seq: g.Seq, Hash: items.Hash(g.Hash())}}, nil)
	noErr(t, err)
	sh, err := items.DecodeSignedHead(step.Head)
	noErr(t, err)
	rec := sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}
	noErr(t, x.conn.PutHead(ctx, vault, sync.HeadAppend{Seq: sh.Head.Seq, LogSeq: pos.Seq,
		Prev: (*logs.Hash)(sh.Head.Prev), Hash: logs.Hash(sh.HeadHash), Record: rec.Encode()}))
	if err := x.anchorVault(ctx, vault); !errors.Is(err, logs.ErrStaleIdentity) {
		t.Fatalf("AN-2 with a stale head as well: %v", err)
	}
}

// TestMachineApproveTwice: approving a machine again for a vault it already reads is refused before anything is
// uploaded (a second grant of an active principal breaks VL-3 for every member), and the vault stays usable.
func TestMachineApproveTwice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	var approved string
	w.onSleep = func() bool {
		approved = a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve",
			"--vault", "prod")
		return false
	}
	m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	id := regexp.MustCompile(`to machine ([0-9a-f]{8})`).FindStringSubmatch(approved)
	if id == nil {
		t.Fatalf("approve: %s", approved)
	}
	r := a.run("", "machine", "approve", "--vault", "prod", id[1])
	if r.code == 0 || !strings.Contains(r.err, "machine "+id[1]+" already reads prod") || strings.Contains(r.out, "Granted") {
		t.Fatalf("approved twice: %+v", r)
	}
	a.must("", "status")
	if out := a.must("", "vault", "list"); !strings.Contains(out, "prod") {
		t.Fatalf("vaults: %s", out)
	}

	// Another client of the account revokes the machine from prod (the member list of the apps): it is a principal
	// of the vault without a role now, and approving it again is a new grant that it can accept.
	m.must("", "machine", "accept", "--name", "prod")
	mid, err := parseID(strings.Fields(statusField(m.must("", "machine", "status"), "Machine"))[0])
	noErr(t, err)
	vault := a.vaultID("prod")
	x := openDeviceForTest(t, a)
	_, err = x.eng.Revoke(t.Context(), x.d, vault, []logs.ID{mid})
	noErr(t, err)
	noErr(t, x.save())
	if out := a.must("", "machine", "approve", "--vault", "prod", id[1]); !strings.Contains(out, "to machine "+id[1]) {
		t.Fatalf("approve after the revocation: %s", out)
	}
	prod := a.vaultID("prod").String()[:8]
	if out := m.must("", "machine", "accept", "--name", "prod", "--vault", prod); !strings.Contains(out, "0 secrets") {
		t.Fatalf("accept after the new grant: %s", out)
	}
}
