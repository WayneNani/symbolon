package main

import (
	"encoding/base32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestInitAndItems(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.fail("already holds", "", "init", "--server", origin, "--handle", "alice")

	a.must("hunter2\n", "item", "add", "--type", "login", "--title", "mail", "--username", "alice", "--url",
		"https://mail.example.org", "--password", "--tag", "work")
	a.fail("exists", "", "item", "add", "--title", "mail")
	out := a.must("", "item", "list")
	if !strings.Contains(out, "login") || !strings.Contains(out, "mail") {
		t.Fatalf("list: %s", out)
	}
	out = a.must("", "item", "get", "mail")
	if strings.Contains(out, "hunter2") || !strings.Contains(out, masked) || !strings.Contains(out, "alice") {
		t.Fatalf("get without --reveal: %s", out)
	}
	if out := a.must("", "item", "get", "mail", "--reveal"); !strings.Contains(out, "hunter2") {
		t.Fatalf("get --reveal: %s", out)
	}
	if out := a.must("", "item", "get", "mail", "--field", "password", "--reveal"); out != "hunter2\n" {
		t.Fatalf("field: %q", out)
	}
	a.fail("--reveal", "", "item", "get", "mail", "--field", "password")
	if out := a.must("", "item", "get", "mail", "--field", "username"); out != "alice\n" {
		t.Fatalf("username: %q", out)
	}
	if out := a.must("", "item", "get", "mail", "--field", "url"); out != "https://mail.example.org\n" {
		t.Fatalf("url: %q", out)
	}
	a.fail("no field", "", "item", "get", "mail", "--field", "nope")

	a.must("", "item", "edit", "mail", "--generate", "20", "--title", "mail2")
	pw := a.must("", "item", "get", "mail2", "--field", "password", "--reveal")
	if len(strings.TrimSpace(pw)) != 20 || strings.Contains(pw, "hunter2") {
		t.Fatalf("generated password: %q", pw)
	}
	a.fail("between 8 and 256", "", "item", "edit", "mail2", "--generate", "3")

	a.must("line one\nline two\n", "item", "add", "--type", "note", "--title", "diary", "--notes")
	if out := a.must("", "item", "get", "diary"); !strings.Contains(out, "2 lines") {
		t.Fatalf("note: %s", out)
	}
	if out := a.must("", "item", "get", "diary", "--reveal"); !strings.Contains(out, "line two") {
		t.Fatalf("note reveal: %s", out)
	}
	a.must("key-1\nsecret-1\n", "item", "add", "--type", "api-key", "--title", "github", "--key", "--secret")
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "id"), filepath.Join(dir, "id.pub")
	noErr(t, os.WriteFile(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-key-marker\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600))
	noErr(t, os.WriteFile(pub, []byte("ssh-ed25519 AAAA test\n"), 0o600))
	a.must("pp\n", "item", "add", "--type", "ssh-key", "--title", "deploy", "--private-key", priv, "--public-key", pub,
		"--passphrase")
	if out := a.must("", "item", "get", "deploy"); !strings.Contains(out, "ssh-ed25519") || strings.Contains(out, "private-key-marker") {
		t.Fatalf("ssh-key: %s", out)
	}
	if out := a.must("y\n", "item", "get", "deploy", "--reveal"); !strings.Contains(out, "private-key-marker") {
		t.Fatalf("ssh-key revealed: %s", out)
	}
	a.fail("no such file", "", "item", "add", "--type", "ssh-key", "--title", "x", "--private-key", priv+"-missing")

	// TOTP
	secret := []byte("12345678901234567890")
	b32 := base32.StdEncoding.EncodeToString(secret)
	a.must(strings.ToLower(b32)+"\n", "item", "edit", "mail2", "--totp")
	want, err := crypto.TOTP(secret, "", 0, 0, uint64(w.clock))
	noErr(t, err)
	if out := a.must("", "totp", "mail2"); strings.TrimSpace(out) != want {
		t.Fatalf("totp %q, want %q", out, want)
	}
	a.fail("no TOTP", "", "totp", "diary")
	if out := a.must("", "item", "get", "mail2"); !strings.Contains(out, "TOTP:") {
		t.Fatalf("totp not shown: %s", out)
	}
	a.fail("invalid usage", "", "item", "get")
	a.fail("no input", "", "item", "edit", "mail2", "--password")
	a.fail("not valid base32", "!!\n", "item", "edit", "diary", "--totp")

	// Lookup by id prefix, ambiguity, deletion.
	id := strings.Fields(a.must("", "item", "list"))[0]
	a.must("", "item", "get", id)
	a.fail("no item", "", "item", "get", "missing")
	a.fail("not deleted", "n\n", "item", "rm", "diary", "--purge")
	a.must("y\n", "item", "rm", "diary", "--purge")
	if out := a.must("", "item", "list"); strings.Contains(out, "diary") {
		t.Fatalf("deleted item listed: %s", out)
	}
	a.must("", "item", "rm", "github", "--yes")

	out = a.must("", "status")
	for _, k := range []string{"Server", "Account", "Account fingerprint", "This device", "Recovery codes"} {
		if statusField(out, k) == "" {
			t.Fatalf("status lacks %s:\n%s", k, out)
		}
	}
	if statusField(out, "Recovery codes") != "8 active" {
		t.Fatalf("status: %s", out)
	}
	out = a.must("", "devices")
	if strings.Count(out, "recovery code") != 8 || !strings.Contains(out, "this device") || !strings.Contains(out, "laptop") {
		t.Fatalf("devices: %s", out)
	}
}

func TestUsageAndErrors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	if r := a.run(""); r.code != 2 {
		t.Fatal("no command")
	}
	if r := a.run("", "help"); r.code != 0 || !strings.Contains(r.out, "usage") {
		t.Fatal("help")
	}
	if r := a.run("", "frobnicate"); r.code != 2 {
		t.Fatal("unknown command")
	}
	if r := a.run("", "item", "list", "-h"); r.code != 0 {
		t.Fatal("-h")
	}
	a.fail("no Symbolon device", "", "item", "list")
	a.fail("no Symbolon device", "", "status")
	a.fail("invalid usage", "", "init")
	a.fail("invalid usage", "", "init", "--bogus")
	a.fail("invalid usage", "", "pair")
	a.fail("invalid usage", "", "recover")
	a.fail("invalid usage", "", "item")
	a.fail("invalid usage", "", "item", "frob")
	a.fail("invalid usage", "", "item", "add", "--type", "card", "--title", "x")
	a.fail("invalid usage", "", "item", "add")
	a.fail("invalid usage", "", "vault")
	a.fail("invalid usage", "", "machine")
	a.fail("invalid usage", "", "machine", "frob")
	a.fail("invalid usage", "", "run", "--env", "prod")
	a.fail("invalid usage", "", "read")
	a.fail("invalid usage", "", "read", "https://example.org")
	a.fail("invalid usage", "", "read", "symbolon://prod")
	a.fail("invalid usage", "", "read", "symbolon://prod/x@3")
	a.fail("invalid usage", "", "inject", "-i", "x")
	a.fail("not found", "", "pair", "--server", origin, "--account", "nobody")
	a.fail("invalid usage", "", "machine", "init")
	if r := a.run("", "devices", "frob"); r.code == 0 {
		t.Fatal("devices frob")
	}
}

func TestPairFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")

	// b shows the code and waits; while it waits, the user types it on a.
	w.onSleep = func() bool {
		code := lastCode(b.out.String(), "Pairing code")
		a.must(code+"\ny\n", "pair", "--accept")
		return false
	}
	out := b.must("", "pair", "--server", origin, "--account", "alice", "--name", "desktop")
	if !strings.Contains(out, "Paired") {
		t.Fatalf("pair: %s", out)
	}
	if out := b.must("", "item", "get", "mail", "--field", "password", "--reveal"); out != "pw\n" {
		t.Fatalf("paired device reads %q", out)
	}
	b.must("x\n", "item", "add", "--title", "from-b", "--password")
	if out := a.must("", "item", "list"); !strings.Contains(out, "from-b") {
		t.Fatalf("a does not see b's item: %s", out)
	}
	if out := b.must("", "status"); !strings.Contains(out, "joined by pairing, confirmed") {
		t.Fatalf("status of b: %s", out)
	}

	// Declined pairing.
	c := w.cli()
	w.onSleep = func() bool {
		code := lastCode(c.out.String(), "Pairing code")
		a.fail("cancelled", code+"\nn\n", "pair", "--accept")
		return false
	}
	if r := c.run("", "pair", "--server", origin, "--account", "alice"); r.code == 0 {
		t.Fatal("declined pairing succeeded")
	}

	// a removes b; the account keys rotate; b can no longer open the account.
	bid := lastCode(b.must("", "status"), "This device")
	a.fail("cancelled", "n\n", "devices", "rm", bid)
	a.fail("cannot remove itself", "", "devices", "rm", lastCode(a.must("", "status"), "This device"))
	a.must("y\n", "devices", "rm", bid)
	if !slices.ContainsFunc(w.revoked, func(id logs.ID) bool { return strings.HasPrefix(id.String(), bid) }) {
		t.Fatal("removed device not revoked at the server")
	}
	b.fail("removed", "", "status")
	if out := a.must("", "item", "get", "mail", "--field", "password", "--reveal"); out != "pw\n" {
		t.Fatalf("after rotation: %q", out)
	}
	a.fail("no active authority", "", "devices", "rm", "ffffffff")
}

func TestRecoverAndConfirm(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	a.must("", "vault", "create", "prod")
	a.must("v1\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "API", "--key")

	r := w.cli()
	r.fail("cancelled", "n\n", "recover", "--server", origin, "--account", "alice")
	r.fail("not valid for this account", "y\n"+strings.Repeat("A", len(codes[0]))+"\n", "recover", "--server", origin,
		"--account", "alice")
	out := r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice", "--name", "new-laptop")
	if !strings.Contains(out, "UNCONFIRMED") {
		t.Fatalf("recover: %s", out)
	}
	if out := r.must("", "item", "get", "mail", "--field", "password", "--reveal"); out != "pw\n" {
		t.Fatalf("unconfirmed device reads %q", out)
	}
	r.fail("unconfirmed", "x\n", "item", "add", "--title", "nope", "--password")
	if out := r.must("", "status"); !strings.Contains(out, "WARNING: unconfirmed") || !strings.Contains(out, "Recovery in progress") {
		t.Fatalf("status: %s", out)
	}

	w.onSleep = func() bool {
		code := lastCode(r.out.String(), "Confirmation code")
		a.must(code+"\ny\n", "confirm", "--accept")
		return false
	}
	out = r.must("", "confirm")
	if !strings.Contains(out, "This device is confirmed") || !strings.Contains(out, "Recovery completed") {
		t.Fatalf("confirm: %s", out)
	}
	r.must("x\n", "item", "add", "--title", "after", "--password")
	// a adopts the rotation and still reads everything, including the secrets vault.
	if out := a.must("", "item", "list"); !strings.Contains(out, "after") {
		t.Fatalf("a after rotation: %s", out)
	}
	if out := a.must("", "read", "symbolon://prod/API"); out != "v1\n" {
		t.Fatalf("secrets vault after rotation: %q", out)
	}
	if out := a.must("", "status"); statusField(out, "Recovery codes") != "7 active" {
		t.Fatalf("used code not removed: %s", out)
	}
	// The used code is gone.
	r2 := w.cli()
	if res := r2.run("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice"); res.code == 0 {
		t.Fatal("a used recovery code still works")
	}
	r.must("", "confirm")

	// Full loss: confirm by history (CF-5).
	h := w.cli()
	h.must("y\n"+codes[1]+"\n", "recover", "--server", origin, "--account", "alice")
	h.fail("cancelled", "no\n", "confirm", "--history")
	out = h.must("I recognise this history\n", "confirm", "--history")
	if !strings.Contains(out, "REMOVED") || !strings.Contains(out, "confirmed (by history)") {
		t.Fatalf("history: %s", out)
	}
	h.must("", "confirm", "--history")
}

func TestRollbackDetected(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	before := w.srv.Writes()
	a.must("x\n", "item", "add", "--title", "one", "--password")
	a.must("", "status")
	w.asOf = before
	a.fail("SECURITY", "", "status")
	w.asOf = 0
	a.must("", "status")
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
