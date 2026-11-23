package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

var exportCodeRE = regexp.MustCompile(`(?m)^  ([0-9A-Z]{4}(?:-[0-9A-Z]{4}){6})$`)

// exportJSON is the part of the client export the tests read.
type exportJSON struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Account struct {
		Handle string `json:"handle"`
	} `json:"account"`
	Vaults []struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Items []struct {
			Type    string `json:"type"`
			Title   string `json:"title"`
			Trashed uint64 `json:"trashed"`
			Fields  []struct {
				Value string `json:"value"`
			} `json:"fields"`
		} `json:"items"`
	} `json:"vaults"`
	ServerData struct {
		Format string `json:"format"`
	} `json:"server_data"`
}

func readExport(t *testing.T, path string) exportJSON {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a test file
	noErr(t, err)
	var doc exportJSON
	noErr(t, json.Unmarshal(b, &doc))
	return doc
}

// TestAccountExport: the encrypted export opens only with its code, the plaintext export needs a typed
// confirmation, files are never overwritten (05 §15.2 EX-2…EX-4).
func TestAccountExport(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("hunter2\n", "item", "add", "--type", "login", "--title", "mail", "--password")
	a.must("old\n", "item", "add", "--type", "login", "--title", "gone", "--password")
	a.must("", "item", "rm", "gone", "--purge", "--yes")
	a.must("pw\n", "item", "add", "--type", "login", "--title", "binned", "--password")
	a.must("", "item", "rm", "binned")
	a.must("", "vault", "create", "infra")
	dir := t.TempDir()
	sealed, plain, opened := filepath.Join(dir, "export.sym"), filepath.Join(dir, "plain.json"), filepath.Join(dir, "open.json")

	a.fail("needs --out", "", "account", "export")
	a.fail("not defined", "", "account", "export", "--bogus")
	w.cli().fail("no Symbolon device", "", "account", "export", "--out", sealed)
	a.fail("invalid usage", "", "account", "export", "--out", sealed, "extra")
	a.fail("invalid usage", "", "account")
	a.fail("invalid usage", "", "account", "frob")
	out := a.must("", "account", "export", "--out", sealed)
	m := exportCodeRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no export code in %q", out)
	}
	if info, err := os.Stat(sealed); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v %v", info, err)
	}
	a.fail("exists", "", "account", "export", "--out", sealed)
	a.fail("is a directory", "", "account", "export", "--open", dir, "--out", opened)
	a.fail("input", "", "account", "export", "--open", sealed, "--out", opened)

	// Opening: wrong and malformed codes, foreign files, then the right code.
	a.fail("not a valid export code", "ABC\n", "account", "export", "--open", sealed, "--out", opened)
	wrong, err := crypto.FormatCode(crypto.GenerateCode())
	noErr(t, err)
	a.fail("does not open", wrong+"\n", "account", "export", "--open", sealed, "--out", opened)
	a.fail("no such file", "", "account", "export", "--open", filepath.Join(dir, "missing"), "--out", opened)
	noErr(t, os.WriteFile(filepath.Join(dir, "junk"), []byte("not cbor"), 0o600))
	a.fail("not an encrypted Symbolon export", "", "account", "export", "--open", filepath.Join(dir, "junk"), "--out", opened)
	for name, f := range map[string]exportFile{
		"kind":    {V: 1, Kind: "other", Sealed: []byte{1}},
		"version": {V: 2, Kind: exportKind, Sealed: []byte{1}},
	} {
		b, err := cbor.Marshal(f)
		noErr(t, err)
		path := filepath.Join(dir, name)
		noErr(t, os.WriteFile(path, b, 0o600))
		a.fail(map[string]string{"kind": "not an encrypted", "version": "unsupported version"}[name], "", "account", "export",
			"--open", path, "--out", opened)
	}
	a.fail("exists", m[1]+"\n", "account", "export", "--open", sealed, "--out", sealed)
	a.must(m[1]+"\n", "account", "export", "--open", sealed, "--out", opened)
	doc := readExport(t, opened)
	if doc.Format != exportKind || doc.Version != 1 || doc.Account.Handle != "alice" || doc.ServerData.Format != "symbolon-server-export" {
		t.Fatalf("export %+v", doc)
	}
	titles := map[string]bool{}
	for _, v := range doc.Vaults {
		for _, it := range v.Items {
			titles[it.Title] = true
			if (it.Title == "binned") != (it.Trashed != 0) {
				t.Fatalf("trash marker of %s: %d", it.Title, it.Trashed)
			}
			if it.Title == "mail" && (len(it.Fields) == 0 || it.Fields[0].Value != "hunter2") {
				t.Fatalf("mail item %+v", it)
			}
		}
	}
	if !titles["mail"] || !titles["binned"] || titles["gone"] || len(doc.Vaults) != 2 {
		t.Fatalf("items %v, %d vaults", titles, len(doc.Vaults))
	}

	// Plaintext only after typing "plaintext".
	a.fail("not confirmed", "yes\n", "account", "export", "--plaintext", "--out", plain)
	a.fail("input", "", "account", "export", "--plaintext", "--out", plain)
	a.must("plaintext\n", "account", "export", "--plaintext", "--out", plain)
	if readExport(t, plain).Account.Handle != "alice" {
		t.Fatal("plaintext export")
	}
	a.fail("exists", "plaintext\n", "account", "export", "--plaintext", "--out", plain)
}

// TestAccountExportFaults: every transport failure and every failing item read of an export is reported.
func TestAccountExportFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--type", "login", "--title", "mail", "--password")
	run := func(w *world) result {
		return w.of(a).run("plaintext\n", "account", "export", "--plaintext", "--out", filepath.Join(w.t.TempDir(), "export.json"))
	}
	freshSweepFrom(t, faultCall, base, openCost(t, faultCall, base, a), run)
	freshSweepFrom(t, faultRead, base, openCost(t, faultRead, base, a), run)
	freshSweepFrom(t, faultAlien, base, openCost(t, faultAlien, base, a), run)
}

// TestExportOf: items outside the schema are listed as unsupported; TOTP secrets in base32, passkeys in
// base64url, attachments without their key.
func TestExportOf(t *testing.T) {
	t.Parallel()
	id := logs.NewID()
	if it := exportOf(entry{id: id, rev: 3}); it.Type != "unsupported" || it.Rev != 3 || it.ID != id.String() {
		t.Fatalf("unsupported %+v", it)
	}
	it := exportOf(entry{id: id, plain: &items.Plain{Type: items.TypeLogin, Title: "t",
		TOTP:        &items.TOTP{Secret: []byte("12345678901234567890"), Digits: 8},
		Passkey:     &items.Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: []byte{0xff}},
		Attachments: []items.AttachmentRef{{Name: "a.txt", MediaType: "text/plain", Length: 5, Key: []byte("secret")}}}})
	if it.TOTP.Secret != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || it.TOTP.Digits != 8 || it.Passkey.PrivateKey != "_w" ||
		len(it.Attachments) != 1 || it.Attachments[0].Name != "a.txt" {
		t.Fatalf("export %+v %+v %+v", it.TOTP, it.Passkey, it.Attachments)
	}
	b, err := json.Marshal(it)
	noErr(t, err)
	if strings.Contains(string(b), "secret\"") && strings.Contains(string(b), "c2VjcmV0") {
		t.Fatalf("attachment key exported: %s", b)
	}
}

// TestAccountDelete: blockers until the org is handed over, the typed handle, the deletion of the data directory;
// the other member keeps the shared vault and what alice wrote in it; the handle is free again (05 §15.1).
func TestAccountDelete(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	inv := invitationRE.FindString(a.must("", "org", "invite", "family"))
	b.must("", "org", "join", inv)
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--shared", "home")
	a.must("hunter2\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	a.must("", "share", "home", "--with", "bob", "--role", "admin")
	a.must("", "vault", "create", "--shared", "kids")
	a.must("", "share", "kids", "--with", "bob")
	dir := t.TempDir()
	b.must("plaintext\n", "account", "export", "--plaintext", "--out", filepath.Join(dir, "bob.json"))
	if doc := readExport(t, filepath.Join(dir, "bob.json")); len(doc.Vaults) != 3 { // personal, home, kids
		t.Fatalf("bob's export: %+v", doc.Vaults)
	}

	a.fail("invalid usage", "", "account", "delete", "now")
	a.fail("not defined", "", "account", "delete", "--bogus")
	w.cli().fail("no Symbolon device", "", "account", "delete")
	a.fail("does not match", "bob\n", "account", "delete")
	a.fail("input", "", "account", "delete")
	r := a.fail("hand it over", "alice\n", "account", "delete")
	if !strings.Contains(r.err, "only admin of org family (1 other members)") ||
		!strings.Contains(r.err, "only admin of vault kids (1 other members)") {
		t.Fatalf("blockers: %s", r.err)
	}
	a.must("y\n", "org", "role", "family", "bob", "owner")
	a.must("", "unshare", "kids", "--with", "bob")
	aliceID := w.handlesOf(t, a)
	out := a.must("alice\n", "account", "delete")
	if !strings.Contains(out, "Account alice deleted") {
		t.Fatalf("delete: %s", out)
	}
	if _, err := os.Stat(filepath.Join(a.home, fileDevice)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("device record after the deletion: %v", err)
	}
	a.fail("no Symbolon device", "", "status")
	if out := b.must("", "item", "get", "--vault", "home", "wifi", "--field", "password", "--reveal"); out != "hunter2\n" {
		t.Fatalf("bob reads %q", out)
	}
	b.fail("not found", "", "contact", "add", "alice")
	// A server that withholds the deleted account's log: bob's client accepts nothing alice signed and says why.
	w.hidden = []logs.ID{aliceID}
	if r := b.run("", "vault", "list"); !strings.Contains(r.err, "does not deliver the account log of another account") {
		t.Fatalf("withheld log: %+v", r)
	}
	w.hidden = nil
	c := w.cli()
	c.initAccount("alice") // the handle is free
}

// TestAccountDeleteUnconfirmed: a device that joined with a recovery code and was not confirmed may not delete the
// account (07 §4).
func TestAccountDeleteUnconfirmed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, r := w.cli(), w.cli()
	codes := a.initAccount("alice")
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	r.fail("unconfirmed", "alice\n", "account", "delete")
	if w.srv.Deleted(w.handlesOf(t, a)) {
		t.Fatal("deleted")
	}
}

// TestAccountDeleteRemovalFails: the server deleted the account, but the data directory cannot be removed: the
// error says both.
func TestAccountDeleteRemovalFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	w.onDelete = func() { noErr(t, os.Chmod(a.home, 0o500)) }
	t.Cleanup(func() { _ = os.Chmod(a.home, 0o700) })
	a.fail("the account is deleted, but the local data", "alice\n", "account", "delete")
	if !w.srv.Deleted(w.handlesOf(t, a)) {
		t.Fatal("not deleted at the server")
	}
}

// handlesOf returns the account id of a cli from its device record.
func (w *world) handlesOf(t *testing.T, c *cli) logs.ID {
	t.Helper()
	h := &home{dir: c.home}
	f, err := h.loadDevice()
	noErr(t, err)
	return f.Account
}

// TestAccountDeleteFaults: every transport failure of a deletion is reported.
func TestAccountDeleteFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	freshSweepFrom(t, faultCall, base, openCost(t, faultCall, base, a), func(w *world) result {
		return w.of(a).run("alice\n", "account", "delete")
	})
}

// TestVaultAudit: an admin sees the fetches of a member with the item's title; a member who is not admin is told
// that only admins see them (05 §15.3 AU-4).
func TestVaultAudit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	inv := invitationRE.FindString(a.must("", "org", "invite", "family"))
	b.must("", "org", "join", inv)
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--shared", "home")
	a.must("hunter2\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	a.must("", "share", "home", "--with", "bob")
	b.must("", "item", "get", "--vault", "home", "wifi")
	out := a.must("", "vault", "audit", "home")
	if !strings.Contains(out, "not verifiable") || !strings.Contains(out, "item ") || !strings.Contains(out, "wifi") {
		t.Fatalf("audit: %s", out)
	}
	if n := strings.Count(a.must("", "vault", "audit", "home", "--limit", "1"), "\n"); n != 2 {
		t.Fatalf("limit 1: %d lines", n)
	}
	a.fail("at least 1", "", "vault", "audit", "home", "--limit", "0")
	a.fail("no vault named", "", "vault", "audit", "nope")
	b.fail("only the admins", "", "vault", "audit", "home")
	a.fail("invalid usage", "", "vault", "audit")
	a.must("", "vault", "create", "infra")
	if out := a.must("", "vault", "audit", "infra"); !strings.Contains(out, "(none)") {
		t.Fatalf("empty audit: %s", out)
	}
	audit := func(w *world) result { return w.of(a).run("", "vault", "audit", "home") }
	freshSweepFrom(t, faultCall, w, openCost(t, faultCall, w, a), audit)
	freshSweepFrom(t, faultAlien, w, openCost(t, faultAlien, w, a), audit)
}

// TestAuditLine: machines, authorities and numbers in an audit line.
func TestAuditLine(t *testing.T) {
	t.Parallel()
	n := uint64(4)
	m, au, obj := logs.NewID(), logs.NewID(), logs.NewID()
	line := auditLine(client.AuditRecord{At: time.Unix(0, 0), Machine: m, Authority: au, Kind: "item",
		Object: obj, Number: &n}, map[logs.ID]string{obj: "wifi"}, "me")
	if !strings.Contains(line, "machine "+shortID(m)) || !strings.Contains(line, shortID(au)) || !strings.Contains(line, "wifi #4") {
		t.Fatalf("line %q", line)
	}
	line = auditLine(client.AuditRecord{At: time.Unix(0, 0), Kind: "item", Object: obj}, nil, "me")
	if !strings.Contains(line, "  me  -  item "+shortID(obj)) {
		t.Fatalf("line %q", line)
	}
}
