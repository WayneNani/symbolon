package main

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sharelink"
)

// openLink plays the recipient: it parses the printed URL and opens the share through the memserver.
func (w *world) openLink(url, password string) (sharelink.Content, sharelink.Meta, error) {
	w.t.Helper()
	prefix := origin + sharelink.Path + "#"
	if !strings.HasPrefix(url, prefix) {
		w.t.Fatalf("link %q does not start with %q", url, prefix)
	}
	l, err := sharelink.ParseFragment(strings.TrimPrefix(url, prefix))
	if err != nil {
		w.t.Fatal(err)
	}
	o, err := sharelink.NewOpener(l, password)
	if err != nil {
		w.t.Fatal(err)
	}
	meta, blob, err := w.srv.Session(logs.ID{}).OpenShareLink(context.Background(), l.ID, o.Access(), "")
	if err != nil {
		return sharelink.Content{}, sharelink.Meta{}, err
	}
	return o.Open(meta, blob)
}

func fieldsByName(c sharelink.Content) map[string]sharelink.Field {
	out := map[string]sharelink.Field{}
	for _, f := range c.Fields {
		out[f.Name] = f
	}
	return out
}

// TestShareLinkCLI: create from an item (all fields, selected fields, the TOTP secret on request) and from a text,
// with and without password; the recipient opens each link once; list and revoke (spec/08, docs/cli.md).
func TestShareLinkCLI(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("s3cret pw\nJBSWY3DPEHPK3PXP\n", "item", "add", "--title", "Router", "--username", "admin", "--url",
		"https://web-01.example.org", "--password", "--totp")
	if out := a.must("", "share-link", "list"); !strings.Contains(out, "No share links.") {
		t.Fatalf("empty list: %q", out)
	}

	r := a.run("", "share-link", "create", "Router")
	if r.code != 0 || !strings.Contains(r.err, "at most 1 view(s)") {
		t.Fatalf("create: %+v", r)
	}
	c, m, err := w.openLink(strings.TrimSpace(r.out), "")
	noErr(t, err)
	f := fieldsByName(c)
	if c.Title != "Router" || f["URL"].Value != "https://web-01.example.org" || f["password"].Value != "s3cret pw" ||
		!f["password"].Concealed || f["username"].Concealed || f["TOTP"].Value != "" {
		t.Fatalf("item content: %+v", c)
	}
	if m.MaxViews != 1 || m.Expires != uint64(w.clock)+7*86400 || m.Password {
		t.Fatalf("meta: %+v", m)
	}
	if _, _, err := w.openLink(strings.TrimSpace(r.out), ""); err == nil {
		t.Fatal("a one-view link opened twice")
	}

	out := a.must("", "share-link", "create", "Router", "--field", "password", "--field", "totp", "--title", "WLAN",
		"--views", "3", "--expires", "2h")
	c, m, err = w.openLink(strings.TrimSpace(out), "")
	noErr(t, err)
	if c.Title != "WLAN" || len(c.Fields) != 2 || c.Fields[1].Name != "TOTP" || c.Fields[1].Value != "JBSWY3DPEHPK3PXP" ||
		m.MaxViews != 3 || m.Expires != uint64(w.clock)+7200 {
		t.Fatalf("selected fields: %+v %+v", c, m)
	}
	a.fail("no field nope", "", "share-link", "create", "Router", "--field", "nope")

	r = a.run("short\nshort\nline one\nline two\n", "share-link", "create", "--text", "--password", "--expires", "30d")
	if r.code != 0 || !strings.Contains(r.err, "warning: a password shorter") || !strings.Contains(r.err, "another channel") {
		t.Fatalf("text with password: %+v", r)
	}
	c, m, err = w.openLink(strings.TrimSpace(r.out), "short")
	noErr(t, err)
	if c.Title != "Text" || c.Fields[0].Value != "line one\nline two" || !c.Fields[0].Concealed || !m.Password ||
		m.Expires != uint64(w.clock)+30*86400 {
		t.Fatalf("text content: %+v %+v", c, m)
	}
	r = a.run("a long enough password\na long enough password\nhi", "share-link", "create", "--text", "--password",
		"--title", "Notiz")
	if r.code != 0 || strings.Contains(r.err, "warning") {
		t.Fatalf("long password: %+v", r)
	}

	list := a.must("", "share-link", "list")
	if strings.Count(list, "\n") != 5 || !strings.Contains(list, "consumed  1/1") || !strings.Contains(list, "active    1/3") {
		t.Fatalf("list:\n%s", list)
	}
	var id string
	for _, line := range strings.Split(list, "\n") {
		if strings.Contains(line, "active    1/3") {
			id = strings.Fields(line)[0]
		}
	}
	if out := a.must("", "share-link", "revoke", id[:8]); !strings.Contains(out, "Revoked share link "+id[:8]) {
		t.Fatalf("revoke: %q", out)
	}
	if list := a.must("", "share-link", "list"); !strings.Contains(list, id+"  revoked") {
		t.Fatalf("list after revoke:\n%s", list)
	}
	a.fail("no share link", "", "share-link", "revoke", "ffffffffffff")
}

func TestShareLinkCLIRejects(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "item", "add", "--type", "note", "--title", "Empty")
	for _, args := range [][]string{
		{"share-link"}, {"share-link", "frob"}, {"share-link", "create", "--bogus"}, {"share-link", "list", "--bogus"},
		{"share-link", "revoke", "--bogus"},
		{"share-link", "create"}, {"share-link", "create", "a", "b"}, {"share-link", "create", "a", "--text"},
		{"share-link", "create", "--text", "--field", "x"},
		{"share-link", "create", "--text", "--views", "0"}, {"share-link", "create", "--text", "--views", "101"},
		{"share-link", "create", "--text", "--expires", "59s"}, {"share-link", "create", "--text", "--expires", "31d"},
		{"share-link", "create", "--text", "--expires", "soon"}, {"share-link", "create", "--text", "--expires", "xd"},
		{"share-link", "list", "x"}, {"share-link", "revoke"}, {"share-link", "revoke", "abc"},
		{"share-link", "revoke", "a", "b"},
	} {
		if r := a.run("", args...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, r.code, r.err)
		}
	}
	if r := a.run("\n", "share-link", "create", "--text", "--password"); r.code != 2 || !strings.Contains(r.err, "empty") {
		t.Errorf("empty password: %+v", r)
	}
	a.fail("differ", "one password\nanother\n", "share-link", "create", "--text", "--password")
	a.fail("no input", "", "share-link", "create", "--text", "--password")
	a.fail("no input", "pw only once\n", "share-link", "create", "--text", "--password")
	a.fail("longer than", strings.Repeat("x", sharelink.MaxValue+1), "share-link", "create", "--text")
	a.fail("not valid UTF-8", "\xff", "share-link", "create", "--text")
	a.fail("no fields", "", "share-link", "create", "Empty")
	a.fail("no item Missing", "", "share-link", "create", "Missing")
	a.fail("invalid content", strings.Repeat("y", 300), "share-link", "create", "--text", "--title", strings.Repeat("t", 201))

	// Two shares whose ids share the first 8 hex digits: a prefix that matches both is refused.
	acct := w.handles["alice"]
	for _, last := range []byte{1, 2} {
		var id logs.ID
		id[0], id[1], id[2], id[3], id[15] = 0xab, 0xcd, 0xef, 0x01, last
		meta, err := cbor.Marshal(sharelink.Meta{V: 1, ID: id[:], Created: uint64(w.clock), Expires: uint64(w.clock) + 60, MaxViews: 1})
		noErr(t, err)
		noErr(t, w.srv.Session(acct).CreateShareLink(context.Background(), id, meta, make([]byte, sharelink.MinBlob), make([]byte, 32), nil))
	}
	a.fail("ambiguous", "", "share-link", "revoke", "abcdef01")
	a.must("", "share-link", "revoke", "abcdef01"+strings.Repeat("0", 22)+"02")
}

// TestShareLinkUnconfirmed: a device that joined by recovery and is not confirmed yet cannot create share links.
func TestShareLinkUnconfirmed(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	r.fail("unconfirmed", "text", "share-link", "create", "--text")
}

// TestShareLinkFaults fails every transport call of the share-link commands once.
func TestShareLinkFaults(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Router", "--password")
	w.sweep(func() result { return a.run("", "share-link", "create", "Router") })
	w.sweep(func() result { return a.run("text", "share-link", "create", "--text") })
	w.sweep(func() result { return a.run("", "share-link", "list") })
	var id string
	w.quiet(func() {
		list := a.must("", "share-link", "list")
		id = strings.Fields(strings.Split(list, "\n")[1])[0]
	})
	w.sweep(func() result { return a.run("", "share-link", "revoke", id) })
}

// TestItemContent: labels name fields, notes are shared concealed, a field without a name is never selected.
func TestItemContent(t *testing.T) {
	p := &items.Plain{Type: items.TypeLogin, Title: "Server", Notes: "rack 3",
		Fields: []items.Field{{Kind: items.KindPassword, Label: "root", Value: "pw"}, {Kind: items.KindUsername, Value: "admin"}}}
	c, err := itemContent(p, "", nil)
	noErr(t, err)
	f := fieldsByName(c)
	if c.Title != "Server" || f["root"].Value != "pw" || !f["root"].Concealed || f["username"].Value != "admin" ||
		!f["Notes"].Concealed || f["Notes"].Value != "rack 3" {
		t.Fatalf("content %+v", c)
	}
	if _, err := itemContent(p, "", []string{""}); err == nil {
		t.Fatal("a field without a name was selected")
	}
	c, err = itemContent(p, "T", []string{"ROOT"})
	noErr(t, err)
	if len(c.Fields) != 1 || c.Fields[0].Name != "root" || c.Title != "T" {
		t.Fatalf("selection %+v", c)
	}
}
