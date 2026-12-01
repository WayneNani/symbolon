package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
)

// fakePwned is the range service of the test world: per password a breach count, padding for everything else.
// fail makes every request fail; body replaces the answer.
type fakePwned struct {
	counts map[string]uint64
	fail   error
	body   *string
	asked  []string
}

func newFakePwned() *fakePwned { return &fakePwned{counts: map[string]uint64{}} }

func (f *fakePwned) clone() *fakePwned {
	return &fakePwned{counts: maps.Clone(f.counts), fail: f.fail, body: f.body, asked: slices.Clone(f.asked)}
}

func (f *fakePwned) Range(_ context.Context, prefix string) ([]byte, error) {
	f.asked = append(f.asked, prefix)
	if f.fail != nil {
		return nil, f.fail
	}
	if f.body != nil {
		return []byte(*f.body), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s:0\r\n", strings.Repeat("F", 35))
	for pw, c := range f.counts {
		d := crypto.PwnedDigest([]byte(pw))
		if d[:health.PrefixSize] == prefix {
			fmt.Fprintf(&b, "%s:%d\r\n", d[health.PrefixSize:], c)
		}
	}
	return []byte(b.String()), nil
}

const (
	strongPW  = "kG8!vR2@pQ-7zT#w"
	reusedPW  = "Gx9#mP2$vL8@qR5!"
	exposedPW = "Summer-Holidays-2019!x"
)

// healthWorld: alice with a weak, an exposed, a reused pair (personal and a secrets vault), a strong item with a
// URL of a site that offers TOTP and passkeys, and an item in the trash with a weak password.
func healthWorld(t *testing.T) (*world, *cli) {
	t.Helper()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "ops")
	a.must("123456\n", "item", "add", "--title", "Router", "--password")
	a.must(exposedPW+"\n", "item", "add", "--title", "Mail", "--password")
	a.must(reusedPW+"\n", "item", "add", "--title", "Shop", "--password")
	a.must(reusedPW+"\n", "item", "add", "--vault", "ops", "--title", "DB", "--password")
	a.must(strongPW+"\n", "item", "add", "--title", "GitHub", "--password", "--url", "https://github.com/login")
	a.must("password\n", "item", "add", "--title", "Old junk", "--password")
	a.must("", "item", "rm", "Old junk")
	a.must("", "item", "add", "--type", "note", "--title", "Note")
	w.pwned.counts[exposedPW] = 4242
	return w, a
}

// TestHealthCLI: the report names every category with the item, the exit code says whether there are problems,
// nothing secret is printed, the breach check asks only prefixes and caches (spec/10, docs/cli.md).
func TestHealthCLI(t *testing.T) {
	t.Parallel()
	w, a := healthWorld(t)
	r := a.run("", "health")
	if r.code != 3 {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	for _, want := range []string{
		"Checked 5 passwords in 5 items; breach check: 5 of 5 passwords checked",
		"EXPOSED  personal/Mail (", "seen 4242 times in breaches",
		"WEAK     personal/Router (", "estimated 1 bits (weak below 50)",
		"REUSED   personal/Shop (", "REUSED   ops/DB (", "the same password is in 2 items",
		"TOTP     personal/GitHub (", "PASSKEY  personal/GitHub (",
		"Reused password 1: personal/Shop (",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in\n%s", want, r.out)
		}
	}
	for _, secret := range []string{"123456\n", exposedPW, reusedPW, strongPW, "Old junk", "Note"} {
		if strings.Contains(r.out+r.err, secret) {
			t.Errorf("output contains %q", secret)
		}
	}
	if len(w.pwned.asked) != 4 { // five passwords, one of them twice
		t.Fatalf("asked %v", w.pwned.asked)
	}
	for _, p := range w.pwned.asked {
		if len(p) != health.PrefixSize {
			t.Fatalf("sent %q", p)
		}
	}
	// The second run answers from the encrypted cache.
	asked := len(w.pwned.asked)
	out := a.run("", "health", "--json")
	if out.code != 3 || len(w.pwned.asked) != asked {
		t.Fatalf("cached run: exit %d, asked %d", out.code, len(w.pwned.asked)-asked)
	}
	var doc healthJSON
	noErr(t, json.Unmarshal([]byte(out.out), &doc))
	if doc.Items != 5 || doc.Passwords != 5 || doc.Leak.Status != "checked" || doc.Leak.Checked != 5 ||
		doc.Counts["exposed"] != 1 || doc.Counts["reused"] != 2 || doc.Counts["weak"] != 1 || doc.Counts["totp"] != 1 ||
		doc.Counts["passkey"] != 1 || doc.Counts["old"] != 0 || len(doc.Groups) != 1 || len(doc.Groups[0]) != 2 {
		t.Fatalf("json: %+v", doc)
	}
	for _, f := range doc.Findings {
		if f.Title == "Mail" && (f.Exposed != 4242 || f.Vault != "personal" || len(f.Item) != 32 || len(f.VaultID) != 32) {
			t.Errorf("Mail: %+v", f)
		}
	}
	cache, err := os.ReadFile(filepath.Join(a.home, dirSync, health.CacheFile))
	noErr(t, err)
	if strings.Contains(string(cache), crypto.PwnedDigest([]byte(exposedPW))[:health.PrefixSize]) {
		t.Fatal("the cache holds a prefix in clear")
	}
	// --no-network asks nothing.
	r = a.run("", "health", "--no-network")
	if r.code != 3 || len(w.pwned.asked) != asked || !strings.Contains(r.out, "breach check skipped (--no-network)") ||
		strings.Contains(r.out, "EXPOSED") {
		t.Fatalf("no network: %+v", r)
	}
}

func TestHealthSetting(t *testing.T) { // HE-25
	t.Parallel()
	w, a := healthWorld(t)
	if out := a.must("", "health", "hibp", "status"); !strings.Contains(out, "is on on this device") {
		t.Fatalf("status: %s", out)
	}
	if out := a.must("", "health", "hibp", "off"); !strings.Contains(out, "is off on this device") {
		t.Fatalf("off: %s", out)
	}
	r := a.run("", "health")
	if r.code != 3 || len(w.pwned.asked) != 0 || !strings.Contains(r.out, "breach check off on this device") {
		t.Fatalf("off: %+v asked %v", r, w.pwned.asked)
	}
	r = a.run("", "health", "--json")
	if !strings.Contains(r.out, `"status": "off"`) {
		t.Fatalf("json off: %s", r.out)
	}
	if out := a.must("", "health", "hibp", "status"); !strings.Contains(out, "is off") {
		t.Fatalf("status off: %s", out)
	}
	a.must("", "health", "hibp", "on")
	if r := a.run("", "health"); r.code != 3 || len(w.pwned.asked) != 4 {
		t.Fatalf("on again: %+v", r)
	}
	for _, args := range [][]string{{"health", "hibp"}, {"health", "hibp", "maybe"}, {"health", "x"}, {"health", "--bogus"},
		{"health", "hibp", "on", "x"}} {
		if r := a.run("", args...); r.code != 2 {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	empty := w.cli()
	if r := empty.run("", "health", "hibp", "status"); r.code != 1 || !strings.Contains(r.err, "no Symbolon device") {
		t.Fatalf("empty dir: %+v", r)
	}
	if r := empty.run("", "health"); r.code != 1 {
		t.Fatalf("empty dir report: %+v", r)
	}
}

// TestHealthExitCodes: 0 without problems, 4 when only the breach check is incomplete, 3 when there are problems
// whatever the breach check did (HE-34).
func TestHealthExitCodes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	if r := a.run("", "health"); r.code != 0 || !strings.Contains(r.out, "Checked 0 passwords in 0 items") ||
		!strings.Contains(r.out, "No problems found.") {
		t.Fatalf("empty: %+v", r)
	}
	a.must(strongPW+"\n", "item", "add", "--title", "Bank", "--password", "--url", "https://bank.example.org")
	if r := a.run("", "health"); r.code != 0 || !strings.Contains(r.out, "No problems found.") {
		t.Fatalf("clean: %+v", r)
	}
	w.pwned = newFakePwned()
	w.pwned.fail = errors.New("connection refused")
	cleanCache(t, a)
	r := a.run("", "health")
	if r.code != 4 || !strings.Contains(r.out, "breach check incomplete: 0 of 1 passwords checked") ||
		!strings.Contains(r.out, "connection refused") || !strings.Contains(r.out, "not known to be safe") {
		t.Fatalf("incomplete: %+v", r)
	}
	r = a.run("", "health", "--json")
	if r.code != 4 || !strings.Contains(r.out, `"error": "connection refused"`) {
		t.Fatalf("incomplete json: %+v", r)
	}
	garbage := "<html>"
	w.pwned.fail, w.pwned.body = nil, &garbage
	if r := a.run("", "health"); r.code != 4 || !strings.Contains(r.out, "invalid breach-check response") {
		t.Fatalf("garbage: %+v", r)
	}
	a.must("123456\n", "item", "add", "--title", "Weak", "--password")
	if r := a.run("", "health"); r.code != 3 {
		t.Fatalf("problems and incomplete: %+v", r)
	}
}

// cleanCache removes the health file of a cli.
func cleanCache(t *testing.T, c *cli) {
	t.Helper()
	noErr(t, os.Remove(filepath.Join(c.home, dirSync, health.CacheFile)))
}

// TestHealthAge: item add and item edit write pw_changed (spec/04 IT-14); a password unchanged for a year is old, a
// title change keeps the time, a new password resets it (HE-27).
func TestHealthAge(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must(strongPW+"\n", "item", "add", "--title", "Bank", "--password")
	a.must("", "item", "add", "--title", "No password")
	w.clock += 366 * 86400
	r := a.run("", "health", "--no-network")
	if r.code != 0 || !strings.Contains(r.out, "OLD      personal/Bank (") || !strings.Contains(r.out, "unchanged for 366 days") {
		t.Fatalf("old: %+v", r)
	}
	a.must("", "item", "edit", "Bank", "--title", "Bank 2")
	if r := a.run("", "health", "--no-network"); !strings.Contains(r.out, "OLD      personal/Bank 2 (") {
		t.Fatalf("title change: %+v", r)
	}
	a.must(strongPW+"x\n", "item", "edit", "Bank 2", "--password")
	if r := a.run("", "health", "--no-network"); strings.Contains(r.out, "OLD") {
		t.Fatalf("new password: %+v", r)
	}
	plain := filepath.Join(t.TempDir(), "plain.json")
	a.must("plaintext\n", "account", "export", "--plaintext", "--out", plain)
	exp, err := os.ReadFile(plain)
	noErr(t, err)
	if !strings.Contains(string(exp), fmt.Sprintf(`"pw_changed": %d`, w.clock)) {
		t.Fatalf("export without pw_changed: %s", exp)
	}
}

// TestHealthShared: reuse counts across the vaults the account reads, including a vault shared by another account
// (HE-6); the shared vault's items are named by the vault's name.
func TestHealthShared(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--org", "family", "fam")
	a.must(reusedPW+"\n", "item", "add", "--vault", "fam", "--title", "WLAN", "--password")
	a.must("", "share", "fam", "--with", "bob", "--role", "write")
	b.must(reusedPW+"\n", "item", "add", "--title", "Own WLAN", "--password")
	r := b.run("", "health", "--no-network")
	if r.code != 3 || !strings.Contains(r.out, "REUSED   fam/WLAN (") || !strings.Contains(r.out, "REUSED   personal/Own WLAN (") {
		t.Fatalf("shared reuse: %+v", r)
	}
}

// TestHealthFaults: every transport call, storage operation and item read of `health` and `health hibp` fails once;
// each run ends with success or a message (freshSweep).
func TestHealthFaults(t *testing.T) {
	t.Parallel()
	base, a := healthWorld(t)
	for _, f := range []fault{faultCall, faultSave, faultLoad, faultRead, faultAlien} {
		for name, args := range map[string][]string{
			"report":  {"health"},
			"json":    {"health", "--json", "--no-network"},
			"setting": {"health", "hibp", "off"},
		} {
			t.Run(fmt.Sprint(f, name), func(t *testing.T) {
				freshSweep(t, f, base, func(w *world) result {
					r := w.of(a).run("", args...)
					if r.code == 3 {
						r.code = 0 // problems are the expected outcome, not a failure
					}
					return r
				})
			})
		}
	}
}

// TestHealthLocalFiles: an unreadable device record or state key stops `health hibp`; a corrupt health file is
// discarded (HE-22).
func TestHealthLocalFiles(t *testing.T) {
	t.Parallel()
	w, a := healthWorld(t)
	a.must("", "health", "hibp", "off")
	path := filepath.Join(a.home, dirSync, health.CacheFile)
	noErr(t, os.WriteFile(path, []byte("garbage"), 0o600))
	if out := a.must("", "health", "hibp", "status"); !strings.Contains(out, "is on") {
		t.Fatalf("corrupt file: %s", out)
	}
	if r := a.run("", "health"); r.code != 3 || len(w.pwned.asked) != 4 {
		t.Fatalf("corrupt file report: %+v", r)
	}
	h := &home{dir: a.home}
	f, err := h.loadDevice()
	noErr(t, err)
	f.StateKey[0] ^= 1
	noErr(t, h.saveDevice(f))
	if r := a.run("", "health", "hibp", "status"); r.code != 1 || !strings.Contains(r.err, "state key") {
		t.Fatalf("bad state key: %+v", r)
	}
	noErr(t, os.WriteFile(filepath.Join(a.home, filePlatform), []byte("short"), 0o600))
	if r := a.run("", "health", "hibp", "status"); r.code != 1 || !strings.Contains(r.err, "platform-secret") {
		t.Fatalf("bad platform secret: %+v", r)
	}
	noenv := &env{getenv: func(string) string { return "" }, stdout: &strings.Builder{}, stderr: &strings.Builder{}}
	if _, _, err := healthFile(context.Background(), noenv); err == nil {
		t.Fatal("no home directory")
	}
}

func TestStampPassword(t *testing.T) {
	t.Parallel()
	login := func(pws ...string) *items.Plain {
		p := &items.Plain{Type: items.TypeLogin}
		for _, pw := range pws {
			p.Fields = append(p.Fields, items.Field{Kind: items.KindPassword, Value: pw})
		}
		return p
	}
	for _, tc := range []struct {
		name string
		old  []string
		p    *items.Plain
		want uint64
	}{
		{"new with password", nil, login("a"), 9},
		{"new without password", nil, login(), 0},
		{"unchanged", []string{"a"}, login("a"), 0},
		{"changed", []string{"a"}, login("b"), 9},
		{"added", []string{"a"}, login("a", "b"), 9},
		{"removed", []string{"a"}, login(), 9},
		{"note", nil, &items.Plain{Type: items.TypeNote, Fields: []items.Field{{Kind: items.KindPassword, Value: "x"}}}, 0},
	} {
		stampPassword(tc.old, tc.p, 9)
		if tc.p.PwChanged != tc.want {
			t.Errorf("%s: %d", tc.name, tc.p.PwChanged)
		}
	}
}
