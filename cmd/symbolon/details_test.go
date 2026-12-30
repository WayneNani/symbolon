package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

func TestParseIDCharacters(t *testing.T) {
	t.Parallel()
	valid := strings.Repeat("0a", 15) + "AF"
	if _, err := parseID(valid); err != nil {
		t.Fatalf("%s: %v", valid, err)
	}
	for _, bad := range []string{
		"/" + valid[1:],                   // below '0'
		":" + valid[1:],                   // between '9' and 'A'
		"G" + valid[1:],                   // after 'F'
		"g" + valid[1:],                   // after 'f'
		valid[:1] + "/" + valid[2:],       // the low nibble
		valid[:31] + "z",                  // the last digit
		strings.Repeat("0", 31),           // too short
		strings.Repeat("0", 33),           // too long
		"`" + valid[1:],                   // between 'Z' and 'a'
		"@" + valid[1:],                   // between '9' and 'A' as well
		strings.ToUpper(valid[:31]) + "-", // not hex at all
	} {
		if _, err := parseID(bad); err == nil {
			t.Errorf("parseID(%q) accepted", bad)
		}
	}
	id := logs.NewID()
	if prefixOf(id, id.String()[:3]) || !prefixOf(id, strings.ToUpper(id.String()[:4])) {
		t.Error("prefixOf: a prefix needs at least 4 hex digits, in any case")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestReadLineAndHidden(t *testing.T) {
	t.Parallel()
	if _, err := readLine(bufio.NewReader(failingReader{})); err == nil || errors.Is(err, errInput) {
		t.Errorf("a failing reader: %v", err)
	}
	// A regular file is no terminal: the hidden prompt falls back to a plain line read.
	p := filepath.Join(t.TempDir(), "in")
	noErr(t, os.WriteFile(p, []byte("secret\n"), 0o600))
	f, err := os.Open(p)
	noErr(t, err)
	defer func() { _ = f.Close() }()
	var stderr bytes.Buffer
	e := &env{stdin: f, stderr: &stderr}
	if got, err := hiddenTerminal(e, "Password: "); err != nil || got != "secret" || stderr.String() != "Password: " {
		t.Errorf("hidden read from a file: %q %v %q", got, err, stderr.String())
	}
}

// writeRaw writes an item with a plaintext the commands cannot produce (a future type, a TOTP period, labelled
// fields) straight through the device.
func writeRaw(t *testing.T, c *cli, vault string, p *items.Plain) {
	t.Helper()
	writeRawAt(t, c, vault, logs.NewID(), p)
}

// writeRawAt is writeRaw with a chosen item id. Items are listed sorted by id, so a low id puts an item before every
// item with a random id (lookups that stop at the first match see it first).
func writeRawAt(t *testing.T, c *cli, vault string, id logs.ID, p *items.Plain) {
	t.Helper()
	ctx := context.Background()
	x, err := openDevice(ctx, c.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	noErr(t, err)
	x.e.unlock() // other commands run beside this one
	v, err := x.resolveVault(vault)
	noErr(t, err)
	noErr(t, x.writeItemWith(ctx, v, id, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) { return p, nil }))
	noErr(t, x.save())
}

// lowID returns an item id that sorts before every random id (n > 0; a random id starts with 15 zero bytes with
// probability 2^-120).
func lowID(n byte) logs.ID { return logs.ID{15: n} }

// TestItemDetails covers the item commands' handling of what other clients may store: unsupported types, labelled
// fields, a TOTP period, items without notes or value, ambiguous titles; and the input checks of item add.
func TestItemDetails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	writeRaw(t, a, "prod", &items.Plain{Type: "x-future", Title: "future"})
	writeRaw(t, a, "prod", &items.Plain{Type: items.TypeLogin, Title: "labelled",
		Fields: []items.Field{{Kind: items.KindPassword, Label: "pin", Value: "1234"}, {Kind: "text", Value: "plain"}}})
	writeRaw(t, a, "", &items.Plain{Type: items.TypeLogin, Title: "otp60",
		TOTP: &items.TOTP{Secret: []byte("12345678901234567890"), Period: 60}})
	if out := a.must("", "item", "list", "--vault", "prod"); !strings.Contains(out, "x-future    (unsupported item)") {
		t.Errorf("unsupported item: %q", out)
	}
	if out := a.must("", "item", "get", "labelled", "--vault", "prod"); !strings.Contains(out, "pin:") ||
		strings.Contains(out, "1234") {
		t.Errorf("labelled secret field: %q", out)
	}
	if out := a.must("", "read", "symbolon://prod/labelled/pin"); out != "1234\n" {
		t.Errorf("field by label: %q", out)
	}
	a.fail("no field", "", "read", "symbolon://prod/labelled/notes")
	if r := a.run("", "totp", "otp60"); r.code != 0 || !strings.Contains(r.err, "more seconds") {
		t.Errorf("totp with a 60 s period: %+v", r)
	}

	// Ways to sign in and tags: shown, replaced as a whole and filtered by.
	a.must("", "item", "add", "--title", "ways", "--tag", "work", "--signin", "security-key=YubiKey A", "--signin", "phone")
	a.must("", "item", "add", "--vault", "prod", "--title", "in prod", "--tag", "work", "--signin", "passkey=Schl\u00fcssel", "--signin", "codes")
	a.must("", "item", "add", "--title", "other", "--tag", "home")
	writeRaw(t, a, "", &items.Plain{Type: "x-future", Title: "future"})
	if out := a.must("", "item", "get", "ways"); !strings.Contains(out, "Sign-in:  security-key, YubiKey A\nSign-in:  phone\n") {
		t.Errorf("ways: %q", out)
	}
	for _, f := range []struct {
		args []string
		want []string
	}{
		{[]string{"--tag", "work"}, []string{"ways  (personal)", "in prod  (prod)"}}, // every vault
		{[]string{"--tag", "work", "--vault", "prod"}, []string{"in prod"}},
		{[]string{"--place", "yubikey a"}, []string{"ways  (personal)"}},
		{[]string{"--place", "Schlu\u0308ssel"}, []string{"in prod  (prod)"}},
		{[]string{"--tag", "home", "--place", "YubiKey A"}, nil},
	} {
		var got []string
		for line := range strings.Lines(a.must("", append([]string{"item", "list"}, f.args...)...)) {
			got = append(got, strings.Join(strings.Fields(line)[2:], " "))
		}
		for i := range f.want {
			f.want[i] = strings.Join(strings.Fields(f.want[i]), " ")
		}
		if !slices.Equal(got, f.want) {
			t.Errorf("list %v: %q", f.args, got)
		}
	}
	if r := a.run("", "health", "--no-network"); !strings.Contains(r.out, "WEAK WAY") || strings.Contains(r.out, "ONE WAY") {
		t.Errorf("health: %+v", r)
	}
	a.must("", "item", "edit", "ways", "--signin", "codes=Safe")
	if out := a.must("", "item", "get", "ways"); !strings.Contains(out, "Sign-in:  codes, Safe\n") || strings.Contains(out, "phone") {
		t.Errorf("ways after the edit: %q", out)
	}
	if r := a.run("", "health", "--no-network", "--json"); !strings.Contains(r.out, `"one_way": 1`) || !strings.Contains(r.out, `"one_way": true`) {
		t.Errorf("health: %+v", r)
	}
	a.fail("unknown way to sign in", "", "item", "edit", "ways", "--signin", "sms")
	a.fail("--signin is for logins", "", "item", "add", "--type", "note", "--title", "n", "--signin", "totp")

	// Ambiguous titles need the id.
	a.must("one\n", "item", "add", "--title", "twin", "--password")
	writeRaw(t, a, "", &items.Plain{Type: items.TypeLogin, Title: "twin"}) // another client allows duplicates
	a.fail("matches 2 items", "", "item", "get", "twin")

	// Generated passwords skip the prompt; invalid TOTP input is refused.
	a.must("", "item", "add", "--title", "gen", "--password", "--generate", "16")
	if out := a.must("", "item", "get", "gen", "--reveal"); len(lastCode(out, "password")) != 16 {
		t.Errorf("generated password: %q", out)
	}
	a.fail("not valid base32", "!!!\n", "item", "add", "--title", "otp", "--totp")
	a.fail("not valid base32", "====\n", "item", "add", "--title", "otp", "--totp")
	a.fail("no input", "", "item", "add", "--title", "otp", "--totp")

	// The personal vault by name, a vault by id prefix.
	a.must("pw\n", "item", "add", "--vault", "personal", "--title", "p", "--password")
	id := strings.Fields(lineWith(a.must("", "vault", "list"), "prod"))[1]
	if out := a.must("", "item", "list", "--vault", id[:8]); !strings.Contains(out, "labelled") {
		t.Errorf("vault by id prefix %s: %q", id[:8], out)
	}
}

// TestSecretDetails covers run, read and inject at their edges: missing vaults and values, failing children,
// broken references in a template and unwritable outputs.
func TestSecretDetails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	a.must("", "item", "add", "--vault", "prod", "--type", "note", "--title", "EMPTY")

	a.fail("no vault named", "", "run", "--env", "missing", "--", "true")
	a.fail("executable file not found", "", "run", "--env", "prod", "--", "missing")
	a.fail("has no value", "", "read", "symbolon://prod/EMPTY")

	dir := t.TempDir()
	tpl := filepath.Join(dir, "t")
	noErr(t, writeFile(tpl, "a={{ symbolon://prod/K }} b={{ symbolon://prod/NOPE }}"))
	a.fail("no secret", "", "inject", "-i", tpl, "-o", "-")
	noErr(t, writeFile(tpl, "{{ symbolon://prod }}"))
	a.fail("a reference is", "", "inject", "-i", tpl, "-o", "-")
	noErr(t, writeFile(tpl, "{{ symbolon://prod/K }}"))
	a.fail("no such file", "", "inject", "-i", tpl, "-o", filepath.Join(dir, "missing", "out"))
	a.fail("no such file", "", "inject", "-i", filepath.Join(dir, "nope"), "-o", "-")
	if out := a.must("", "inject", "-i", tpl, "-o", "-"); out != "v" {
		t.Errorf("inject to stdout: %q", out)
	}

	// A directory without device or machine.
	w.cli().fail("no Symbolon device", "", "read", "symbolon://prod/K")
}

// TestMachineDetails: a waiting machine is approved by its id prefix; an approval without a typed fingerprint
// stops; the machine accepts a grant by the vault's id prefix.
func TestMachineDetails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	waiting := func() string {
		for id := range w.mreqs {
			return id.String()[:6]
		}
		return ""
	}
	// No fingerprint typed: the approval stops, the machine times out.
	w.onSleep = func() bool {
		a.fail("no input", "", "machine", "approve", "--vault", "prod", waiting())
		return false
	}
	m.fail("timed out", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	w.mreqs = map[logs.ID]*memRequest{}
	w.onSleep = func() bool {
		a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve", "--vault", "prod",
			waiting())
		return false
	}
	m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	vault := strings.Fields(lineWith(a.must("", "vault", "list"), "prod"))[1]
	m.must("", "machine", "accept", "--name", "prod", "--vault", vault[:8])
	if out := m.must("", "machine", "status"); !strings.Contains(out, "Vault prod") {
		t.Errorf("status after accept: %q", out)
	}
}

// TestMachineAfterRotation (05 RV-7, 07 MS-7): removing an authority rotates every vault of the account. The machine reads
// the new values and the old ones; a machine the server no longer lets in, or no longer gives the vault, is told so.
func TestMachineAfterRotation(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, m := w.cli(), w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("one\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "OLD", "--key")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	w.onSleep = func() bool {
		a.must(lastCode(m.out.String(), "Machine fingerprint")+"\n", "machine", "approve", "--vault", "prod")
		return false
	}
	m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", statusField(st, "Account fingerprint"))
	m.must("", "machine", "accept", "--name", "prod")
	for _, tag := range []string{"two", "three"} {
		a.must("y\n", "devices", "rm", recoveryID(a))
		a.must(tag+"\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", tag, "--key")
		if out := m.must("", "read", "symbolon://prod/"+tag); out != tag+"\n" {
			t.Fatalf("new value: %q", out)
		}
		if out := m.must("", "read", "symbolon://prod/OLD"); out != "one\n" {
			t.Fatalf("old value: %q", out)
		}
	}
	for want, err := range map[string]error{
		"refuses the sign-in":         client.ErrUnauthenticated,
		"refuses this machine the va": sync.ErrForbidden,
		"was revoked":                 machine.ErrRevoked,
	} {
		if got := describe(refused(err)); !strings.Contains(got, "no access") || !strings.Contains(got, want) {
			t.Errorf("%v: %s", err, got)
		}
	}
}

// TestMalformedDirectoryRecords: directory records written by another client that miss their id,
// carry a malformed one or are tombstones are ignored; the commands keep working with the valid records. The
// malformed records get the lowest item ids, so that the lookups which stop at the first match (resolveOrg, orgName,
// resolveAccount, accountName, groupID) always meet them before the valid record of the same name: with random ids
// they did so only in some runs, and the condition coverage of the package changed from run to run.
func TestMalformedDirectoryRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "org", "create", "work")
	a.must("", "vault", "create", "--org", "family", "fam")
	a.must("", "contact", "add", "bob")
	a.must("pw\n", "item", "add", "--title", "gone", "--password")
	a.must("y\n", "item", "rm", "gone") // a tombstone in the personal vault
	for i, tc := range []struct{ tag, label, value string }{
		{devicelayer.TagOrg, devicelayer.LabelOrg, "zz"}, {devicelayer.TagOrg, devicelayer.LabelOrg, "abcd"}, {devicelayer.TagOrg, "other", ""},
		{devicelayer.TagContact, devicelayer.LabelAccount, "zz"}, {devicelayer.TagContact, "other", ""},
		{devicelayer.TagGroup, "other", ""}, {devicelayer.TagGroup, devicelayer.LabelOrg, strings.Repeat("ab", 16)},
		{devicelayer.TagVault, devicelayer.LabelVault, "zz"}, {devicelayer.TagVault, devicelayer.LabelVault, "abcd"}, {devicelayer.TagVault, "other", ""},
	} {
		p := &items.Plain{Type: items.TypeNote, Title: "family", Tags: []string{tc.tag}}
		if tc.value != "" {
			p.Fields = []items.Field{{Kind: items.KindText, Label: tc.label, Value: tc.value}}
		}
		writeRawAt(t, a, "", lowID(byte(i+1)), p)
	}
	if out := a.must("", "vault", "list"); !strings.Contains(out, "org family") {
		t.Errorf("vault list: %q", out)
	}
	if out := a.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
		t.Errorf("org members: %q", out)
	}
	a.must("", "contact", "list")
	a.must("", "group", "set", "family", "g", "bob", "me")
	a.must("", "share", "fam", "--with", "family/g")
	a.must("", "vault", "create", "--org", "family", "fam2")
	a.must("", "share", "fam2", "--with", "bob", "--role", "admin")
	a.must("", "unshare", "fam2", "--with", "bob")
}

// TestUnconfirmedWrites: a device that joined by recovery and is not confirmed yet refuses every write (UC-2).
func TestUnconfirmedWrites(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	a.must("", "org", "create", "family")
	a.must("", "vault", "create", "--shared", "x")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	for _, args := range [][]string{
		{"org", "create", "o"}, {"org", "admit", "family"},
		{"org", "remove", "family", "bob"}, {"group", "set", "family", "g", "me"},
		{"share", "x", "--with", "alice"}, {"unshare", "x", "--with", "alice"},
		{"item", "add", "--title", "t", "--password", "--generate", "12"},
	} {
		r.fail("unconfirmed", "", args...)
	}
}

// TestMoreDetails collects small behaviours: explicit list sub-commands, field lookups by label, the warning when
// few recovery codes remain, an approval answer without the vault hint, a machine reading several vaults in one
// template, and groups of the same name in two orgs.
func TestMoreDetails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
	b.initAccount("bob")
	recovery := recoveryID(a)
	a.fail("a name has 1 to", "", "devices", "rename", recovery, " ")
	a.fail("no active", "", "devices", "rename", "zz", "x")
	hasAll(t, "renamed", a.must("", "devices", "rename", recovery, " Sheet\n1 "), "Named "+recovery)
	hasAll(t, "both names", a.must("", "devices", "list"), `Sheet`, `(added as "`)
	if r := a.run("n\n", "devices", "rm", recovery); r.err == "" || !strings.Contains(r.err, "Sheet") || !strings.Contains(r.err, `(added as "`) {
		t.Errorf("a removal asks without both names: %q", r.err)
	}
	a.must("", "vault", "create", "prod")
	a.must("", "vault", "create", "staging")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	a.must("s\n", "item", "add", "--vault", "staging", "--type", "api-key", "--title", "S", "--key")
	writeRaw(t, a, "prod", &items.Plain{Type: items.TypeLogin, Title: "labelled",
		Fields: []items.Field{{Kind: items.KindPassword, Label: "pin", Value: "1234"}}})
	if out := a.must("", "item", "get", "labelled", "--vault", "prod", "--field", "pin", "--reveal"); out != "1234\n" {
		t.Errorf("field by label: %q", out)
	}
	a.fail("no field", "", "item", "get", "labelled", "--vault", "prod", "--field", "notes")

	// Fewer than four recovery codes left: the recovery that uses one of them warns.
	for range 5 {
		a.must("y\n", "devices", "rm", recoveryID(a))
	}
	warned := false
	for _, code := range codes {
		r := w.cli()
		res := r.run("y\n"+code+"\n", "recover", "--server", origin, "--account", "alice")
		if res.code != 0 {
			continue // a removed code
		}
		w.onSleep = func() bool {
			a.must(lastCode(r.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
			return false
		}
		warned = strings.Contains(r.must("", "confirm")+r.must("", "status"), "recovery codes remain")
		break
	}
	if !warned {
		t.Error("no warning when fewer than four recovery codes remain")
	}

	// The approval answer is not CBOR: the machine still joins, without the hint.
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	w.onSleep = func() bool {
		a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve", "--vault", "prod")
		for _, r := range w.mreqs {
			r.answer = []byte{0xff}
		}
		return false
	}
	if out := m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp); strings.Contains(out, "as the server says") {
		t.Errorf("hint from a garbled answer: %q", out)
	}
	mid := strings.Fields(statusField(m.must("", "machine", "status"), "Machine"))[0]
	a.fail("timed out", "", "machine", "approve", "--vault", "staging", "zzzz")
	a.must("", "machine", "approve", "--vault", "staging", mid[:8])
	m.must("", "machine", "accept", "--name", "prod", "--vault", strings.Fields(lineWith(a.must("", "vault", "list"), "prod"))[1][:8])
	m.must("", "machine", "accept", "--name", "staging")
	tpl := filepath.Join(t.TempDir(), "t")
	noErr(t, writeFile(tpl, "{{ symbolon://prod/K }}{{ symbolon://staging/S }}"))
	if out := m.must("", "inject", "-i", tpl, "-o", "-"); out != "vs" {
		t.Errorf("two vaults in one template: %q", out)
	}
	noErr(t, writeFile(tpl, "{{ symbolon://prod/NOPE }}{{ symbolon://prod/K }}"))
	m.fail("no secret", "", "inject", "-i", tpl, "-o", "-")

	// Groups of the same name in two orgs.
	for _, org := range []string{"one", "two"} {
		a.must("", "org", "create", org)
		b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", org)), "--name", org)
		a.must("y\n", "org", "admit", org)
		a.must("", "group", "set", org, "team", "bob")
	}
	a.must("", "vault", "create", "--org", "two", "shared")
	a.must("", "share", "shared", "--with", "two/team")
}

// TestJoiningEdges: a lying server's recovery material (undecodable entries, envelopes without a position, with a
// malformed recipient or for an unknown entry) is filtered or refused; an unreachable server and an interrupted
// wait stop the joining device without storing anything.
func TestJoiningEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	w.anonErr = errInjected
	w.cli().fail("injected", "y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	w.cli().fail("injected", "", "pair", "--server", origin, "--account", "alice")
	w.anonErr = nil
	w.sleepErr = context.Canceled
	w.cli().fail("canceled", "", "pair", "--server", origin, "--account", "alice")
	w.sleepErr = nil

	w.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Entries = append(m.Entries, []byte{0xff}) }
	w.cli().fail("", "y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	w.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Entries = m.Entries[1:] }
	w.cli().fail("", "y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	w.recoveryTamper = func(m *sync.RecoveryMaterial) {
		far := uint64(1 << 40)
		var extra []sync.Envelope
		for _, e := range m.Envelopes {
			noSeq, short, unknown := e, e, e
			noSeq.LogSeq = nil
			short.Recipient = e.Recipient[:4]
			unknown.LogSeq = &far
			extra = append(extra, noSeq, short, unknown)
		}
		m.Envelopes = append(extra, m.Envelopes...)
	}
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	w.recoveryTamper = nil
	if out := r.must("", "status"); !strings.Contains(out, "unconfirmed") {
		t.Errorf("recovered device: %q", out)
	}
}

// TestConfirmByHistory: a recovered device confirms itself after the user typed the exact phrase; anything else,
// or no answer, declines. Storage failures during the confirmation leave the device unconfirmed but usable.
func TestConfirmByHistory(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	i := 0
	recovered := func() *cli {
		for range codes { // a completed recovery removes its code: take the next one that still works
			i++
			w.clock += 3600 // recovery fetches are limited per hour
			r := w.cli()
			if r.run("y\n"+codes[i%8]+"\n", "recover", "--server", origin, "--account", "alice").code == 0 {
				return r
			}
		}
		t.Fatal("no recovery code left")
		return nil
	}
	r := recovered()
	r.fail("no input", "", "confirm", "--history")
	r.fail("declined", "yes\n", "confirm", "--history")
	// A failing save at the end of the confirmation (the last saves of a reference run).
	ref := recovered()
	w.saves = 0
	ref.must("I recognise this history\n", "confirm", "--history")
	total := w.saves
	for k := total; k > total-3 && k > 0; k-- {
		c := recovered()
		w.saves, w.saveFailAt = 0, k
		res := c.run("I recognise this history\n", "confirm", "--history")
		w.saves, w.saveFailAt = 0, 0
		if res.code != 0 && res.err == "" {
			t.Errorf("save %d failing: no message", k)
		}
	}
	if out := r.must("I recognise this history\n", "confirm", "--history"); !strings.Contains(out, "confirmed (by history)") {
		t.Errorf("confirm --history: %q", out)
	}
	if out := r.must("", "confirm", "--history"); !strings.Contains(out, "already confirmed") {
		t.Errorf("second confirm --history: %q", out)
	}
}

// TestAcceptWithoutCode: the accepting side of pairing and confirmation stops without a typed code; a removed
// device is listed as removed.
func TestAcceptWithoutCode(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.fail("no input", "", "pair", "--accept")
	a.fail("no input", "", "confirm", "--accept")
	b := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	b.must("", "pair", "--server", origin, "--account", "alice")
	a.must("y\n", "devices", "rm", lastCode(b.must("", "status"), "This device"))
	if out := a.must("", "devices"); !strings.Contains(out, "REMOVED") {
		t.Errorf("devices after a removal: %q", out)
	}
}
