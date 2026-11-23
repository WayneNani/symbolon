package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// sshFixtures is the directory of the test-only keys of core/crypto (generated with ssh-keygen).
const sshFixtures = "../../core/crypto/testdata/ssh"

// writeKey writes a key text (and, if pub is not empty, its .pub file) into a temporary directory.
func writeKey(t *testing.T, text, pub string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "id_test")
	noErr(t, os.WriteFile(path, []byte(text), 0o600))
	if pub != "" {
		noErr(t, os.WriteFile(path+".pub", []byte(pub+"\n"), 0o600))
	}
	return path
}

// keyLine returns the authorized_keys line in the output of generate or import.
func keyLine(t *testing.T, out string) string {
	const prefix = "ssh-ed25519 "
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	t.Fatalf("no line %q in %q", prefix, out)
	return ""
}

func TestSSHKeyGenerateExport(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")

	out := a.must("", "ssh-key", "generate", "--title", "laptop", "--comment", "alice@example.org")
	line := keyLine(t, out)
	if !strings.HasSuffix(line, " alice@example.org") || !strings.Contains(out, "SHA256:") {
		t.Fatalf("generate: %q", out)
	}
	if got := a.must("", "ssh-key", "public", "laptop"); got != line+"\n" {
		t.Fatalf("public %q, want %q", got, line)
	}
	list := a.must("", "ssh-key", "list")
	if !strings.Contains(list, "ssh-ed25519") || !strings.Contains(list, "laptop") {
		t.Fatalf("list: %q", list)
	}
	pubPath := filepath.Join(t.TempDir(), "laptop.pub")
	a.must("", "ssh-key", "public", "laptop", "--out", pubPath)
	if b, _ := os.ReadFile(pubPath); string(b) != line+"\n" {
		t.Fatalf(".pub file %q", b)
	}

	// Export needs a confirmation.
	a.fail("not exported", "n\n", "ssh-key", "export", "laptop")
	key := a.must("y\n", "ssh-key", "export", "laptop")
	k, err := crypto.ParseSSHPrivateKey([]byte(key), nil)
	noErr(t, err)
	if k.AuthorizedKey("alice@example.org") != line {
		t.Fatal("exported key differs")
	}
	keyPath := filepath.Join(t.TempDir(), "id")
	a.must("", "ssh-key", "export", "laptop", "--yes", "--out", keyPath)
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v %v", fi, err)
	}
	link := filepath.Join(t.TempDir(), "link")
	noErr(t, os.Symlink(keyPath, link))
	a.fail("symlink", "", "ssh-key", "export", "laptop", "--yes", "--out", link)
	a.fail("symlink", "", "ssh-key", "public", "laptop", "--out", link)

	// Other types, a passphrase, refusals.
	if out := a.must("", "ssh-key", "generate", "--title", "ec", "--type", "ecdsa"); !strings.Contains(out, "ecdsa-sha2-nistp256 ") {
		t.Fatalf("ecdsa: %q", out)
	}
	a.must("pw\npw\n", "ssh-key", "generate", "--title", "protected", "--passphrase")
	enc := a.must("", "ssh-key", "export", "protected", "--yes")
	if _, err := crypto.ParseSSHPrivateKey([]byte(enc), nil); !errors.Is(err, crypto.ErrSSHPassphraseNeeded) {
		t.Fatalf("exported key lost its passphrase: %v", err)
	}
	a.fail("exists", "", "ssh-key", "generate", "--title", "laptop")
	a.fail("unknown key type", "", "ssh-key", "generate", "--title", "x", "--type", "dsa")
	a.fail("needs --title", "", "ssh-key", "generate")
	a.fail("printable ASCII", "", "ssh-key", "generate", "--title", "x", "--comment", "a\x1bb")
	a.fail("printable ASCII", "", "ssh-key", "generate", "--title", "x", "--comment", "é")
	a.fail("printable ASCII", "", "ssh-key", "generate", "--title", "x", "--comment", strings.Repeat("c", 129))
	a.fail("differ", "a\nb\n", "ssh-key", "generate", "--title", "x", "--passphrase")
	a.fail("empty passphrase", "\n\n", "ssh-key", "generate", "--title", "x", "--passphrase")
	a.fail("no input", "", "ssh-key", "generate", "--title", "x", "--passphrase")
	a.fail("no input", "a\n", "ssh-key", "generate", "--title", "x", "--passphrase")
	a.fail("no vault named", "", "ssh-key", "generate", "--title", "x", "--vault", "nope")
	a.fail("invalid usage", "", "ssh-key")
	a.fail("invalid usage", "", "ssh-key", "bogus")
	for _, sub := range []string{"generate", "import", "export", "public", "list"} {
		a.fail("invalid usage", "", "ssh-key", sub, "--bogus")
	}
	a.fail("no item", "", "ssh-key", "public", "nope")
	a.fail("no item", "", "ssh-key", "export", "nope")
	a.fail("no vault named", "", "ssh-key", "list", "--vault", "nope")
	w.cli().fail("no Symbolon device", "", "ssh-key", "list")
	w.cli().fail("no Symbolon device", "", "ssh-key", "generate", "--title", "x")
}

func TestSSHKeyImport(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	other, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)

	// The comment comes from the matching .pub file.
	path := writeKey(t, k.MarshalOpenSSH("", nil), k.AuthorizedKey("from-pub@example.org"))
	out := a.must("", "ssh-key", "import", path, "--title", "imported")
	if !strings.Contains(out, k.AuthorizedKey("from-pub@example.org")) {
		t.Fatalf("import: %q", out)
	}
	a.fail("already stored in imported", "", "ssh-key", "import", path, "--title", "again")

	// .pub files that do not count: another key, garbage, a comment the agent would not show, none at all.
	pubs := []func(b *crypto.SSHKey) string{
		func(*crypto.SSHKey) string { return other.AuthorizedKey("x") },
		func(*crypto.SSHKey) string { return "garbage" },
		func(b *crypto.SSHKey) string { return b.AuthorizedKey("bad\x7fcomment") },
		func(*crypto.SSHKey) string { return "" },
	}
	for i, pub := range pubs {
		b := mustKey(t)
		p := writeKey(t, b.MarshalOpenSSH("", nil), pub(b))
		out := a.must("", "ssh-key", "import", p, "--title", "k"+string(rune('a'+i)))
		if keyLine(t, out) != b.AuthorizedKey("") {
			t.Fatalf("pub %d: %q", i, out)
		}
	}
	// An explicit comment wins.
	c, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	out = a.must("", "ssh-key", "import", writeKey(t, c.MarshalOpenSSH("", nil), c.AuthorizedKey("pub")), "--title", "c",
		"--comment", "given")
	if keyLine(t, out) != c.AuthorizedKey("given") {
		t.Fatalf("comment: %q", out)
	}

	// A passphrase-protected key asks for the passphrase and stores it.
	d, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	encPath := writeKey(t, d.MarshalOpenSSH("", []byte("pw")), "")
	a.fail("wrong SSH key passphrase", "nope\n", "ssh-key", "import", encPath, "--title", "enc")
	a.fail("no input", "", "ssh-key", "import", encPath, "--title", "enc")
	a.must("pw\n", "ssh-key", "import", encPath, "--title", "enc")
	if !strings.Contains(a.must("", "ssh-key", "export", "enc", "--yes"), "OPENSSH PRIVATE KEY") {
		t.Fatal("export of the imported key")
	}

	// RSA below 3072 bits warns; PEM keys are stored as they are.
	r := a.run("", "ssh-key", "import", filepath.Join(sshFixtures, "rsa2048.pem"), "--title", "old-rsa")
	if r.code != 0 || !strings.Contains(r.err, "RSA key of 2048 bits") {
		t.Fatalf("rsa: %d %q", r.code, r.err)
	}
	if !strings.Contains(a.must("", "item", "get", "old-rsa", "--field", "ssh-private-key", "--reveal", "--allow-private-key"), "BEGIN RSA PRIVATE KEY") {
		t.Fatal("PEM key not stored as imported")
	}
	r = a.run("", "ssh-key", "import", filepath.Join(sshFixtures, "rsa3072-pkcs8.pem"), "--title", "rsa3072")
	if r.code != 0 || strings.Contains(r.err, "warning") {
		t.Fatalf("rsa3072: %d %q", r.code, r.err)
	}

	big := writeKey(t, strings.Repeat("x", crypto.MaxSSHKeyData+1), "")
	a.fail("exceeds a limit", "", "ssh-key", "import", big, "--title", "big")
	a.fail("unsupported or malformed SSH key", "", "ssh-key", "import", writeKey(t, "garbage", ""), "--title", "g")
	a.fail("no such file", "", "ssh-key", "import", filepath.Join(t.TempDir(), "missing"), "--title", "m")
	a.fail("is a directory", "", "ssh-key", "import", t.TempDir(), "--title", "m")
	a.fail("needs --title", "", "ssh-key", "import", path)
	a.fail("exactly one key file", "", "ssh-key", "import", "--title", "x")
	a.fail("printable ASCII", "", "ssh-key", "import", path, "--title", "x", "--comment", "\t")
	a.fail("exists", "", "ssh-key", "import", path, "--title", "imported")
}

// TestSSHKeyUnusableItems: ssh-key items written by `item add` (or another writer) with a broken key, a public key
// of another key or an encrypted key without stored passphrase.
func TestSSHKeyUnusableItems(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	other, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	a.must("", "item", "add", "--type", "ssh-key", "--title", "broken", "--private-key", writeKey(t, "garbage", ""))
	a.must("", "item", "add", "--type", "ssh-key", "--title", "mismatch",
		"--private-key", writeKey(t, k.MarshalOpenSSH("", nil), ""),
		"--public-key", writeKey(t, other.AuthorizedKey(""), ""))
	a.must("", "item", "add", "--type", "ssh-key", "--title", "locked",
		"--private-key", writeKey(t, k.MarshalOpenSSH("", []byte("pw")), ""))
	a.must("", "item", "add", "--type", "note", "--title", "a note")
	list := a.must("", "ssh-key", "list")
	for _, want := range []string{"broken  (not usable: crypto: unsupported", "mismatch  (not usable: items: ssh-public-key",
		"locked  (not usable: crypto: SSH key needs a passphrase"} {
		if !strings.Contains(list, want) {
			t.Fatalf("list lacks %q:\n%s", want, list)
		}
	}
	if strings.Contains(list, "a note") {
		t.Fatal("note listed")
	}
	a.fail("does not match", "", "ssh-key", "public", "mismatch")
	a.fail("no input", "", "ssh-key", "public", "locked")
	if got := a.must("pw\n", "ssh-key", "public", "locked"); got != k.AuthorizedKey("")+"\n" {
		t.Fatalf("public of the locked key: %q", got)
	}
	enc := a.must("pw\n", "ssh-key", "export", "locked", "--yes")
	if _, err := crypto.ParseSSHPrivateKey([]byte(enc), []byte("pw")); err != nil {
		t.Fatalf("export of the locked key: %v", err)
	}
	// Generating the same key again is refused only for usable items; the broken one does not count.
	a.must("", "ssh-key", "generate", "--title", "fresh")
	// A key in the trash is not listed (and never loaded).
	a.must("y\n", "item", "rm", "fresh")
	if strings.Contains(a.must("", "ssh-key", "list"), "fresh") {
		t.Fatal("trashed key listed")
	}
}

// TestSSHKeyReadFailures: a failing read of the vault items (env.entries) is reported by every command that reads.
func TestSSHKeyReadFailures(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "laptop")
	path := writeKey(t, mustKey(t).MarshalOpenSSH("", nil), "")
	for _, args := range [][]string{
		{"ssh-key", "list"}, {"ssh-key", "public", "laptop"}, {"ssh-key", "generate", "--title", "x"},
		{"ssh-key", "import", path, "--title", "y"},
	} {
		freshSweep(t, faultRead, base, func(w *world) result { return w.of(a).run("", args...) })
	}
	// Plaintexts outside the schema (a newer client's items) are skipped; a failing write is reported.
	freshSweep(t, faultAlien, base, func(w *world) result { return w.of(a).run("", "ssh-key", "list") })
	freshSweepFrom(t, faultCall, base, openCost(t, faultCall, base, a), func(w *world) result {
		return w.of(a).run("", "ssh-key", "generate", "--title", "x")
	})
}

func mustKey(t *testing.T) *crypto.SSHKey {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	return k
}

// TestPrivateKeyRevealConfirmation (S19, SA-17): every path that prints or hands out an SSH private key other than
// ssh-key export asks first (item get --reveal, item get --field, item diff --reveal, read, inject, run,
// share-link create); without an answer or with "n" the key is not handed out, --allow-private-key skips the
// question. Paths that do not reach the private key do not ask.
func TestPrivateKeyRevealConfirmation(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "laptop")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	const marker = "BEGIN OPENSSH PRIVATE KEY"
	const refused = "SSH private key not handed out"

	// item get: the whole item, a selected field.
	for _, stdin := range []string{"", "n\n", "no\n"} {
		r := a.fail(refused, stdin, "item", "get", "laptop", "--reveal")
		if strings.Contains(r.out, marker) {
			t.Fatalf("refused reveal printed the key: %q", r.out)
		}
	}
	r := a.run("y\n", "item", "get", "laptop", "--reveal")
	if r.code != 0 || !strings.Contains(r.out, marker) || !strings.Contains(r.err, "contains an SSH private key") {
		t.Fatalf("confirmed reveal: %+v", r)
	}
	if out := a.must("", "item", "get", "laptop", "--reveal", "--allow-private-key"); !strings.Contains(out, marker) {
		t.Fatalf("--allow-private-key: %q", out)
	}
	if out := a.must("", "item", "get", "laptop"); strings.Contains(out, marker) {
		t.Fatalf("masked item shows the key: %q", out)
	}
	a.fail(refused, "", "item", "get", "laptop", "--field", "ssh-private-key", "--reveal")
	if out := a.must("", "item", "get", "laptop", "--field", "ssh-private-key", "--reveal", "--allow-private-key"); !strings.HasPrefix(out, "-----"+marker) {
		t.Fatalf("--field with --allow-private-key: %q", out)
	}
	if r := a.run("", "item", "get", "laptop", "--field", "ssh-public-key"); r.code != 0 || strings.Contains(r.err, "SSH private key") {
		t.Fatalf("the public key asked: %+v", r)
	}
	if r := a.run("", "item", "get", "mail", "--reveal"); r.code != 0 || strings.Contains(r.err, "SSH private key") {
		t.Fatalf("an item without a key asked: %+v", r)
	}

	// item diff: only when a shown change is the private key.
	other := writeKey(t, mustKey(t).MarshalOpenSSH("", nil), "")
	a.must("", "item", "edit", "laptop", "--private-key", other)
	a.fail(refused, "", "item", "diff", "laptop", "--reveal")
	if out := a.must("", "item", "diff", "laptop", "--reveal", "--allow-private-key"); !strings.Contains(out, marker) {
		t.Fatalf("diff with --allow-private-key: %q", out)
	}
	if out := a.must("", "item", "diff", "laptop"); strings.Contains(out, marker) {
		t.Fatalf("masked diff shows the key: %q", out)
	}
	a.must("", "item", "edit", "laptop", "--title", "laptop2")
	if r := a.run("", "item", "diff", "laptop2", "--reveal"); r.code != 0 || strings.Contains(r.err, "SSH private key") {
		t.Fatalf("a diff without the key asked: %+v", r)
	}

	// read, inject, run: the value of an ssh-key item is its private key.
	a.fail(refused, "", "read", "symbolon://personal/laptop2")
	a.fail(refused, "", "read", "symbolon://personal/laptop2/ssh-private-key")
	if out := a.must("y\n", "read", "symbolon://personal/laptop2"); !strings.Contains(out, marker) {
		t.Fatalf("confirmed read: %q", out)
	}
	if out := a.must("", "read", "--allow-private-key", "symbolon://personal/laptop2"); !strings.Contains(out, marker) {
		t.Fatalf("read with --allow-private-key: %q", out)
	}
	if out := a.must("", "read", "symbolon://personal/laptop2/ssh-public-key"); !strings.HasPrefix(out, "ssh-ed25519 ") {
		t.Fatalf("read of the public key: %q", out)
	}
	tpl := filepath.Join(t.TempDir(), "t")
	noErr(t, writeFile(tpl, "{{ symbolon://personal/laptop2 }}\n{{ symbolon://personal/laptop2/ssh-private-key }}"))
	a.fail(refused, "", "inject", "-i", tpl, "-o", "-")
	if out := a.must("y\n", "inject", "-i", tpl, "-o", "-"); strings.Count(out, marker) != 2 {
		t.Fatalf("one confirmation covers inject: %q", out)
	}
	a.fail(refused, "", "run", "--env", "personal", "--", "true")
	n := len(w.execs)
	a.must("", "run", "--env", "personal", "--allow-private-key", "--", "true")
	if len(w.execs) != n+1 {
		t.Fatal("run with --allow-private-key did not run")
	}

	// share-link create: the whole item or the key field; the public key alone does not ask.
	a.fail(refused, "", "share-link", "create", "laptop2")
	a.fail(refused, "n\n", "share-link", "create", "laptop2", "--field", "ssh-private-key")
	a.must("", "share-link", "create", "laptop2", "--field", "ssh-public-key")
	a.must("", "share-link", "create", "laptop2", "--allow-private-key")
}

// TestUnshareRotationListSSHKeys (konzept 7.4, spec/09 SA-17): after a revocation the list of items to change names
// every SSH key with type, fingerprint and the authorized_keys line to remove: derived from the private key (also
// for an item in the trash), taken from the public key field (marked as not checked) when the passphrase is not
// stored, and a placeholder for an item without a readable key. Other items stay a plain title.
func TestUnshareRotationListSSHKeys(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "contact", "add", "bob")
	a.must("", "vault", "create", "--shared", "ops")
	out := a.must("", "ssh-key", "generate", "--vault", "ops", "--title", "deploy", "--comment", "ci@example.org")
	line := keyLine(t, out)
	a.must("", "ssh-key", "generate", "--vault", "ops", "--title", "old")
	oldLine := keyLine(t, a.must("", "ssh-key", "public", "old", "--vault", "ops"))
	a.must("y\n", "item", "rm", "old", "--vault", "ops")
	locked := mustKey(t)
	writeRaw(t, a, "ops", &items.Plain{Type: items.TypeSSHKey, Title: "locked", Fields: []items.Field{
		{Kind: items.KindSSHPrivateKey, Value: locked.MarshalOpenSSH("", []byte("pp"))},
		{Kind: items.KindSSHPublicKey, Value: locked.AuthorizedKey("locked@example.org")}}})
	writeRaw(t, a, "ops", &items.Plain{Type: items.TypeSSHKey, Title: "broken", Fields: []items.Field{
		{Kind: items.KindSSHPrivateKey, Value: "garbage"}}})
	a.must("pw\n", "item", "add", "--vault", "ops", "--title", "mail", "--password")
	a.must("", "share", "ops", "--with", "bob")

	out = a.must("", "unshare", "ops", "--with", "bob")
	k, err := crypto.ParseSSHPrivateKey([]byte(a.must("", "ssh-key", "export", "deploy", "--vault", "ops", "--yes")), nil)
	noErr(t, err)
	for _, want := range []string{
		"  deploy: SSH key ssh-ed25519 " + k.Fingerprint() + "; replace it",
		"authorized_keys on every host and account that accepts it:\n      " + line + "\n",
		"  old: SSH key ssh-ed25519 SHA256:", "      " + oldLine + "\n",
		"  locked: SSH key ssh-ed25519 " + locked.Fingerprint() + " (from the public key field, not checked",
		"      " + locked.AuthorizedKey("locked@example.org") + "\n",
		"  broken: SSH key (unreadable) (fingerprint unknown)", "(no public key; look for the key on your hosts)",
		"  mail\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rotation list lacks %q:\n%s", want, out)
		}
	}
}
