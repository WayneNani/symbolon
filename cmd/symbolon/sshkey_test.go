package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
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
	if !strings.Contains(a.must("", "item", "get", "old-rsa", "--field", "ssh-private-key", "--reveal"), "BEGIN RSA PRIVATE KEY") {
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

func TestSSHCommentOK(t *testing.T) {
	t.Parallel()
	for c, want := range map[string]bool{"": true, "a b~": true, strings.Repeat("c", 128): true,
		strings.Repeat("c", 129): false, "\x1f": false, "\x7f": false, "ü": false} {
		if sshCommentOK(c) != want {
			t.Errorf("%q: %v", c, !want)
		}
	}
}
