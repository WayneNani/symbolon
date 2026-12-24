package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/internal/sandbox"
)

// TestImportEdges: argument and file errors, the prompts of encrypted files without an answer, the duplicate check
// against trashed items and with --allow-duplicates, and a TOTP value the importer keeps as a hidden field.
func TestImportEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	csv := tempFile(t, "in.csv", []byte(importCSV))
	a.fail("flag provided but not defined", "", "import", "--bogus", csv)
	a.fail("no vault named", "", "import", csv, "--vault", "nope")
	if out := a.must("", "item", "list"); strings.Contains(out, "GitHub") {
		t.Fatalf("a refused import wrote: %s", out)
	}

	// A key file over the limit is refused before the worker runs (sparse: no disk space needed).
	big := filepath.Join(t.TempDir(), "big.key")
	noErr(t, os.WriteFile(big, nil, 0o600))
	noErr(t, os.Truncate(big, importer.MaxKeyFile+1))
	kdbx := tempFile(t, "db.kdbx", append([]byte{0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5}, 1, 0, 4, 0))
	a.fail("larger than 16 MiB", "pw\n", "import", kdbx, "--key-file", big)
	// No password and no key file: the file is opened with the empty password.
	a.fail("malformed file", "\n", "import", kdbx)

	// A PPK whose key derivation needs a confirmation that never comes.
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	kdf := &crypto.Argon2Params{Variant: crypto.Argon2id, Memory: 64, Iterations: 65, Parallelism: 1, Salt: []byte("12345678")}
	text, err := crypto.MarshalPPK(k, "deploy key", []byte("pp"), 3, kdf)
	noErr(t, err)
	a.fail("no input", "pp\n", "import", tempFile(t, "key.ppk", []byte(text)))
	if strings.Contains(a.must("", "ssh-key", "list"), "deploy key") {
		t.Fatal("an unconfirmed key derivation imported the key")
	}

	// A trashed item with the same title, username and URL is no duplicate; --allow-duplicates imports twice.
	a.must("", "item", "add", "--type", "login", "--title", "GitHub", "--username", "alice", "--url", "https://github.com")
	a.must("", "item", "rm", "GitHub")
	hasAll(t, "beside the trash", a.must("", "import", csv), "Imported 2 items")
	out := a.must("", "import", csv, "--allow-duplicates")
	hasAll(t, "allowed", out, "Imported 2 items")
	if strings.Contains(out, "duplicate") {
		t.Fatalf("--allow-duplicates reports duplicates: %s", out)
	}
	if n := strings.Count(a.must("", "item", "list"), "GitHub"); n != 2 {
		t.Fatalf("%d GitHub items listed, want 2", n)
	}

	// An invalid TOTP value is kept as a hidden field; the summary says the item was partly imported.
	odd := tempFile(t, "odd.csv", []byte("name,password,totp\nOdd,pw-odd,not base32!\n"))
	out = a.must("", "import", odd)
	hasAll(t, "partial", out, `partly imported: "Odd": `+importer.SkipTOTP, "Imported 1 items")
	if strings.Contains(out, "not base32") {
		t.Fatalf("the summary shows a value: %s", out)
	}
	hasAll(t, "hidden field", a.must("", "item", "get", "Odd", "--reveal"), "not base32!")
}

// manyCSV is a CSV export of n logins.
func manyCSV(n int) []byte {
	var b strings.Builder
	b.WriteString("name,login,password\n")
	for i := range n {
		fmt.Fprintf(&b, "site-%03d,user%d,pw-%d\n", i, i, i)
	}
	return []byte(b.String())
}

// TestImportBatches (IE-19, SY-5): more items than fit into one head are written in several heads. A transport
// failure in the first head ends the import with a message, and a second import adds every item once.
func TestImportBatches(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	const n = 101 // devicelayer writes 100 per head
	path := tempFile(t, "many.csv", manyCSV(n))
	ref := base.fork(t)
	hasAll(t, "import", ref.of(a).must("", "import", path), fmt.Sprintf("Imported %d items", n))
	list := ref.of(a).must("", "item", "list")
	for _, want := range []string{"site-000", "site-099", "site-100"} {
		hasAll(t, "list", list, want)
	}
	// the first call after the opening of the device writes the first head
	w := base.fork(t)
	w.failAt = openCost(t, faultCall, base, a) + 1
	r := w.of(a).run("", "import", path)
	w.failAt = 0
	if r.code == 0 || !strings.Contains(r.err, errInjected.Error()) {
		t.Fatalf("the first head failing: %+v", r)
	}
	w.of(a).must("", "import", path)
	if got := strings.Count(w.of(a).must("", "item", "list"), "site-"); got != n {
		t.Fatalf("after a failure and a second import: %d items, want %d", got, n)
	}
}

// TestImportWorkerStart: when the worker cannot be started (the executable is unknown or gone), the import fails with
// the reason and writes nothing; a worker started without namespaces does not ask the sandbox for them. Not
// parallel: it replaces the package's worker hooks.
func TestImportWorkerStart(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	csv := tempFile(t, "in.csv", []byte(importCSV))
	oldExe, oldApply, oldFiles := workerExe, workerApply, workerFiles
	defer func() { workerExe, workerApply, workerFiles = oldExe, oldApply, oldFiles }()
	workerExe = func() (string, error) { return "", errors.New("executable unknown") }
	a.fail("executable unknown", "", "import", csv)
	workerExe = func() (string, error) { return filepath.Join(t.TempDir(), "gone"), nil }
	a.fail("no such file or directory", "", "import", csv)
	if strings.Contains(a.must("", "item", "list"), "GitHub") {
		t.Fatal("an import without a worker wrote items")
	}

	in, err := os.Open(csv)
	noErr(t, err)
	defer func() { _ = in.Close() }()
	gotNS := true
	workerApply = func(_ sandbox.Limits, ns bool) (sandbox.Level, error) { gotNS = ns; return sandbox.Level{}, nil }
	workerFiles = func() (*os.File, *os.File) { return in, nil }
	req, _ := cbor.Marshal(workerRequest{V: 1, Format: importer.FormatCSV, CPU: 1, Files: 8})
	var out bytes.Buffer
	e := &env{stdin: bytes.NewReader(req), stdout: &out, stderr: &out,
		getenv: func(k string) string { return map[string]string{envWorker: "1", sandbox.EnvNamespaces: "0"}[k] }}
	noErr(t, cmdImportWorker(context.Background(), e, nil))
	if gotNS {
		t.Fatal("a worker started without namespaces asked the sandbox for them")
	}
}
