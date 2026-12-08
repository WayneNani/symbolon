package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/sandbox"
)

const importCSV = "name,login,password,url,totp,notes,folder\n" +
	"GitHub,alice,gh-pass,https://github.com,JBSWY3DPEHPK3PXP,\"two lines\nhere\",Work\n" +
	"Mail,alice@example.org,mail-pass,https://mail.example.org,,,\n" +
	",,,,,,\n"

func TestImportCSV(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	path := tempFile(t, "export.csv", []byte(importCSV))
	out := a.must("", "import", path, "--dry-run")
	for _, want := range []string{"Dry run: would import 2 items (2 login), 0 attachments", `skipped: "": no content`,
		"Parser isolation: "} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry run %q lacks %q", out, want)
		}
	}
	for _, secret := range []string{"gh-pass", "mail-pass", "JBSWY3DP", "two lines"} {
		if strings.Contains(out, secret) {
			t.Fatalf("summary shows a secret: %q", out)
		}
	}
	if strings.Contains(a.must("", "item", "list"), "GitHub") {
		t.Fatal("dry run wrote")
	}
	out = a.must("", "import", path)
	if !strings.Contains(out, "Imported 2 items into") {
		t.Fatal(out)
	}
	got := a.must("", "item", "get", "GitHub", "--reveal")
	for _, want := range []string{"alice", "gh-pass", "https://github.com", "Work"} {
		if !strings.Contains(got, want) {
			t.Fatalf("item %q lacks %q", got, want)
		}
	}
	if !strings.Contains(a.must("", "totp", "GitHub"), "") {
		t.Fatal("totp")
	}
	// a second import finds the duplicates
	out = a.must("", "import", path)
	if !strings.Contains(out, `duplicate (not imported, --allow-duplicates imports it): "GitHub"`) ||
		!strings.Contains(out, "Imported 0 items") {
		t.Fatal(out)
	}
	out = a.must("", "import", path, "--allow-duplicates", "--map", "title=login,username=name")
	if !strings.Contains(out, "Imported 2 items") {
		t.Fatal(out)
	}
	if !strings.Contains(a.must("", "item", "list"), "alice@example.org") {
		t.Fatal("mapped title")
	}
}

func TestImportUsage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.fail("invalid usage", "", "import")
	a.fail("unknown format", "", "import", "x", "--format", "xml")
	a.fail("--map takes", "", "import", "x", "--map", "title")
	a.fail("unknown property", "", "import", "x", "--map", "colour=x")
	a.fail("no such file", "", "import", filepath.Join(t.TempDir(), "missing"))
	a.fail("not a regular file", "", "import", t.TempDir())
	a.fail("no Symbolon device", "", "import", tempFile(t, "a.csv", []byte("title\nx\n")))
	a.fail("started by 'symbolon import'", "", "import-worker")
	a.fail("no such file", "", "import", tempFile(t, "k.kdbx", []byte("x")), "--key-file", "/nonexistent/key")
	if r := a.run("", "help"); strings.Contains(r.out, "import-worker") || !strings.Contains(r.out, "import ") {
		t.Fatal("usage lists the worker")
	}
}

func TestImportPPKPasswordAndKDF(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	kdf := &crypto.Argon2Params{Variant: crypto.Argon2id, Memory: 64, Iterations: 65, Parallelism: 1, Salt: []byte("12345678")}
	text, err := crypto.MarshalPPK(k, "deploy key", []byte("pp"), 3, kdf)
	noErr(t, err)
	path := tempFile(t, "key.ppk", []byte(text))
	a.fail("not confirmed", "pp\nn\n", "import", path)
	a.fail("wrong password", "nope\ny\n", "import", path)
	r := a.run("pp\n", "import", path, "--yes")
	if r.code != 0 || !strings.Contains(r.err, "expensive key derivation (argon2id with 65 iterations, 0 MiB") {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if !strings.Contains(a.must("", "ssh-key", "list"), "deploy key") {
		t.Fatal("key not imported")
	}
	a.fail("no input", "", "import", path)
}

func TestImportKDBXPrompts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	broken := tempFile(t, "db.kdbx", append([]byte{0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5}, 1, 0, 4, 0))
	a.fail("malformed file", "pw\n", "import", broken)
	a.fail("malformed file", "\n", "import", broken, "--key-file", tempFile(t, "key", []byte("k")))
	a.fail("no input", "", "import", broken)
}

// onePUX builds a 1pux archive with a document.
func onePUX(t *testing.T) []byte {
	data, _ := json.Marshal(map[string]any{"accounts": []any{map[string]any{"vaults": []any{map[string]any{
		"attrs": map[string]any{"name": "Private"}, "items": []any{
			map[string]any{"state": "active", "categoryUuid": "006", "overview": map[string]any{"title": "Scan"},
				"details": map[string]any{"documentAttributes": map[string]any{"fileName": "scan.pdf", "documentId": "d1"}}},
			map[string]any{"state": "active", "categoryUuid": "001", "overview": map[string]any{"title": "Site", "url": "https://s.example"},
				"details": map[string]any{"loginFields": []any{map[string]any{"value": "u", "designation": "username"},
					map[string]any{"value": "pw-1pux", "designation": "password"}}}},
		}}}}}})
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, b := range map[string][]byte{"export.data": data, "files/d1__scan.pdf": []byte("%PDF-1.7 test")} {
		f, err := z.Create(name)
		noErr(t, err)
		_, _ = f.Write(b)
	}
	noErr(t, z.Close())
	return buf.Bytes()
}

func TestImportAttachmentsAndExportRoundTrip(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	out := a.must("", "import", tempFile(t, "export.1pux", onePUX(t)))
	if !strings.Contains(out, "Importing 2 items (1 file, 1 login), 1 attachments") {
		t.Fatal(out)
	}
	if !strings.Contains(a.must("", "item", "attachments", "Scan"), "scan.pdf") {
		t.Fatal("attachment")
	}
	a.must("", "item", "add", "--type", "note", "--title", "Plain note")
	dir := t.TempDir()
	cxf := filepath.Join(dir, "out.cxf")
	a.fail("not confirmed", "no\n", "export", "--format", "cxf", "--out", cxf)
	out = a.must("plaintext\n", "export", "--format", "cxf", "--out", cxf)
	if !strings.Contains(out, "Wrote 3 items") || !strings.Contains(out, importer.OmitAttachments) {
		t.Fatal(out)
	}
	if st, _ := os.Stat(cxf); st.Mode().Perm() != 0o600 {
		t.Fatal("mode")
	}
	a.fail("file exists", "plaintext\n", "export", "--format", "cxf", "--out", cxf)
	csv := filepath.Join(dir, "out.csv")
	a.must("plaintext\n", "export", "--format", "csv", "--out", csv, "--vault", "personal")
	// a second account imports both
	b := w.cli()
	b.initAccount("bob")
	if out := b.must("", "import", cxf); !strings.Contains(out, "Imported 3 items") {
		t.Fatal(out) // the file item arrives as a note with its title: files travel only with CXP
	}
	if !strings.Contains(b.must("", "item", "get", "Site", "--reveal"), "pw-1pux") {
		t.Fatal("cxf round trip")
	}
	if out := b.must("", "import", csv, "--format", "csv"); !strings.Contains(out, "Imported 0 items") ||
		strings.Count(out, "duplicate (") != 3 {
		t.Fatal(out) // every item of the CSV export is already there
	}
	a.fail("invalid usage", "", "export")
	a.fail("needs --out", "", "export", "--format", "cxf")
	a.fail("cxf or csv", "", "export", "--format", "xml", "--out", cxf+"2")
	a.fail("invalid usage", "", "export", "extra", "--out", cxf+"2", "--format", "csv")
	a.fail("no vault", "plaintext\n", "export", "--format", "csv", "--out", cxf+"3", "--vault", "nope")
	a.fail("no input", "", "export", "--format", "csv", "--out", cxf+"4")
}

// workerRun runs the real worker process on data with a request.
func workerRun(t *testing.T, data []byte, req workerRequest, limits importer.StreamLimits) (*importer.StreamResult, error) {
	t.Helper()
	f, err := os.Open(tempFile(t, "in", data))
	noErr(t, err)
	defer func() { _ = f.Close() }()
	return runWorkerProcess(context.Background(), f, nil, &req, limits)
}

// TestWorkerResourceLimits: a key derivation beyond the CPU or memory limit stops the worker; nothing is returned
// (IE-6). The limits are injected through the request.
func TestWorkerResourceLimits(t *testing.T) {
	t.Parallel()
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	text, _ := crypto.MarshalPPK(k, "", []byte("pp"), 2, nil) // version 2: no Argon2, cheap to write
	allow := kdfOf(importer.KDFLimits{ArgonMemory: 1 << 21, ArgonIterations: 1024, ArgonParallelism: 64})
	req := workerRequest{V: 1, Format: importer.FormatPPK, Password: []byte("pp"), UsePassword: true, KDF: allow,
		CPU: 1, Memory: 1 << 30, Files: 64}
	// a version 3 file whose Argon2 cost exceeds one second of CPU
	h := strings.Replace(text, "PuTTY-User-Key-File-2", "PuTTY-User-Key-File-3", 1)
	h = strings.Replace(h, "Private-Lines:", "Key-Derivation: Argon2id\nArgon2-Memory: 65536\nArgon2-Passes: 1000\n"+
		"Argon2-Parallelism: 1\nArgon2-Salt: 3132333435363738\nPrivate-Lines:", 1)
	_, err := workerRun(t, []byte(h), req, importer.DefaultStreamLimits)
	if !errors.Is(err, errWorker) {
		t.Fatalf("cpu: %v", err)
	}
	if !sandbox.RaceEnabled { // the race detector runs without a memory limit
		req.CPU, req.Memory = 60, 256<<20
		h2 := strings.Replace(h, "Argon2-Memory: 65536", "Argon2-Memory: 1048576", 1)
		h2 = strings.Replace(h2, "Argon2-Passes: 1000", "Argon2-Passes: 1", 1)
		_, err = workerRun(t, []byte(h2), req, importer.DefaultStreamLimits)
		if !errors.Is(err, errWorker) {
			t.Fatalf("memory: %v", err)
		}
	}
	// a stream above the parent's limit is discarded
	req = workerRequest{V: 1, Format: importer.FormatCSV, CPU: 10, Memory: 1 << 30, Files: 64}
	l := importer.DefaultStreamLimits
	l.Total = 10
	_, err = workerRun(t, []byte("title\nx\n"), req, l)
	if !errors.Is(err, errWorker) {
		t.Fatalf("stream: %v", err)
	}
	sr, err := workerRun(t, []byte("title\nx\n"), req, importer.DefaultStreamLimits)
	if err != nil || len(sr.Result.Items) != 1 || sr.Isolation == "" {
		t.Fatal(err)
	}
}

func TestRunWorkerInProcess(t *testing.T) {
	t.Parallel()
	noApply := func(sandbox.Limits) (string, error) { return "test", nil }
	enc := func(r workerRequest) *bytes.Reader { b, _ := cbor.Marshal(r); return bytes.NewReader(b) }
	file := func(data []byte) *os.File {
		f, err := os.Open(tempFile(t, "in", data))
		noErr(t, err)
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	var out bytes.Buffer
	if err := runWorker(bytes.NewReader([]byte{0xff}), nil, nil, &out, noApply); !errors.Is(err, errWorkerRequest) {
		t.Fatal(err)
	}
	if err := runWorker(enc(workerRequest{V: 2}), nil, nil, &out, noApply); !errors.Is(err, errWorkerRequest) {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := runWorker(enc(workerRequest{V: 1}), nil, nil, &out, func(sandbox.Limits) (string, error) { return "", boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	cases := []struct {
		req  workerRequest
		in   *os.File
		kf   *os.File
		want error
	}{
		{workerRequest{V: 1, Format: importer.FormatCSV}, nil, nil, importer.ErrFormat},
		{workerRequest{V: 1, Format: importer.FormatCSV}, file([]byte("title\nx\n")), nil, nil},
		{workerRequest{V: 1, Format: importer.FormatKDBX, KeyFile: true}, file([]byte("x")), nil, importer.ErrFormat},
		{workerRequest{V: 1, Format: importer.FormatKDBX, KeyFile: true}, file([]byte("x")), file(make([]byte, importer.MaxKeyFile+1)), importer.ErrTooLarge},
	}
	for i, c := range cases {
		var buf bytes.Buffer
		noErr(t, runWorker(enc(c.req), c.in, c.kf, &buf, noApply))
		sr, err := importer.ReadStream(&buf, importer.DefaultStreamLimits)
		noErr(t, err)
		if c.want == nil {
			if sr.Err != nil {
				t.Fatal(i, sr.Err)
			}
			continue
		}
		if !errors.Is(sr.Err, c.want) {
			t.Fatalf("case %d: %v", i, sr.Err)
		}
	}
	dir, _ := os.Open(t.TempDir())
	defer func() { _ = dir.Close() }()
	if _, err := readBounded(dir, 10); !errors.Is(err, importer.ErrFormat) {
		t.Fatal(err)
	}
	if got, err := workerOutcome(&importer.StreamResult{}, nil, errors.New("exit status 1")); got != nil || !errors.Is(err, errWorker) {
		t.Fatal("exit status")
	}
}

func TestDupKey(t *testing.T) {
	a := &items.Plain{Title: "t", URLs: []string{"u"}, Fields: []items.Field{{Kind: items.KindPassword, Value: "p"},
		{Kind: items.KindUsername, Value: "n"}, {Kind: items.KindUsername, Value: "second"}}}
	if dupKey(a) != "t\x00n\x00u" || dupKey(&items.Plain{Title: "t"}) != "t\x00\x00" {
		t.Fatal(dupKey(a))
	}
	if quoteArg("it's") != `'it'\''s'` {
		t.Fatal("quote")
	}
}

// TestPrintImportIsolation: a reduced isolation level is printed with a warning, a full one without (IE-3).
func TestPrintImportIsolation(t *testing.T) {
	t.Parallel()
	for level, warn := range map[string]bool{"reduced (limits; not isolated: files)": true,
		"namespaces, empty root, seccomp, limits": false} {
		var out, errb bytes.Buffer
		printImport(&env{stdout: &out, stderr: &errb}, &importer.Result{}, &importPlan{}, level, true)
		if !strings.Contains(out.String(), "Parser isolation: "+level+".") ||
			strings.Contains(errb.String(), "warning: the parser ran with reduced isolation") != warn {
			t.Fatalf("%q: %q %q", level, out.String(), errb.String())
		}
	}
}

// TestImportWorkerCommand runs the worker command in this process with a fake sandbox and injected descriptors.
func TestImportWorkerCommand(t *testing.T) { // not parallel: replaces package variables
	in, err := os.Open(tempFile(t, "in.csv", []byte("title\nx\n")))
	noErr(t, err)
	defer func() { _ = in.Close() }()
	oldApply, oldFiles := workerApply, workerFiles
	defer func() { workerApply, workerFiles = oldApply, oldFiles }()
	var gotNS bool
	workerApply = func(_ sandbox.Limits, ns bool) (sandbox.Level, error) { gotNS = ns; return sandbox.Level{}, nil }
	workerFiles = func() (*os.File, *os.File) { return in, nil }
	req, _ := cbor.Marshal(workerRequest{V: 1, Format: importer.FormatCSV, CPU: 1, Files: 8})
	var out, errb bytes.Buffer
	e := &env{stdin: bytes.NewReader(req), stdout: &out, stderr: &errb,
		getenv: func(k string) string { return map[string]string{envWorker: "1", sandbox.EnvNamespaces: "1"}[k] }}
	noErr(t, cmdImportWorker(context.Background(), e, nil))
	sr, err := importer.ReadStream(&out, importer.DefaultStreamLimits)
	noErr(t, err)
	if len(sr.Result.Items) != 1 || !gotNS || !strings.HasPrefix(sr.Isolation, "reduced") {
		t.Fatalf("%+v %v", sr, gotNS)
	}
	if err := cmdImportWorker(context.Background(), e, []string{"x"}); !errors.Is(err, errUsage) {
		t.Fatal(err)
	}
	failing := errors.New("read")
	if err := runWorker(iotestErr{failing}, nil, nil, &out, nil); !errors.Is(err, failing) {
		t.Fatal(err)
	}
}

type iotestErr struct{ err error }

func (r iotestErr) Read([]byte) (int, error) { return 0, r.err }

// TestImportExportFaults: every transport, storage and read failure during an import or export ends with a message
// (fresh sweeps, docs/engineering.md).
func TestImportExportFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("", "item", "add", "--type", "note", "--title", "existing")
	csv := tempFile(t, "in.csv", []byte(importCSV))
	pux := tempFile(t, "in.1pux", onePUX(t))
	for _, f := range []fault{faultCall, faultSave, faultLoad, faultRead} {
		freshSweep(t, f, base, func(w *world) result { return w.of(a).run("", "import", csv) })
		freshSweep(t, f, base, func(w *world) result { return w.of(a).run("", "import", pux) })
		freshSweep(t, f, base, func(w *world) result {
			return w.of(a).run("plaintext\n", "export", "--format", "csv", "--out", filepath.Join(w.t.TempDir(), "o"))
		})
	}
	// an item outside the schema is not exported
	base.readAlienAt = 0
	freshSweep(t, faultAlien, base, func(w *world) result {
		return w.of(a).run("plaintext\n", "export", "--format", "cxf", "--out", filepath.Join(w.t.TempDir(), "a"))
	})
}

// confirmKDF prints a fixed text for the kind, never the worker's bytes (a compromised parser could send terminal
// control sequences, spec/11 IE-5).
func TestConfirmKDFFixedKind(t *testing.T) {
	var errb strings.Builder
	e := &env{stdin: strings.NewReader(""), stdout: &strings.Builder{}, stderr: &errb}
	noErr(t, confirmKDF(e, importer.KDF{Kind: "argon2id\x1b[2K\r(fake", Iterations: 3}, true))
	if strings.ContainsAny(errb.String(), "\x1b\r") || !strings.Contains(errb.String(), "(unknown key derivation with 3") {
		t.Fatalf("%q", errb.String())
	}
}
