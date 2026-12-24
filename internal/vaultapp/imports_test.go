package vaultapp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/importworker"
)

// testWorker is this test binary, which acts as the import worker (TestMain), like the app's own binary.
var testWorker string

// importBatch is the number of items that an import writes per head (devicelayer).
const importBatch = 100

// TestMain lets the test binary act as the import worker: the app starts ImportWorker (this binary) with the marker
// of IE-1, so the tests run the real worker process with its sandbox.
func TestMain(m *testing.M) {
	if importworker.Requested(os.Args[1:], os.Getenv) {
		workerExit(importworker.Main(os.Stdin, os.Stdout, os.Getenv))
	}
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	testWorker = exe
	os.Exit(m.Run())
}

// workerExit ends the worker process (not os.Exit inside TestMain, which coverage tools wrap to print on stdout).
func workerExit(code int) { os.Exit(code) }

// importFile writes a file to import and lets the fake dialog pick it.
func (x *desk) importFile(name string, data []byte) {
	x.w.t.Helper()
	p := filepath.Join(x.w.t.TempDir(), name)
	must(x.w.t, os.WriteFile(p, data, 0o600))
	x.dt.openPath = p
}

func (x *desk) preview(r ImportRequest) ImportPreview {
	x.w.t.Helper()
	if r.Format == "" {
		r.Format = importer.FormatAuto
	}
	if r.VaultID == "" {
		r.VaultID = x.personalID()
	}
	p, err := x.b.ImportPreview(r)
	must(x.w.t, err)
	return p
}

func TestImportCSV(t *testing.T) {
	_, x := paired(t)
	var csv strings.Builder
	csv.WriteString("title,username,password,url\n")
	csv.WriteString("Mail,alice@example.org,old,https://mail.example.org/login\n") // a duplicate of the vault's item
	for i := range 120 {
		fmt.Fprintf(&csv, "Site %d,user%d,pw%d,https://s%d.example.org\n", i, i, i, i)
	}
	csv.WriteString("Site 0,user0,again,https://s0.example.org\n") // a duplicate within the file
	x.importFile("export.csv", []byte(csv.String()))
	f, err := x.b.ChooseImportFile()
	must(t, err)
	if f == nil || f.Name != "export.csv" || f.Format != importer.FormatCSV {
		t.Fatalf("%+v", f)
	}
	p := x.preview(ImportRequest{})
	if p.State != importReady || p.Items != 120 || len(p.Duplicates) != 2 || p.Duplicates[0] != "Mail" ||
		p.Isolation == "" || p.Format != importer.FormatCSV || len(p.Types) != 1 || p.Types[0].Count != 120 {
		t.Fatalf("%+v", p)
	}
	// with duplicates allowed, only the vault's item would still be new
	if p := x.preview(ImportRequest{AllowDuplicates: true}); p.Items != 122 || len(p.Duplicates) != 0 {
		t.Fatalf("%+v", p)
	}
	p = x.preview(ImportRequest{})
	// another device writes one of the items meanwhile: it is not written twice
	x.w.phone.put(x.w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "Site 5",
		URLs: []string{"https://s5.example.org"}, Fields: []items.Field{{Kind: items.KindUsername, Value: "user5"}}})
	_, err = x.b.SyncNow()
	must(t, err)
	res, err := x.b.ImportCommit()
	must(t, err)
	if res.Imported != 119 || res.Duplicates != 1 {
		t.Fatalf("%+v", res)
	}
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	if len(list) != 121 {
		t.Fatal(len(list))
	}
	// the dialog ended with the commit
	_, err = x.b.ImportCommit()
	wantCode(t, err, CodeNotFound)
	_, err = x.b.ImportPreview(ImportRequest{Format: importer.FormatAuto, VaultID: x.personalID()})
	wantCode(t, err, CodeNotFound)
	if _, err := x.b.ImportCommit(); err == nil {
		t.Fatal("commit without preview")
	}
}

func ppk(t *testing.T, version int, kdf *crypto.Argon2Params) []byte {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	text, err := crypto.MarshalPPK(k, "deploy", []byte("pp"), version, kdf)
	must(t, err)
	return []byte(text)
}

func TestImportPasswordAndKDF(t *testing.T) {
	_, x := paired(t)
	x.importFile("deploy.ppk", ppk(t, 3, &crypto.Argon2Params{Variant: crypto.Argon2id, Memory: 8192, Iterations: 65,
		Parallelism: 1, Salt: []byte("0123456789abcdef")}))
	_, err := x.b.ChooseImportFile()
	must(t, err)
	if p := x.preview(ImportRequest{}); p.State != importPassword || p.WrongPassword || p.Format != importer.FormatPPK {
		t.Fatalf("%+v", p)
	}
	_, err = x.b.ImportPreview(ImportRequest{Format: importer.FormatAuto, VaultID: x.personalID(), ConfirmKdf: true})
	wantCode(t, err, CodeInvalid) // nothing to confirm yet
	pw := "pp"
	p := x.preview(ImportRequest{Password: &pw})
	if p.State != importKDF || p.Kdf == nil || p.Kdf.Kind != "argon2id" || p.Kdf.Iterations != 65 ||
		p.Kdf.MemoryMiB != 8 || p.Kdf.Parallelism != 1 {
		t.Fatalf("%+v", p)
	}
	wrong := "nope"
	if p := x.preview(ImportRequest{Password: &wrong, ConfirmKdf: true}); p.State != importPassword || !p.WrongPassword {
		t.Fatalf("%+v", p)
	}
	// the confirmation allows exactly the reported cost, once: a wrong password asked again
	if p := x.preview(ImportRequest{Password: &pw}); p.State != importKDF {
		t.Fatalf("%+v", p)
	}
	p = x.preview(ImportRequest{Password: &pw, ConfirmKdf: true})
	if p.State != importReady || p.Items != 1 || p.Types[0].Type != items.TypeSSHKey {
		t.Fatalf("%+v", p)
	}
	res, err := x.b.ImportCommit()
	must(t, err)
	if res.Imported != 1 {
		t.Fatalf("%+v", res)
	}
}

// symbolonExport is a plaintext Symbolon export (05 EX-2) with an attachment, a trashed item and a second vault.
func symbolonExport(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := importer.NewSymWriter(&buf, importer.SymHeader{Created: "2026-12-02T00:00:00Z", Server: origin,
		Account: importer.SymAccount{ID: "aa", Handle: handle, Fingerprint: "fp"}})
	w.Vault("01", "personal", "personal")
	w.Item(&importer.SymItem{ID: "i1", SymRevision: importer.SymRevision{Rev: 1, Type: items.TypeNote, Title: "scan notes",
		Attachments: []importer.SymAttachment{{ID: "a1", Name: "a.txt", MediaType: "text/plain", Length: 5,
			Data: base64.RawURLEncoding.EncodeToString([]byte("hello"))}}}})
	w.Item(&importer.SymItem{ID: "i2", SymRevision: importer.SymRevision{Rev: 1, Type: items.TypeNote, Title: "old",
		Trashed: 1}})
	w.Vault("02", "shared", "team")
	w.Item(&importer.SymItem{ID: "i3", SymRevision: importer.SymRevision{Rev: 1, Type: items.TypeNote, Title: "plan"}})
	must(t, w.Close(json.RawMessage(`null`)))
	return buf.Bytes()
}

func TestImportSymbolonExport(t *testing.T) {
	_, x := paired(t)
	x.importFile("symbolon.json", symbolonExport(t))
	f, err := x.b.ChooseImportFile()
	must(t, err)
	if f.Format != importer.FormatSymbolon {
		t.Fatal(f.Format)
	}
	p := x.preview(ImportRequest{})
	if p.State != importReady || p.Items != 2 || p.Attachments != 1 || len(p.Skips) != 1 || p.Skips[0].Code != "trash" {
		t.Fatalf("%+v", p)
	}
	res, err := x.b.ImportCommit()
	must(t, err)
	if res.Imported != 2 {
		t.Fatalf("%+v", res)
	}
	var found bool
	for _, e := range x.app.s.entries {
		if e.plain.Title == "scan notes" {
			found = len(e.plain.Attachments) == 1
		}
	}
	if !found {
		t.Fatal("attachment not imported")
	}
}

func TestImportRefusals(t *testing.T) {
	w, x := paired(t)
	// no file chosen
	x.dt.openPath = ""
	f, err := x.b.ChooseImportFile()
	if err != nil || f != nil {
		t.Fatal(f, err)
	}
	x.dt.dlgErr = errInjected
	_, err = x.b.ChooseImportFile()
	wantCode(t, err, CodeUnknown)
	x.dt.dlgErr = nil
	x.dt.openPath = t.TempDir() // a directory
	_, err = x.b.ChooseImportFile()
	wantCode(t, err, CodeInvalid)
	_, err = x.b.ImportPreview(ImportRequest{Format: importer.FormatAuto, VaultID: x.personalID()})
	wantCode(t, err, CodeNotFound) // no file
	x.importFile("x.csv", []byte("title\nx\n"))
	_, err = x.b.ChooseImportFile()
	must(t, err)
	for _, r := range []struct {
		req  ImportRequest
		code Code
	}{
		{ImportRequest{Format: importer.FormatAuto, VaultID: "zz"}, CodeNotFound},
		{ImportRequest{Format: importer.FormatAuto, VaultID: logs.NewID().String()}, CodeNotFound},
		{ImportRequest{Format: "xml", VaultID: x.personalID()}, CodeInvalid},
	} {
		_, err := x.b.ImportPreview(r.req)
		wantCode(t, err, r.code)
	}
	// a file the forced parser does not read, and one beyond its limits
	if p := x.preview(ImportRequest{Format: importer.FormatKDBX}); p.State != importFailed || p.Problem != "format" {
		t.Fatalf("%+v", p)
	}
	if p := x.preview(ImportRequest{Format: importer.FormatCXF}); p.State != importFailed || p.Problem != "format" {
		t.Fatalf("%+v", p)
	}
	// a read-only vault
	x.app.mu.Lock()
	x.app.s.vaults[0].writable = false
	x.app.mu.Unlock()
	_, err = x.b.ImportPreview(ImportRequest{Format: importer.FormatAuto, VaultID: x.personalID()})
	wantCode(t, err, CodeInvalid)
	x.app.mu.Lock()
	x.app.s.vaults[0].writable = true
	x.app.mu.Unlock()
	// while a worker runs, a second preview, a new file and a cancel are refused
	x.app.mu.Lock()
	x.app.importBusy = true
	x.app.mu.Unlock()
	_, err = x.b.ImportPreview(ImportRequest{Format: importer.FormatAuto, VaultID: x.personalID()})
	wantCode(t, err, CodeInvalid)
	_, err = x.b.ChooseImportFile()
	wantCode(t, err, CodeInvalid)
	wantCode(t, x.b.CancelImport(), CodeInvalid)
	x.app.mu.Lock()
	x.app.importBusy = false
	x.app.mu.Unlock()
	must(t, x.b.CancelImport())
	must(t, x.b.CancelImport()) // nothing open
	// a worker that does not start fails the preview
	x.importFile("y.csv", []byte("title\ny\n"))
	_, err = x.b.ChooseImportFile()
	must(t, err)
	x.app.cfg.ImportWorker = filepath.Join(t.TempDir(), "gone")
	if p := x.preview(ImportRequest{}); p.State != importFailed || p.Problem != "worker" {
		t.Fatalf("%+v", p)
	}
	// without a worker binary the app offers no import
	x.app.cfg.ImportWorker = ""
	_, err = x.b.ChooseImportFile()
	wantCode(t, err, CodeUnavailable)
	x.app.cfg.ImportWorker = testWorker
	// locking drops the dialog
	x.b.app.Lock()
	if x.app.imp != nil {
		t.Fatal("import kept while locked")
	}
	_, err = x.b.ChooseImportFile()
	wantCode(t, err, CodeLocked)
	_ = w
}

func TestImportCommitFailure(t *testing.T) {
	w, x := paired(t)
	x.importFile("x.csv", []byte("title\nx\n"))
	_, err := x.b.ChooseImportFile()
	must(t, err)
	if p := x.preview(ImportRequest{}); p.State != importReady {
		t.Fatalf("%+v", p)
	}
	w.net.failAt = w.net.calls + 1
	_, err = x.b.ImportCommit()
	if err == nil {
		t.Fatal("commit despite a failing server")
	}
	w.net.failAt = 0
	_, err = x.b.ImportCommit()
	wantCode(t, err, CodeNotFound) // the dialog ended
}

func TestImportNoteCodes(t *testing.T) {
	if noteCode(importer.HintLoad) != "hint-load" || noteCode("something new") != "other" {
		t.Fatal("note codes")
	}
	for text, code := range importNoteCodes {
		if code == "" || text == "" {
			t.Fatal("empty code")
		}
	}
}

// TestImportUnits covers the answers to worker failures, duplicates against trashed items and items of other vaults,
// and the refusals of the writer.
func TestImportUnits(t *testing.T) {
	_, x := paired(t)
	x.app.mu.Lock()
	defer x.app.mu.Unlock()
	s := x.app.s
	run := &importRun{s: s, imp: &importState{}, vault: s.personal(), format: importer.FormatKDBX}
	for err, want := range map[error]string{importer.ErrUnsupported: "unsupported", importer.ErrTooLarge: "too-large",
		importer.ErrKDFLimit: "kdf-limit", importer.ErrRestricted: "restricted", importer.ErrFormat: "format"} {
		if p := x.app.finishPreview(run, &importer.StreamResult{Err: err}, nil); p.State != importFailed || p.Problem != want {
			t.Fatalf("%v: %+v", err, p)
		}
	}
	// a trashed item, an item of another vault and one that this client does not read are no duplicates
	other := logs.NewID()
	trashed := &items.Plain{Type: items.TypeNote, Title: "gone", Trashed: 1}
	elsewhere := &items.Plain{Type: items.TypeNote, Title: "there"}
	s.entries[key{vault: s.personal(), item: logs.NewID()}] = &entry{key: key{vault: s.personal()}, plain: trashed}
	s.entries[key{vault: other, item: logs.NewID()}] = &entry{key: key{vault: other}, plain: elsewhere}
	s.entries[key{vault: s.personal(), item: logs.NewID()}] = &entry{key: key{vault: s.personal()}, plain: &items.Plain{}}
	list, dups := s.planImport(s.personal(), []importer.Item{{Plain: &items.Plain{Type: items.TypeNote, Title: "gone"}},
		{Plain: &items.Plain{Type: items.TypeNote, Title: "there"}}, {Plain: &items.Plain{Type: items.TypeNote}}}, false)
	if len(list) != 3 || len(dups) != 0 {
		t.Fatal(list, dups)
	}
	// the writer refuses an unknown and a read-only vault
	if err := s.importItems(x.w.ctx, other, list); err != CodeNotFound {
		t.Fatal(err)
	}
	s.vaults[0].writable = false
	if err := s.importItems(x.w.ctx, s.personal(), list); err == nil {
		t.Fatal("read-only vault written")
	}
	s.vaults[0].writable = true
	// a vault that does not sync before the import is not written
	x.w.net.noLogs = []logs.ID{s.personal()}
	if err := s.importItems(x.w.ctx, s.personal(), list); !errors.Is(err, errInjected) || stored(err) == nil {
		t.Fatalf("unsynced vault: %v", err)
	}
	x.w.net.noLogs = nil
	// a commit without a ready preview
	f, err := os.Open(os.DevNull)
	must(t, err)
	x.app.imp = &importState{file: f}
	if _, err := x.app.commitImport(x.w.ctx, s); err != CodeNotFound {
		t.Fatal(err)
	}
}

// TestImportLockDuringWorker: a lock while the worker runs discards its result.
func TestImportLockDuringWorker(t *testing.T) {
	_, x := paired(t)
	x.importFile("x.csv", []byte("title\nx\n"))
	_, err := x.b.ChooseImportFile()
	must(t, err)
	slow := filepath.Join(t.TempDir(), "worker")
	must(t, os.WriteFile(slow, []byte("#!/bin/sh\nsleep 2\n"), 0o700))
	x.app.cfg.ImportWorker = slow
	go func() {
		for {
			x.app.mu.Lock()
			running := x.app.importBusy
			x.app.mu.Unlock()
			if running {
				x.app.Lock()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	_, err = x.b.ImportPreview(ImportRequest{Format: importer.FormatAuto, VaultID: x.personalID()})
	wantCode(t, err, CodeLocked)
}
