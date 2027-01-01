package vaultapp

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// opened decrypts a backup and returns the titles of each vault by name.
func opened(t *testing.T, file, code string) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(file)
	must(t, err)
	c, err := crypto.ParseCode(code)
	must(t, err)
	var doc bytes.Buffer
	must(t, importer.OpenExport(bytes.NewReader(raw), c, &doc))
	var out struct {
		Server string `json:"server"`
		Vaults []struct {
			Name  string             `json:"name"`
			Items []importer.SymItem `json:"items"`
		} `json:"vaults"`
		ServerData json.RawMessage `json:"server_data"`
	}
	must(t, json.Unmarshal(doc.Bytes(), &out))
	if out.Server == "" || !strings.Contains(string(out.ServerData), "server-export") {
		t.Fatalf("header %+v", out)
	}
	titles := map[string][]string{}
	for _, v := range out.Vaults {
		titles[v.Name] = []string{}
		for _, it := range v.Items {
			titles[v.Name] = append(titles[v.Name], it.Title)
		}
	}
	return titles
}

// TestExportData (05 EX-2 to EX-4, 11 IE-20, IE-21): the backup holds every vault and opens with the code of the result, a file
// in clear holds the chosen vaults; the key store asks first, and nothing is written when the user or the server stops it.
func TestExportData(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	file := filepath.Join(t.TempDir(), "export")
	x.dt.savePath = file
	x.dt.openPath = filepath.Join(t.TempDir(), "a.txt")
	must(t, os.WriteFile(x.dt.openPath, []byte("a"), 0o600))
	_, err := x.b.CreateItem(x.app.s.personal().String(), ItemDraft{Type: "note", Title: "Zettel"})
	must(t, err)
	personal, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: x.app.s.personal().String()}})
	must(t, err)
	_, err = x.b.AddAttachment(personal[0].ID)
	must(t, err)

	r, err := x.b.ExportData("backup", nil, "")
	must(t, err)
	if !r.Saved || r.Items != 0 || len(r.Left) != 0 || len(r.Notes) != 0 || x.store.loads != 1 {
		t.Fatalf("backup %+v, key store asked %d times", r, x.store.loads)
	}
	all := opened(t, file, r.Code)
	if len(all) != len(x.app.s.vaults) || !slices.Contains(all["personal"], personal[0].Title) {
		t.Fatalf("exported %v", all)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file %v %v", st, err)
	}
	again, err := x.b.ExportData("backup", nil, "")
	must(t, err)
	if again.Code == r.Code {
		t.Fatal("the same code twice")
	}

	r, err = x.b.ExportData("csv", []string{x.app.s.personal().String()}, "")
	must(t, err)
	raw, err := os.ReadFile(file)
	must(t, err)
	if r.Code != "" || r.Items != len(personal) || strings.Count(string(raw), "\npersonal,") != len(personal) {
		t.Fatalf("csv %+v:\n%s", r, raw)
	}
	if len(r.Notes) != 1 || r.Notes[0] != (ExportNote{Title: personal[0].Title, Code: "attachment"}) {
		t.Fatalf("notes %+v", r.Notes)
	}
	r, err = x.b.ExportData("cxf", nil, "")
	must(t, err)
	if raw, err = os.ReadFile(file); err != nil || r.Items <= len(personal) || !json.Valid(raw) {
		t.Fatalf("cxf %+v %v", r, err)
	}

	must(t, os.Remove(file))
	none := func(name string, want Code) {
		t.Helper()
		for _, format := range []string{"backup", "csv"} {
			r, err := x.b.ExportData(format, nil, "")
			if want == "" {
				must(t, err)
			} else {
				wantCode(t, err, want)
			}
			if r.Saved || r.Code != "" || want == "" && (r.Left == nil || r.Notes == nil) {
				t.Errorf("%s: %+v", name, r)
			}
			if ls, err := os.ReadDir(filepath.Dir(file)); err != nil || len(ls) != 0 {
				t.Errorf("%s: left %v %v", name, ls, err)
			}
		}
	}
	x.store.cancel = true
	none("key store", CodeCancelled)
	x.store.cancel = false
	x.dt.savePath = ""
	none("dialog", "")
	x.dt.savePath = filepath.Join(file, "no", "directory")
	none("path", CodeUnknown)
	x.dt.savePath = file
	_, err = x.b.ExportData("pdf", nil, "")
	wantCode(t, err, CodeInvalid)
	x.w.net.failAt = x.w.net.calls + 1
	_, err = x.b.ExportData("backup", nil, "")
	wantCode(t, err, CodeUnknown)
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a failed backup left a file")
	}
	if _, err := x.app.s.writeExport(t.Context(), io.Discard, "pdf", nil); err == nil {
		t.Fatal("an unknown format")
	}
	full, err := os.Create(filepath.Join(t.TempDir(), "closed"))
	must(t, err)
	must(t, full.Close())
	if _, err := x.app.s.writeExport(t.Context(), full, "csv", nil); err == nil {
		t.Fatal("into a closed file")
	}
	must(t, x.b.Lock())
	loads := x.store.loads
	_, err = x.b.ExportData("backup", nil, "")
	wantCode(t, err, CodeLocked)
	wantCode(t, x.app.present(t.Context(), ""), CodeLocked)
	if x.store.loads != loads {
		t.Fatal("a locked app asks the key store")
	}
}

// TestExportLeft: vaults whose org forbids exports and vaults this device cannot use now are named and not in the file.
func TestExportLeft(t *testing.T) {
	f := newFamily(t)
	org := f.bob.eng.State().Orgs[0].Org.Org
	p := logs.DefaultPolicy()
	p.Export = false
	_, err := f.bob.eng.SetPolicy(f.ctx, f.bob.d, org, p)
	must(t, err)
	x := f.desk()
	x.pair()
	file := filepath.Join(t.TempDir(), "export")
	x.dt.savePath = file
	var team string
	for _, v := range x.app.s.vaults {
		if v.id == f.teamVlt {
			team = v.name
		}
	}
	r, err := x.b.ExportData("backup", nil, "")
	must(t, err)
	if !slices.Equal(r.Left, []string{team}) {
		t.Fatalf("left %q, want %q", r.Left, team)
	}
	if all := opened(t, file, r.Code); all[team] != nil || len(all) != len(x.app.s.vaults)-1 {
		t.Fatalf("exported %v", all)
	}
	other, own := x.app.s.anchorVaults()[0], x.app.s.personal().String()
	before, err := x.b.ExportData("csv", []string{own}, "")
	must(t, err)
	x.app.s.unsynced = append(x.app.s.unsynced, other.ID)
	r, err = x.b.ExportData("csv", []string{own}, "")
	must(t, err)
	if r.Items != before.Items || len(r.Left) != 0 {
		t.Fatalf("a vault that nobody asked for did not sync: %+v", r)
	}
	r, err = x.b.ExportData("csv", []string{other.ID.String()}, "")
	must(t, err)
	if r.Items != 0 || !slices.Equal(r.Left, []string{other.Name}) {
		t.Fatalf("a vault that did not sync: %+v", r)
	}
}

// TestExportWithKey (05 EX-4): a device whose key store has no copy asks for one of its security keys, with the PIN; without the
// key nothing is written.
func TestExportWithKey(t *testing.T) {
	_, x := paired(t)
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	x.dt.savePath = filepath.Join(t.TempDir(), "export")
	saved := func(pin string, want Code) {
		t.Helper()
		r, err := x.b.ExportData("csv", nil, pin)
		if want == "" {
			must(t, err)
		} else {
			wantCode(t, err, want)
		}
		if _, err := os.Stat(x.dt.savePath); r.Saved != (want == "") || (err == nil) != (want == "") {
			t.Fatalf("pin %q: %+v, file %v", pin, r, err)
		}
	}
	clear(x.store.secrets) // the copy is gone, the record does not say so
	saved("", CodePINRequired)
	// Nor is the PIN of a TPM asked for that no longer has the secret: the key would get it.
	store := x.app.s.rec.KeyStore
	x.app.cfg.TPM, x.app.s.rec.KeyStore = newFakeTPM(), keystore.KindTPM2
	saved("", CodePINRequired)
	x.app.s.rec.KeyStore = store
	saved("4321", CodePINInvalid)
	must(t, x.b.RemoveKeyStoreCopy("1234"))
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{PIN: "1234"}).Opener()
	saved("1234", CodeKeyNotEnrolled)
	_, end, err := x.app.beginKeyCeremony(t.Context())
	must(t, err)
	saved("1234", CodeKeyBusy)
	end()
	x.app.cfg.SecurityKeys = key.Opener()
	loads := x.store.loads
	saved("1234", "")
	if x.store.loads != loads {
		t.Fatal("asked a key store that has no copy")
	}
}

// TestBackupFile: the phone writes the backup into the document the system opened, and closes it.
func TestBackupFile(t *testing.T) {
	_, x := paired(t)
	m := NewMobile(x.app)
	path := filepath.Join(t.TempDir(), "backup")
	file := func() *os.File {
		f, err := os.Create(path)
		must(t, err)
		return f
	}
	f := file()
	r, err := m.Backup(f)
	must(t, err)
	if _, err := io.WriteString(f, "x"); err == nil {
		t.Fatal("the file is open")
	}
	if all := opened(t, path, r.Code); len(all["personal"]) == 0 {
		t.Fatalf("exported %v", all)
	}
	x.store.cancel = true
	for _, closed := range []bool{false, true} {
		f := file()
		if closed {
			must(t, f.Close())
		}
		if _, err := m.Backup(f); err != CodeCancelled {
			t.Fatalf("without the user: %v", err)
		}
	}
	x.store.cancel = false
	f = file()
	must(t, f.Close())
	if r, err := m.Backup(f); err == nil || r.Code != "" {
		t.Fatalf("into a closed file: %+v %v", r, err)
	}
	x.w.net.down = client.ErrUnavailable
	if _, err := m.Backup(file()); err != CodeUnavailable {
		t.Fatalf("offline: %v", err)
	}
}
