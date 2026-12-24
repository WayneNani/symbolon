package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
)

var idLine = regexp.MustCompile(`(?m)^ID: .*\n`)

// shown returns `item get --reveal` of an item without its id, which an import changes.
func shownItem(c *cli, title string, vault ...string) string {
	args := append([]string{"item", "get", title, "--reveal"}, vault...)
	return idLine.ReplaceAllString(c.must("", args...), "")
}

// TestExportImportRoundTrip: the export carries history and attachment contents (05 EX-2); importing it, encrypted
// or in clear, gives another account the same items and attachments; items in the trash and the CLI's own records
// are skipped; a damaged container imports nothing (11 IE-23).
func TestExportImportRoundTrip(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw-1\n", "item", "add", "--title", "Bank", "--username", "alice", "--url", "https://bank.example.org",
		"--tag", "money", "--password")
	a.must("pw-2\n", "item", "edit", "Bank", "--password")
	a.must("JBSWY3DPEHPK3PXP\n", "item", "edit", "Bank", "--totp")
	report := randomBytes(items.ChunkSize + 4000)
	a.must("", "item", "attach", "Bank", tempFile(t, "report.bin", report))
	a.must("first\nsecond\n", "item", "add", "--type", "note", "--title", "Memo", "--notes")
	a.must("pw\n", "item", "add", "--title", "binned", "--password")
	a.must("", "item", "rm", "binned")
	a.must("", "vault", "create", "infra")
	a.must("db-pw\n", "item", "add", "--vault", "infra", "--title", "DB", "--password")
	dir := t.TempDir()
	sealed, opened, plain := filepath.Join(dir, "a.sym"), filepath.Join(dir, "a.json"), filepath.Join(dir, "p.json")
	out := a.must("", "account", "export", "--out", sealed)
	m := exportCodeRE.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "symbolon import "+sealed) {
		t.Fatalf("export: %q", out)
	}
	code := m[1]

	// the document: history newest first, the attachment's content once, at its newest occurrence
	a.must(code+"\n", "account", "export", "--open", sealed, "--out", opened)
	raw, err := os.ReadFile(opened)
	noErr(t, err)
	var doc struct {
		Vaults []struct {
			Items []importer.SymItem `json:"items"`
		} `json:"vaults"`
	}
	noErr(t, json.Unmarshal(raw, &doc))
	var bank *importer.SymItem
	for i := range doc.Vaults[0].Items {
		if doc.Vaults[0].Items[i].Title == "Bank" {
			bank = &doc.Vaults[0].Items[i]
		}
	}
	if bank == nil || len(bank.History) != 3 || bank.History[0].Rev != bank.Rev-1 || bank.HistoryEnd != "" ||
		len(bank.Attachments) != 1 || bank.History[2].Fields[1].Value != "pw-1" {
		t.Fatalf("bank %+v", bank)
	}
	if got, err := base64.RawURLEncoding.DecodeString(bank.Attachments[0].Data); err != nil || !bytes.Equal(got, report) {
		t.Fatal("attachment content", err)
	}

	// a second account imports the encrypted export
	b := w.cli()
	b.initAccount("bob")
	b.fail("no input", "", "import", sealed)
	wrong, _ := crypto.FormatCode(crypto.GenerateCode())
	b.fail("export code does not open", wrong+"\n", "import", sealed)
	b.fail("version 0.1 wrote it", wrong+"\n", "import", sealed) // cannot be told from a wrong code
	damaged := append([]byte(nil), mustRead(t, sealed)...)
	damaged[len(damaged)-10] ^= 1 // inside the last chunk
	b.fail("malformed file", code+"\n", "import", tempFile(t, "damaged.sym", damaged))
	out = b.must(code+"\n", "import", sealed, "--dry-run")
	for _, want := range []string{"Dry run: would import 3 items (1 note, 2 login), 1 attachments",
		`skipped: "binned": ` + importer.SkipTrash, importer.SkipReserved} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry run %q lacks %q", out, want)
		}
	}
	if strings.Contains(out, "pw-2") {
		t.Fatalf("dry run shows a secret: %q", out)
	}
	out = b.must(code+"\n", "import", sealed)
	if !strings.Contains(out, "Imported 3 items") {
		t.Fatal(out)
	}
	for _, title := range []string{"Bank", "Memo"} {
		if got, want := shownItem(b, title), shownItem(a, title); got != want {
			t.Fatalf("%s:\n%s\nwant\n%s", title, got, want)
		}
	}
	if db := shownItem(b, "DB"); !strings.Contains(db, "db-pw") || !strings.Contains(db, "Tags:     infra") {
		t.Fatalf("DB %s", db)
	}
	dst := filepath.Join(t.TempDir(), "report.bin")
	b.must("", "item", "download", "Bank", "report.bin", "--out", dst)
	if !bytes.Equal(mustRead(t, dst), report) {
		t.Fatal("attachment differs")
	}
	if out := b.must(code+"\n", "import", sealed); !strings.Contains(out, "Imported 0 items") {
		t.Fatal(out) // everything is a duplicate now
	}

	// the plaintext export imports the same way
	a.must("plaintext\n", "account", "export", "--plaintext", "--out", plain)
	c := w.cli()
	c.initAccount("carol")
	if out := c.must("", "import", plain); !strings.Contains(out, "Imported 3 items") {
		t.Fatal(out)
	}
	if got, want := shownItem(c, "Memo"), shownItem(a, "Memo"); got != want {
		t.Fatalf("plaintext round trip:\n%s\nwant\n%s", got, want)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	noErr(t, err)
	return b
}

// TestExportHistoryEnds: a history longer than the window and one the server withholds are marked (05 EX-2). Not
// parallel: it lowers the window.
func TestExportHistoryEnds(t *testing.T) {
	defer func(d int) { exportHistoryDepth = d }(exportHistoryDepth)
	exportHistoryDepth = 2
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Long", "--password")
	for _, u := range []string{"https://a.example.org", "https://b.example.org", "https://c.example.org"} {
		a.must("", "item", "edit", "Long", "--url", u)
	}
	a.must("pw\n", "item", "add", "--title", "Short", "--password")
	a.must("", "item", "edit", "Short", "--url", "https://s.example.org")
	a.must("pw\n", "item", "add", "--title", "Dropped", "--password")
	a.must("", "item", "edit", "Dropped", "--url", "https://d.example.org")
	purgeAtServer(t, w, a, "Dropped")
	plain := filepath.Join(t.TempDir(), "p.json")
	a.must("plaintext\n", "account", "export", "--plaintext", "--out", plain)
	var doc struct {
		Vaults []struct {
			Items []importer.SymItem `json:"items"`
		} `json:"vaults"`
	}
	noErr(t, json.Unmarshal(mustRead(t, plain), &doc))
	ends := map[string]string{}
	for _, it := range doc.Vaults[0].Items {
		ends[it.Title] = it.HistoryEnd + "/" + string(rune('0'+len(it.History)))
	}
	want := map[string]string{"Long": importer.HistoryWindow + "/2", "Short": "/1", "Dropped": importer.HistoryWithheld + "/0"}
	for title, end := range want {
		if ends[title] != end {
			t.Fatalf("%s: %q, want %q (%v)", title, ends[title], end, ends)
		}
	}
}
