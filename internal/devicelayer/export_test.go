package devicelayer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// exportServer is a session with the metadata export; err fails it, chunkErr the content of an attachment.
type exportServer struct {
	*memserver.Session
	err, chunkErr error
}

func (s exportServer) GetChunk(ctx context.Context, v, att logs.ID, i uint64) ([]byte, error) {
	if s.chunkErr != nil {
		return nil, s.chunkErr
	}
	return s.Session.GetChunk(ctx, v, att, i)
}

func (s exportServer) ExportServerData(context.Context) ([]byte, error) { return []byte("{}"), s.err }

func (w *world) export(vaults ...Vault) *Export {
	return &Export{Eng: w.eng, Conn: exportServer{Session: w.srv.Session(w.d.Log().Account())}, Account: w.d.Log(),
		Server: "https://vault.example.org", Handle: "me", Now: time.Unix(1_800_000_000, 0), Vaults: vaults}
}

// edits writes n revisions of an item.
func (w *world) edits(v, id logs.ID, title string, n int) {
	w.t.Helper()
	for i := range n {
		must(w.t, w.session().WriteItem(w.ctx, v, id, true, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
			return &items.Plain{Type: items.TypeNote, Title: title, Notes: strings.Repeat("x", i)}, nil
		}))
	}
}

// TestExportHistory (05 EX-2): a history longer than the window, one the server withholds and one before the first key say why
// they end; a purged item is not in the file.
func TestExportHistory(t *testing.T) {
	defer func(d int) { exportDepth = d }(exportDepth)
	exportDepth = 2
	w := newWorld(t)
	long, exact, short, dropped, purged := logs.NewID(), logs.NewID(), logs.NewID(), logs.NewID(), logs.NewID()
	w.edits(w.secrets, long, "long", 4)
	w.edits(w.secrets, exact, "exact", 3)
	w.edits(w.secrets, short, "short", 2)
	w.edits(w.secrets, dropped, "dropped", 3)
	w.edits(w.secrets, purged, "purged", 1)
	must(t, w.session().WriteItem(w.ctx, w.secrets, purged, true, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return &items.Plain{Type: items.TypeTombstone}, nil
	}))
	must(t, w.srv.Session(w.d.Log().Account()).PurgeItem(w.ctx, w.secrets, dropped, 2))
	var doc bytes.Buffer
	must(t, w.export(Vault{ID: w.secrets, Name: "secrets"}, Vault{ID: w.personal(), Name: "anything"}).WriteJSON(w.ctx, &doc))
	var out struct {
		importer.SymHeader
		Vaults []struct {
			importer.SymVault
			Items []importer.SymItem `json:"items"`
		} `json:"vaults"`
	}
	must(t, json.Unmarshal(doc.Bytes(), &out))
	if out.Account.Handle != "me" || out.Created != "2027-01-15T08:00:00Z" || len(out.Vaults) != 2 || out.Vaults[0].Name != "secrets" ||
		out.Vaults[0].Kind != "secrets" || out.Vaults[1].Name != "personal" {
		t.Fatalf("header %+v", out)
	}
	type end struct {
		revs int
		why  string
	}
	got := map[string]end{}
	for _, it := range out.Vaults[0].Items {
		got[it.Title] = end{1 + len(it.History), it.HistoryEnd}
	}
	want := map[string]end{"db": {1, ""}, "long": {3, importer.HistoryWindow}, "exact": {3, ""}, "short": {2, ""},
		"dropped": {1, importer.HistoryWithheld}}
	if len(got) != len(want) {
		t.Fatalf("items %v", got)
	}
	for title, e := range want {
		if got[title] != e {
			t.Errorf("%s: %+v, want %+v", title, got[title], e)
		}
	}

	x := w.export(Vault{ID: w.secrets})
	x.Conn = exportServer{err: errors.New("down")}
	if err := x.WriteJSON(w.ctx, &doc); err == nil {
		t.Error("written without the server's part")
	}
	if code, err := x.WriteEncrypted(w.ctx, &doc); err == nil || code != "" {
		t.Error("a backup without the server's part")
	}
	if _, err := x.WriteEncrypted(w.ctx, &full{}); !errors.Is(err, errFull) {
		t.Errorf("a file that takes nothing: %v", err)
	}
	x = w.export(Vault{ID: w.secrets})
	if err := x.WriteJSON(w.ctx, &full{}); !errors.Is(err, errFull) {
		t.Errorf("a full disk: %v", err)
	}
	w.tr.Transport = broken{w.tr.Transport}
	if err := x.WriteJSON(w.ctx, &doc); !errors.Is(err, errInjected) {
		t.Errorf("a history that could not be fetched: %v", err)
	}
	w.reopen() // the revisions are not here before a sync
	x.Eng = w.eng
	if err := x.WriteJSON(w.ctx, &doc); !errors.Is(err, sync.ErrMissing) {
		t.Errorf("an item without its content: %v", err)
	}
	if _, _, _, err := x.Plain("csv"); !errors.Is(err, sync.ErrMissing) {
		t.Errorf("an item without its content in clear: %v", err)
	}
	if _, _, err := w.session().AgentOf([]logs.ID{w.secrets}, logs.ID{9}); !errors.Is(err, sync.ErrMissing) {
		t.Errorf("no agent, without having looked: %v", err)
	}
}

var errFull = errors.New("disk full")

// full is a disk with room for that many writes.
type full struct{ room int }

func (f *full) Write(b []byte) (int, error) {
	if f.room--; f.room < 0 {
		return 0, errFull
	}
	return len(b), nil
}

// TestExportAttachments (05 EX-2, EX-3): an attachment is in the file once, at the newest revision that has it, and the backup
// opens with its code.
func TestExportAttachments(t *testing.T) {
	w := newWorld(t)
	id := logs.NewID()
	conn := w.srv.Session(w.d.Log().Account())
	must(t, w.session().WriteItem(w.ctx, w.personal(), id, true, func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		ref, err := sync.UploadAttachment(w.ctx, conn, w.personal(), k, "a.txt", "text/plain", 5, strings.NewReader("hello"))
		if err != nil {
			return nil, err
		}
		return &items.Plain{Type: items.TypeFile, Title: "file", Attachments: []items.AttachmentRef{*ref}}, nil
	}))
	must(t, w.session().WriteItem(w.ctx, w.personal(), id, true, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := cur.Plain()
		if err != nil {
			return nil, err
		}
		refs, err := k.CarryAttachments(cur, p.Attachments)
		return &items.Plain{Type: items.TypeFile, Title: "renamed", Attachments: refs}, err
	}))
	var sealed, doc bytes.Buffer
	x := w.export(Vault{ID: w.personal()})
	code, err := x.WriteEncrypted(w.ctx, &sealed)
	must(t, err)
	secret, err := crypto.ParseCode(code)
	must(t, err)
	must(t, importer.OpenExport(&sealed, secret, &doc))
	var out struct {
		Vaults []struct {
			Items []importer.SymItem `json:"items"`
		} `json:"vaults"`
	}
	must(t, json.Unmarshal(doc.Bytes(), &out))
	i := slices.IndexFunc(out.Vaults[0].Items, func(it importer.SymItem) bool { return it.ID == id.String() })
	it := out.Vaults[0].Items[i]
	if it.Title != "renamed" || it.Attachments[0].Data != "aGVsbG8" || it.History[0].Attachments[0].Name != "a.txt" ||
		it.History[0].Attachments[0].Data != "" {
		t.Fatalf("exported %+v", it)
	}
	if _, err := x.WriteEncrypted(w.ctx, &full{room: 1}); !errors.Is(err, errFull) {
		t.Fatalf("no room for the end of the file: %v", err)
	}
	x.Conn = exportServer{Session: conn, chunkErr: errInjected}
	if _, err := x.WriteEncrypted(w.ctx, &sealed); !errors.Is(err, errInjected) {
		t.Fatalf("an attachment that could not be fetched: %v", err)
	}
}

// TestPortable (11 IE-20): what a file for another password manager holds.
func TestPortable(t *testing.T) {
	record := []string{TagVaultName}
	for name, c := range map[string]struct {
		p    *items.Plain
		want bool
	}{
		"live": {&items.Plain{Type: items.TypeNote}, true}, "outside the schema": {nil, false},
		"future": {&items.Plain{Type: "x-future"}, false}, "deleted": {&items.Plain{Type: items.TypeTombstone}, false},
		"binned": {&items.Plain{Type: items.TypeNote, Trashed: 1}, false}, "record": {&items.Plain{Type: items.TypeNote, Tags: record}, false},
		"binned record": {&items.Plain{Type: items.TypeNote, Trashed: 1, Tags: record}, false},
	} {
		if portable(c.p) != c.want {
			t.Errorf("%s: %v", name, !c.want)
		}
	}
}

// TestExportPlain (11 IE-20 to IE-22): only live items that this client understands are in the file.
func TestExportPlain(t *testing.T) {
	w := newWorld(t)
	for _, p := range []*items.Plain{{Type: items.TypeNote, Title: "binned", Trashed: 1_800_000_000}, {Type: "x-future", Title: "future"},
		{Type: items.TypeNote, Title: "record", Tags: []string{"symbolon:vault-name"}}} {
		w.putPlain(w.eng, w.d, w.secrets, p)
	}
	x := w.export(Vault{ID: w.secrets, Name: "secrets"})
	doc, n, notes, err := x.Plain("csv")
	must(t, err)
	if n != 1 || len(notes) != 0 || strings.Count(string(doc), "\nsecrets,") != 1 || !strings.Contains(string(doc), ",db,") {
		t.Fatalf("%d %v\n%s", n, notes, doc)
	}
	if doc, n, _, err = x.Plain("cxf"); err != nil || n != 1 || !json.Valid(doc) {
		t.Fatalf("cxf %d %v", n, err)
	}
	if _, _, _, err := x.Plain("pdf"); err == nil {
		t.Fatal("an unknown format")
	}
}

// TestExportable (13 PO-6): an org that forbids exports, and a vault without a state, stay out.
func TestExportable(t *testing.T) {
	w := newWorld(t)
	if ok, left := Exportable(w.eng, []Vault{{ID: w.shared}}); len(ok) != 1 || len(left) != 0 {
		t.Fatalf("an org that allows it: %v %v", ok, left)
	}
	p := logs.DefaultPolicy()
	p.Export = false
	_, err := w.bobEng.SetPolicy(w.ctx, w.bobD, w.bobOrg, p)
	must(t, err)
	_, err = w.eng.SyncOrg(w.ctx, w.bobOrg)
	must(t, err)
	unknown := logs.NewID()
	ok, left := Exportable(w.eng, []Vault{{ID: w.shared}, {ID: w.secrets}, {ID: unknown}, {ID: w.personal()}})
	if !slices.Equal(ok, []Vault{{ID: w.secrets}, {ID: w.personal()}}) || len(left) != 2 ||
		!errors.Is(left[w.shared], ErrExportForbidden) || !errors.Is(left[unknown], sync.ErrNotFound) {
		t.Fatalf("%v %v", ok, left)
	}
}
