package mobile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// TestBackup: the document opens with the code of the result and holds the account's items.
func TestBackup(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org", "alice", "pw"))
	p := w.phone()
	p.pair()
	path := filepath.Join(t.TempDir(), "backup")
	f, err := os.Create(path)
	must(t, err)
	defer func() { _ = f.Close() }()
	b, err := p.app.Backup(fd(t, f))
	must(t, err)
	raw, err := os.ReadFile(path)
	must(t, err)
	code, err := crypto.ParseCode(b.Code)
	must(t, err)
	var doc bytes.Buffer
	must(t, importer.OpenExport(bytes.NewReader(raw), code, &doc))
	if len(b.Left) != 0 || !bytes.Contains(doc.Bytes(), []byte("https://mail.example.org")) {
		t.Fatalf("left %d, exported\n%s", len(b.Left), doc.Bytes())
	}
	_, err = p.app.Backup(-1)
	wantCode(t, err, vaultapp.CodeInvalid)
	p.app.Lock()
	_, err = p.app.Backup(fd(t, f))
	wantCode(t, err, vaultapp.CodeLocked)
}

// TestGenerateSSHKey: the new item holds a key pair.
func TestGenerateSSHKey(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	id, err := p.app.GenerateSSHKey(w.laptop.personal().String(), "GitHub", "phone", crypto.SSHKindEd25519)
	must(t, err)
	it, err := read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	if it.Title != "GitHub" || deref(it.Type) != "ssh-key" || len(it.Fields) != 2 {
		t.Fatalf("item %+v", it)
	}
	_, err = p.app.GenerateSSHKey(logs.NewID().String(), "GitHub", "", crypto.SSHKindEd25519)
	wantCode(t, err, vaultapp.CodeNotFound)
}
