package harness_test

// Import (spec/11, AP 3.7): hostile files are rejected or bounded by the parsers (IE-7…IE-9), and the parser package
// has no way to the network, the file system or the server; the worker process that runs it is confined by
// internal/sandbox (dynamic tests there and in cmd/symbolon).

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
)

// kdbxHeaderOnly is a KDBX 4 file up to its header hash, with Argon2id parameters; the KDF cost is checked before
// the header MAC, so no key derivation runs.
func kdbxHeaderOnly(memory uint64) []byte {
	f := func(id byte, v []byte) []byte {
		return append(binary.LittleEndian.AppendUint32([]byte{id}, uint32(len(v))), v...)
	}
	vd := []byte{0, 1}
	add := func(t byte, name string, v []byte) {
		vd = append(vd, t)
		vd = binary.LittleEndian.AppendUint32(vd, uint32(len(name)))
		vd = append(vd, name...)
		vd = binary.LittleEndian.AppendUint32(vd, uint32(len(v)))
		vd = append(vd, v...)
	}
	add(0x42, "$UUID", []byte{0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6})
	add(0x42, "S", make([]byte, 32))
	add(0x04, "P", binary.LittleEndian.AppendUint32(nil, 1))
	add(0x05, "M", binary.LittleEndian.AppendUint64(nil, memory))
	add(0x05, "I", binary.LittleEndian.AppendUint64(nil, 2))
	add(0x04, "V", binary.LittleEndian.AppendUint32(nil, 0x13))
	vd = append(vd, 0)
	h := []byte{0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 4, 0}
	h = append(h, f(2, crypto.KDBXCipherChaCha20[:])...)
	h = append(h, f(3, binary.LittleEndian.AppendUint32(nil, 1))...)
	h = append(h, f(4, make([]byte, 32))...)
	h = append(h, f(7, make([]byte, 12))...)
	h = append(h, f(11, vd)...)
	h = append(h, f(0, []byte("\r\n\r\n"))...)
	sum := crypto.Hash(h)
	return append(append(h, sum[:]...), make([]byte, 32)...)
}

func zipWith(t *testing.T, name string, data []byte) []byte {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, err := z.Create(name)
	noErr(t, err)
	_, _ = w.Write(data)
	noErr(t, z.Close())
	return buf.Bytes()
}

func TestRule_IE_HostileImport(t *testing.T) {
	o := &importer.Options{Password: []byte("pw"), UsePassword: true, KDF: importer.DefaultKDFLimits}
	cases := []struct {
		name, format string
		data         []byte
		want         error
	}{
		{"argon2 above the hard limit", importer.FormatKDBX, kdbxHeaderOnly(4 << 30), importer.ErrKDFLimit},
		{"zip bomb", importer.Format1PUX, zipWith(t, "export.data", make([]byte, importer.MaxExportData+1)), importer.ErrTooLarge},
		{"zip traversal", importer.Format1PUX, zipWith(t, "../export.data", []byte("{}")), importer.ErrFormat},
		{"json nesting", importer.FormatBitwarden, []byte(strings.Repeat("[", 10_000)), importer.ErrTooLarge},
		{"unknown CXF major version", importer.FormatCXF, []byte(`{"version": {"major": 2}}`), importer.ErrUnsupported},
		{"oversized file", importer.FormatCSV, make([]byte, importer.MaxInput+1), importer.ErrTooLarge},
	}
	for _, c := range cases {
		_, err := importer.Parse(c.format, c.data, o)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// an expensive but allowed cost needs a confirmation before anything is derived
	_, err := importer.Parse(importer.FormatKDBX, kdbxHeaderOnly(1<<30), o)
	var need *importer.NeedKDF
	if !errors.As(err, &need) || need.Cost.Memory != 1<<20 {
		t.Fatalf("expensive KDF: %v", err)
	}
	// values outside the item schema become skips, never truncated items
	r, err := importer.Parse(importer.FormatCSV, []byte("title,notes\nbig,"+strings.Repeat("n", 1<<20)+"\nsmall,x\n"), o)
	noErr(t, err)
	if len(r.Items) != 1 || len(r.Skips) != 1 || r.Skips[0].Code != importer.SkipLimits {
		t.Fatalf("items %d, skips %+v", len(r.Items), r.Skips)
	}
	// a stream that breaks the rules is discarded as a whole
	var buf bytes.Buffer
	noErr(t, importer.WriteStream(&buf, "x", r, nil))
	b := append(buf.Bytes(), 0, 0, 0, 1, 0)
	if _, err := importer.ReadStream(bytes.NewReader(b), importer.DefaultStreamLimits); !errors.Is(err, importer.ErrStream) {
		t.Fatalf("trailing record: %v", err)
	}
	// the own export (05 EX-3, 11 IE-23): a truncated, extended or modified container imports nothing, and the file
	// has no KDF parameter to raise
	code := crypto.GenerateCode()
	text, err := crypto.FormatCode(code)
	noErr(t, err)
	var doc bytes.Buffer
	sw := importer.NewSymWriter(&doc, importer.SymHeader{})
	sw.Vault("01", "personal", "personal")
	sw.Item(&importer.SymItem{ID: "01", SymRevision: importer.SymRevision{Rev: 1, Type: "note", Title: "n",
		Notes: strings.Repeat("x", 60_000)}})
	for range 40 { // more than one chunk
		sw.Item(&importer.SymItem{ID: "02", SymRevision: importer.SymRevision{Rev: 1, Type: "note", Title: "m",
			Notes: strings.Repeat("y", 60_000)}})
	}
	noErr(t, sw.Close(nil))
	var sealed bytes.Buffer
	ew, err := importer.NewExportWriter(&sealed, code, 1)
	noErr(t, err)
	_, err = ew.Write(doc.Bytes())
	noErr(t, err)
	noErr(t, ew.Close())
	file := sealed.Bytes()
	co := &importer.Options{Password: []byte(text), UsePassword: true, KDF: importer.DefaultKDFLimits}
	if r, err := importer.Parse(importer.FormatAuto, file, co); err != nil || len(r.Items) != 41 {
		t.Fatalf("honest export: %v", err)
	}
	flipped := bytes.Clone(file)
	flipped[len(flipped)-5] ^= 1
	for name, f := range map[string][]byte{"truncated": file[:len(file)-1], "extended": append(bytes.Clone(file), 0, 0, 0, 0),
		"modified": flipped} {
		if _, err := importer.Parse(importer.FormatSymbolon, f, co); !errors.Is(err, importer.ErrFormat) {
			t.Errorf("%s export: %v", name, err)
		}
	}
}

// TestRule_IE_NoGrantsOrRecords: an import never writes an agent record (a grant, 23 AG-6) or one of the CLI's own
// records (tags "symbolon:…"), whatever the format and even from a worker that sends them (11 IE-9).
func TestRule_IE_NoGrantsOrRecords(t *testing.T) {
	o := &importer.Options{KDF: importer.DefaultKDFLimits}
	r, err := importer.Parse(importer.FormatCSV, []byte("title,tags,account\nalice,symbolon:contact,0123\n"), o)
	noErr(t, err)
	if len(r.Items) != 0 || len(r.Skips) != 1 || r.Skips[0].Code != importer.SkipReserved {
		t.Fatalf("CSV: %+v %+v", r.Items, r.Skips)
	}
	var doc bytes.Buffer
	sw := importer.NewSymWriter(&doc, importer.SymHeader{})
	sw.Vault("01", "personal", "personal")
	sw.Item(&importer.SymItem{ID: "01", SymRevision: importer.SymRevision{Rev: 1, Type: items.TypeAgent, Title: "bot"}})
	sw.Item(&importer.SymItem{ID: "02", SymRevision: importer.SymRevision{Rev: 1, Type: "note", Title: "infra",
		Tags: []string{"symbolon:vault"}}})
	noErr(t, sw.Close(nil))
	r, err = importer.Parse(importer.FormatAuto, doc.Bytes(), o)
	noErr(t, err)
	if len(r.Items) != 0 || len(r.Skips) != 2 || r.Skips[0].Code != importer.SkipAgent || r.Skips[1].Code != importer.SkipReserved {
		t.Fatalf("export: %+v %+v", r.Items, r.Skips)
	}
	// a compromised worker: the parent validates every record itself
	agent := &items.Plain{Type: items.TypeAgent, Title: "bot", Agent: &items.AgentRecord{ID: items.ID{1},
		Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "db", Item: items.ID{2}, Hosts: []string{"example.org"}}}}}
	contact := &items.Plain{Type: items.TypeNote, Title: "alice", Tags: []string{"symbolon:contact"}}
	for p, want := range map[*items.Plain]string{agent: importer.SkipAgent, contact: importer.SkipReserved} {
		b, err := cbor.Marshal(p)
		noErr(t, err)
		if _, code := importer.Validate(b, false, nil); code != want {
			t.Errorf("%s: %q", p.Title, code)
		}
	}
}

func TestRule_IE_ParserIsolation(t *testing.T) {
	forbidden := []string{"net", "net/http", "os", "os/exec", "io/fs", "syscall", "unsafe", "plugin", "runtime/cgo",
		module + "core/client", module + "core/sync", module + "api", "connectrpc.com/connect"}
	for _, imp := range moduleImports(t, filepath.Join("..", "..", "core", "importer")) {
		if slices.Contains(forbidden, imp) {
			t.Errorf("core/importer imports %s", imp)
		}
	}
	// The worker start shared by the CLI and the desktop app (IE-24) holds no keys: it imports no client, sync,
	// account, key-store or app package, so the worker process it starts can only get the file and its password.
	keys := []string{module + "core/client", module + "core/sync", module + "core/account", module + "core/crypto",
		module + "internal/keystore", module + "internal/vaultapp", module + "internal/devicelayer", "net", "net/http"}
	for _, imp := range moduleImports(t, filepath.Join("..", "..", "internal", "importworker")) {
		if slices.Contains(keys, imp) {
			t.Errorf("internal/importworker imports %s", imp)
		}
	}
}
