package testvectors

import (
	"bytes"
	"encoding/binary"
	"strconv"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
)

// genExport writes the vectors of the encrypted client export (05 EX-3): the key from the export code, the
// associated data of a chunk, and whole files to open, honest and with one rule broken each.
func genExport() (*File, error) {
	f := &File{Construction: "export", Spec: "05 §15.2 EX-3",
		Notes: "file = frame(header) || frame(chunk_0) || ... with frame(x) = len32be(x) || x; header = CBOR {v: 2, kind: " +
			"\"symbolon-export\", created}; K = HKDF(ikm = code, salt = empty, info = LABEL(\"export-key\"), L = 32); " +
			"chunk_i = CAEAD.Seal(K, \"export\", CBOR {v: 2, created, i, last}, plaintext bytes [i * 2^20, (i+1) * 2^20)); " +
			"last is true only for the final chunk, which the reader recognises by the end of the file. op = key, ad or " +
			"open; code is the text form (01 §10); doc is the plaintext JSON. Errors: password (the code does not open " +
			"chunk 0), format, unsupported (another version), too-large (a frame above its limit)."}
	code := hexMust("02f0e1d2c3b4a5968778695a4b3c2d1e0f")
	text, err := crypto.FormatCode(code)
	if err != nil {
		return nil, err
	}
	key, err := crypto.HKDF(code, nil, crypto.Label("export-key"), crypto.KeySize)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, Vector{Name: "export key", Input: map[string]string{"op": "key", "code": text},
		Output: map[string]string{"key": h(key)}, Valid: true})
	ad := func(created, i uint64, last bool) []byte {
		return mustCBOR(map[string]any{"v": uint64(2), "created": created, "i": i, "last": last})
	}
	for _, c := range []struct {
		i    uint64
		last bool
	}{{0, false}, {0, true}, {7, true}} {
		f.Vectors = append(f.Vectors, Vector{Name: "chunk ad " + strconv.FormatUint(c.i, 10) + " last " +
			strconv.FormatBool(c.last), Input: map[string]string{"op": "ad", "created": "1764633600",
			"i": strconv.FormatUint(c.i, 10), "last": strconv.FormatBool(c.last)},
			Output: map[string]string{"ad": h(ad(1764633600, c.i, c.last))}, Valid: true})
	}

	const created = 1764633600
	doc := []byte(`{"format":"symbolon-export","version":2,"created":"2025-12-02T00:00:00Z","server":"https://example.org",` +
		`"account":{"id":"00","handle":"alice","fingerprint":"00"},"vaults":[],"server_data":null}`)
	var honest bytes.Buffer
	w, err := importer.NewExportWriter(&honest, code, created)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(doc); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	file := honest.Bytes()
	f.Vectors = append(f.Vectors, Vector{Name: "one chunk", Input: map[string]string{"op": "open", "code": text,
		"file": h(file)}, Output: map[string]string{"doc": h(doc)}, Valid: true})
	frame := func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) } //nolint:gosec // G115: small
	header := func(v uint64, kind string, created uint64) []byte {
		return frame(mustCBOR(map[string]any{"v": v, "kind": kind, "created": created}))
	}
	chunk := func(i uint64, last bool, pt []byte) []byte {
		s, err := crypto.CAEADSeal(key, "export", ad(created, i, last), pt)
		if err != nil {
			panic(err)
		}
		return frame(s)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	hdr := header(2, "symbolon-export", created)
	other, err := crypto.FormatCode(seq(0x01, crypto.CodeSize))
	if err != nil {
		return nil, err
	}
	neg := []struct {
		name, code string
		file       []byte
		err        string
	}{
		{"wrong code", other, file, "password"},
		{"created changed in the header", text, cat(header(2, "symbolon-export", created+1), file[len(hdr):]), "password"},
		{"only chunk sealed as not last (truncated export)", text, cat(hdr, chunk(0, false, doc)), "password"},
		{"first chunk sealed with index 1", text, cat(hdr, chunk(1, true, doc)), "password"},
		{"frame appended after the last chunk", text, cat(file, chunk(1, true, nil)), "password"},
		{"trailing byte", text, cat(file, []byte{0}), "password"},
		{"header only", text, hdr, "format"},
		{"other kind", text, cat(header(2, "other", created), file[len(hdr):]), "format"},
		{"unknown header key", text, cat(frame(mustCBOR(map[string]any{"v": uint64(2), "kind": "symbolon-export",
			"created": uint64(created), "x": uint64(1)})), file[len(hdr):]), "format"},
		{"header frame above 1 KiB", text, frame(make([]byte, 1025)), "format"},
		{"version 1", text, cat(header(1, "symbolon-export", created), file[len(hdr):]), "unsupported"},
		{"chunk frame above 1 MiB plus overhead", text, cat(hdr, binary.BigEndian.AppendUint32(nil, 1<<20+crypto.Overhead+1)), "too-large"},
	}
	for _, n := range neg {
		f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: map[string]string{"op": "open", "code": n.code,
			"file": h(n.file)}, Valid: false, Error: n.err, Rule: "EX-3"})
	}
	return f, nil
}
