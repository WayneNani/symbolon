package importer

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// The encrypted container of the own export (spec/05 EX-3): frames len32be ‖ bytes, first the CBOR header
// {v, kind, created}, then the JSON document in chunks of ExportChunk bytes, each sealed under the key derived from
// the export code with the chunk index and a "last" flag in the associated data. The writer and the reader keep one
// chunk in memory, whatever the size of the export.

const (
	// ExportKind names the own export, in the JSON document (format) and in the container header (kind).
	ExportKind = "symbolon-export"
	// ExportVersion is the version of the document and of the container this package writes and reads.
	ExportVersion = 2
	// ExportChunk is the plaintext of every chunk but the last (which carries 0…ExportChunk bytes).
	ExportChunk = 1 << 20
	// maxExportHeader bounds the header frame.
	maxExportHeader = 1 << 10
	// maxExportFrame bounds a chunk frame: a full chunk and the CAEAD overhead.
	maxExportFrame = ExportChunk + crypto.Overhead
	exportLabel    = "export"
	exportKeyInfo  = "export-key"
)

// exportHeader is the first frame of the container.
type exportHeader struct {
	V       uint64 `cbor:"v"`
	Kind    string `cbor:"kind"`
	Created uint64 `cbor:"created"`
}

// exportChunkAD is the associated data of chunk i.
type exportChunkAD struct {
	V       uint64 `cbor:"v"`
	Created uint64 `cbor:"created"`
	I       uint64 `cbor:"i"`
	Last    bool   `cbor:"last"`
}

// exportKey derives the key of an export from its code (EX-3).
func exportKey(code crypto.Secret) crypto.Secret {
	k, _ := crypto.HKDF(code, nil, crypto.Label(exportKeyInfo), crypto.KeySize) // a fixed length within the limits
	return k
}

func chunkAD(created, i uint64, last bool) []byte {
	b, _ := cbor.Marshal(exportChunkAD{V: ExportVersion, Created: created, I: i, Last: last}) // numbers and a bool
	return b
}

// ExportWriter encrypts an export document into the container of EX-3. Write buffers one chunk and seals it once
// more data follows; Close seals the final chunk. The first write error sticks: every later call returns it.
type ExportWriter struct {
	w       io.Writer
	key     crypto.Secret
	created uint64
	i       uint64
	buf     []byte
	err     error
}

// NewExportWriter writes the header of a container whose key comes from code and returns the writer of its
// document.
func NewExportWriter(w io.Writer, code crypto.Secret, created uint64) (*ExportWriter, error) {
	h, _ := cbor.Marshal(exportHeader{V: ExportVersion, Kind: ExportKind, Created: created}) // numbers and text
	x := &ExportWriter{w: w, key: exportKey(code), created: created, buf: make([]byte, 0, ExportChunk)}
	x.frame(h)
	return x, x.err
}

// Write implements io.Writer.
func (x *ExportWriter) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		if len(x.buf) == ExportChunk {
			x.seal(false)
		}
		n := min(len(rest), ExportChunk-len(x.buf))
		x.buf = append(x.buf, rest[:n]...)
		rest = rest[n:]
	}
	if x.err != nil {
		return 0, x.err
	}
	return len(p), nil
}

// Close seals the final chunk. It does not close the underlying writer.
func (x *ExportWriter) Close() error {
	x.seal(true)
	return x.err
}

// seal writes the buffered chunk and empties the buffer (also after an error, so that Write always ends).
func (x *ExportWriter) seal(last bool) {
	s, _ := crypto.CAEADSeal(x.key, exportLabel, chunkAD(x.created, x.i, last), x.buf) // 32-byte key, ≤ 1 MiB
	x.frame(s)
	x.i++
	x.buf = x.buf[:0]
}

func (x *ExportWriter) frame(b []byte) {
	if x.err != nil {
		return
	}
	hdr := binary.BigEndian.AppendUint32(nil, uint32(len(b))) //nolint:gosec // G115: at most maxExportFrame
	_, x.err = x.w.Write(append(hdr, b...))
}

// readFrame reads one frame of at most limit bytes; the length is checked before allocating.
func readFrame(r io.Reader, limit uint32) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, ErrFormat
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > limit {
		return nil, ErrTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, ErrFormat
	}
	return b, nil
}

// exportHeaderOf reads the header frame of a container (of any version).
func exportHeaderOf(r io.Reader) (exportHeader, error) {
	var h exportHeader
	b, _ := readFrame(r, maxExportHeader) // a short or oversized frame is nil, which does not decode
	if err := cbor.Unmarshal(b, &h); err != nil {
		return exportHeader{}, ErrFormat
	}
	if h.Kind != ExportKind {
		return exportHeader{}, ErrFormat
	}
	return h, nil
}

// readExportHeader reads the header frame and checks its version.
func readExportHeader(r io.Reader) (exportHeader, error) {
	h, err := exportHeaderOf(r)
	if err != nil {
		return h, err
	}
	if h.V != ExportVersion {
		return h, ErrUnsupported
	}
	return h, nil
}

// CheckExport reads the header of an encrypted export from r: nil for a container of this version, ErrUnsupported
// for another version, ErrFormat for anything else. It reads at most the header frame.
func CheckExport(r io.Reader) error {
	_, err := readExportHeader(r)
	return err
}

// isContainer reports whether data starts with the header frame of an encrypted export (IE-2).
func isContainer(data []byte) bool {
	_, err := exportHeaderOf(bytes.NewReader(data))
	return err == nil
}

// OpenExport decrypts the container of an export with its code and writes the JSON document to w, one chunk at a
// time (EX-3). It fails with ErrFormat for a file that is no container or is damaged, truncated or extended,
// ErrTooLarge for an oversized frame, ErrUnsupported for another version and ErrPassword when the code does not
// open the first chunk; an error of w is returned as is. After a failure w may hold a prefix of the document.
func OpenExport(r io.Reader, code crypto.Secret, w io.Writer) error {
	br := bufio.NewReader(r)
	h, err := readExportHeader(br)
	if err != nil {
		return err
	}
	key := exportKey(code)
	for i := uint64(0); ; i++ {
		sealed, err := readFrame(br, maxExportFrame)
		if err != nil {
			return err
		}
		_, more := br.Peek(1)
		last := more != nil // nothing follows: this must be the chunk sealed as the last one
		pt, err := crypto.CAEADOpen(key, exportLabel, chunkAD(h.Created, i, last), sealed)
		if err != nil {
			return chunkError(i)
		}
		if !last {
			if len(pt) != ExportChunk {
				return ErrFormat
			}
		}
		if _, err := w.Write(pt); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}

// chunkError is the error of a chunk that does not open: the first one is the wrong code (a damaged first chunk
// looks the same), a later one a damaged file.
func chunkError(i uint64) error {
	if i == 0 {
		return ErrPassword
	}
	return ErrFormat
}
