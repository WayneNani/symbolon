package importer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// The stream between the import worker and its parent (IE-5): frames len32be ‖ CBOR(record). The worker writes it
// with WriteStream; the parent reads it with ReadStream, which enforces the limits and validates every item (IE-9).

const (
	// MaxFrame bounds one frame.
	MaxFrame = 2 << 20
	// chunkSize is the attachment data per data record.
	chunkSize = 1 << 20
	// MaxStream is the default bound of a whole stream.
	MaxStream = 512 << 20
)

// Record kinds.
const (
	recIsolation = "isolation"
	recItem      = "item"
	recData      = "data"
	recSkip      = "skip"
	recHint      = "hint"
	recNeed      = "need"
	recError     = "error"
	recEnd       = "end"
)

type record struct {
	K       string    `cbor:"k"`
	Plain   []byte    `cbor:"plain,omitempty"`
	Atts    []attMeta `cbor:"atts,omitempty"`
	Data    []byte    `cbor:"data,omitempty"`
	Title   string    `cbor:"title,omitempty"`
	Code    string    `cbor:"code,omitempty"`
	Partial bool      `cbor:"partial,omitempty"`
	File    bool      `cbor:"file,omitempty"` // item: a file item, encoded as a note (encodePending)
	Need    *KDF      `cbor:"need,omitempty"`
	N       uint64    `cbor:"n,omitempty"`
}

type attMeta struct {
	Name string `cbor:"name"`
	Type string `cbor:"type"`
	Size uint64 `cbor:"size"`
}

// Error codes of error records; anything else is reported as ErrStream.
var errorCodes = map[string]error{
	"format": ErrFormat, "unsupported": ErrUnsupported, "too-large": ErrTooLarge, "password": ErrPassword,
	"need-password": ErrNeedPassword, "kdf-limit": ErrKDFLimit, "restricted": ErrRestricted,
}

// codeOf returns the error code of err ("internal" for an unknown error).
func codeOf(err error) string {
	for code, e := range errorCodes {
		if errors.Is(err, e) {
			return code
		}
	}
	return "internal"
}

// StreamResult is what the parent read from a worker: the isolation level the worker reached, and either the
// result or the reason the file could not be read (ErrNeedPassword, *NeedKDF or another Error).
type StreamResult struct {
	Isolation string
	Result    *Result
	Err       error
}

// WriteStream writes the stream of one parse: the isolation record, then either the result (items with their
// attachment data, skips, hints, end) or the failure (need or error).
func WriteStream(w io.Writer, isolation string, r *Result, parseErr error) error {
	sw := &streamWriter{w: w}
	sw.put(record{K: recIsolation, Code: isolation})
	var need *NeedKDF
	switch {
	case errors.As(parseErr, &need):
		sw.put(record{K: recNeed, Need: &need.Cost})
	case parseErr != nil:
		sw.put(record{K: recError, Code: codeOf(parseErr)})
	default:
		sw.result(r)
	}
	return sw.err
}

type streamWriter struct {
	w   io.Writer
	err error
}

func (s *streamWriter) put(rec record) {
	if s.err != nil {
		return
	}
	b, _ := cbor.Marshal(rec)                                   // strings, byte strings, numbers and booleans always encode
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(b))) //nolint:gosec // G115: below MaxFrame
	_, s.err = s.w.Write(append(frame, b...))
}

func (s *streamWriter) result(r *Result) {
	for _, it := range r.Items {
		plain, err := encodePending(it.Plain)
		if err != nil {
			s.err = err // put writes nothing from now on
		}
		rec := record{K: recItem, Plain: plain, File: it.Plain.Type == items.TypeFile}
		for _, a := range it.Attachments {
			rec.Atts = append(rec.Atts, attMeta{Name: a.Name, Type: a.MediaType, Size: uint64(len(a.Data))})
		}
		s.put(rec)
		for _, a := range it.Attachments {
			for d := a.Data; len(d) > 0; d = d[min(len(d), chunkSize):] {
				s.put(record{K: recData, Data: d[:min(len(d), chunkSize)]})
			}
		}
	}
	for _, n := range r.Skips {
		s.put(record{K: recSkip, Title: n.Title, Code: n.Code, Partial: n.Partial})
	}
	for _, n := range r.Hints {
		s.put(record{K: recHint, Title: n.Title, Code: n.Code})
	}
	s.put(record{K: recEnd, N: uint64(len(r.Items))})
}

// StreamLimits bound what the parent accepts (IE-5).
type StreamLimits struct {
	Total           int64
	Items           int
	Attachment      uint64
	AttachmentTotal uint64
}

// DefaultStreamLimits are the limits of IE-5.
var DefaultStreamLimits = StreamLimits{Total: MaxStream, Items: MaxItems, Attachment: MaxAttachment,
	AttachmentTotal: MaxAttachmentTotal}

// ReadStream reads and checks a worker's stream. A stream that violates IE-5 is ErrStream (nothing of it may be
// written); an item outside the schema is a skip, not a stream error (IE-9).
func ReadStream(r io.Reader, l StreamLimits) (*StreamResult, error) {
	sr := &streamReader{r: &io.LimitedReader{R: r, N: l.Total + 1}, limits: l, res: &Result{}}
	first := sr.next()
	if first.K != recIsolation {
		return nil, ErrStream
	}
	out := &StreamResult{Isolation: first.Code}
	if err := sr.body(out); err != nil {
		return nil, err
	}
	if err := sr.eof(); err != nil {
		return nil, err
	}
	return out, nil
}

type streamReader struct {
	r      *io.LimitedReader
	limits StreamLimits
	res    *Result
	att    uint64 // attachment bytes so far
	// rejected counts the items of the stream that failed validation (they became skips)
	rejected int
}

// next reads one frame and decodes its record. A short, oversized or undecodable frame, or one beyond the total
// limit, yields the zero record, whose empty kind every caller rejects; a stream that ends early therefore always
// fails.
func (s *streamReader) next() record {
	var hdr [4]byte
	_, _ = io.ReadFull(s.r, hdr[:]) // a short header leaves zeros; the frame read or the decoding below then fails
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return record{} // before allocating
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(s.r, b); err != nil {
		return record{}
	}
	if s.r.N == 0 {
		return record{} // the stream exceeded its total limit
	}
	var rec record
	if err := cbor.Unmarshal(b, &rec); err != nil {
		return record{} // Unmarshal may have filled rec partly
	}
	return rec
}

// eof checks that nothing follows the last record.
func (s *streamReader) eof() error {
	var b [1]byte
	n, _ := s.r.Read(b[:])
	if n != 0 {
		return ErrStream
	}
	return nil
}

// body reads the records after the isolation record up to end, need or error.
func (s *streamReader) body(out *StreamResult) error {
	for {
		rec := s.next()
		var err error
		switch rec.K {
		case recItem:
			err = s.item(rec)
		case recSkip:
			err = s.note(&s.res.Skips, rec)
		case recHint:
			err = s.note(&s.res.Hints, rec)
		case recEnd:
			return s.end(rec, out)
		case recNeed:
			return s.need(rec, out)
		case recError:
			return s.failure(rec, out)
		default:
			return ErrStream
		}
		if err != nil {
			return err
		}
	}
}

func (s *streamReader) end(rec record, out *StreamResult) error {
	if rec.N != uint64(len(s.res.Items)+s.invalid()) { //nolint:gosec // G115: non-negative
		return ErrStream
	}
	out.Result = s.res
	return nil
}

// invalid counts the items the parent turned into skips (they were items in the stream).
func (s *streamReader) invalid() int { return s.rejected }

// need reads a need record: the KDF cost to confirm (a missing password is an error record). The parent does not
// trust the worker: a cost no parser asks for (an unknown kind, a field of another kind, above the hard limits of
// IE-7) breaks the stream.
func (s *streamReader) need(rec record, out *StreamResult) error {
	if rec.Need == nil || !rec.Need.Valid() {
		return ErrStream
	}
	out.Err = &NeedKDF{Cost: *rec.Need}
	return nil
}

func (s *streamReader) failure(rec record, out *StreamResult) error {
	e, ok := errorCodes[rec.Code]
	if !ok {
		return ErrStream
	}
	out.Err = e
	return nil
}

func (s *streamReader) note(list *[]Note, rec record) error {
	if s.full() {
		return ErrStream
	}
	*list = append(*list, Note{Title: rec.Title, Code: rec.Code, Partial: rec.Partial})
	return nil
}

func (s *streamReader) full() bool {
	return s.res.count()+len(s.res.Hints) >= s.limits.Items
}

// item reads an item record and the data records of its attachments, and validates it (IE-9).
func (s *streamReader) item(rec record) error {
	if s.full() {
		return ErrStream
	}
	if len(rec.Atts) > items.MaxAttachments {
		return ErrStream
	}
	it := Item{}
	for _, m := range rec.Atts {
		data, err := s.data(m.Size)
		if err != nil {
			return err
		}
		it.Attachments = append(it.Attachments, Attachment{Name: m.Name, MediaType: m.Type, Data: data})
	}
	p, code := Validate(rec.Plain, rec.File, it.Attachments)
	if code != "" {
		s.res.skip(p.Title, code)
		s.rejected++
		return nil
	}
	it.Plain = p
	s.res.Items = append(s.res.Items, it)
	return nil
}

// data reads the data records of one attachment of the given size.
func (s *streamReader) data(size uint64) ([]byte, error) {
	if size > s.limits.Attachment {
		return nil, ErrStream
	}
	if s.att+size > s.limits.AttachmentTotal {
		return nil, ErrStream
	}
	s.att += size
	var buf bytes.Buffer
	for uint64(buf.Len()) < size { //nolint:gosec // G115: non-negative
		rec := s.next()
		if rec.K != recData {
			return nil, ErrStream
		}
		if uint64(buf.Len()+len(rec.Data)) > size { //nolint:gosec // G115: non-negative
			return nil, ErrStream
		}
		buf.Write(rec.Data)
	}
	return buf.Bytes(), nil
}

// SkipInvalid is the code of an item the parent rejected (IE-9).
const SkipInvalid = "invalid item (outside the item schema or limits)"

// Validate checks an item plaintext from a worker (IE-9): a canonical plaintext of a known type other than agent
// within the item schema and limits, without a tag of the CLI's own records, attachment references, trash marker or
// password time (the writer sets those), whose
// attachments have names and media types within the limits, an ssh-key item whose key loads (09 SA-3, SA-5), and
// a passkey whose private key is a supported PKCS#8 key. A file item arrives as a note without fields (file) and
// needs at least one attachment. It returns the plaintext and "" or a skip code; the plaintext is never nil, so
// that a skip can name the item's title.
func Validate(plain []byte, file bool, atts []Attachment) (*items.Plain, string) {
	p, err := items.ParsePlain(plain)
	if err != nil {
		return &items.Plain{}, SkipInvalid
	}
	if file {
		if code := fileOK(p, atts); code != "" {
			return &items.Plain{Title: p.Title}, code
		}
		p.Type = items.TypeFile
	}
	if code := validatePlain(p, atts); code != "" {
		return &items.Plain{Title: p.Title}, code
	}
	return p, ""
}

// fileOK checks a file item encoded as a note: no fields and at least one attachment.
func fileOK(p *items.Plain, atts []Attachment) string {
	if p.Type != items.TypeNote {
		return SkipInvalid
	}
	if len(p.Fields) > 0 {
		return SkipInvalid
	}
	if len(atts) == 0 {
		return SkipInvalid
	}
	return ""
}

func validatePlain(p *items.Plain, atts []Attachment) string {
	if !p.Supported() {
		return SkipInvalid
	}
	if p.Type == items.TypeAgent {
		return SkipAgent
	}
	if reserved(p.Tags) {
		return SkipReserved
	}
	if p.IsTombstone() {
		return SkipInvalid
	}
	if len(p.Attachments) > 0 {
		return SkipInvalid
	}
	if p.Trashed != 0 {
		return SkipInvalid
	}
	if p.PwChanged != 0 {
		return SkipInvalid
	}
	if !attachmentsOK(p, atts) {
		return SkipAttachment
	}
	if p.Type == items.TypeFile {
		if len(atts) == 0 {
			return SkipInvalid // a file is its attachments (Validate's fileOK checks the same for the stream)
		}
	}
	if p.Passkey != nil {
		if crypto.CheckPasskeyKey(p.Passkey.PrivateKey) != nil {
			return SkipPasskey
		}
	}
	if p.Type == items.TypeSSHKey {
		if _, err := p.SSHKey(); err != nil {
			return SkipSSHKey
		}
	}
	return ""
}

// attachmentsOK checks the attachments of an item: allowed by its type, names and media types of 1…255 bytes of
// NFC text.
func attachmentsOK(p *items.Plain, atts []Attachment) bool {
	if len(atts) == 0 {
		return true
	}
	if !items.AllowsKey(p.Type, "attachments") {
		return false
	}
	for _, a := range atts {
		if !nameOK(a.Name) {
			return false
		}
		if !nameOK(a.MediaType) {
			return false
		}
	}
	return true
}

// nameOK reports whether s is 1…255 bytes of NFC text.
func nameOK(s string) bool {
	if s == "" {
		return false
	}
	if len(s) > items.MaxName {
		return false
	}
	return clean(s) == s
}
