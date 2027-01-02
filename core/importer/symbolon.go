package importer

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// The own export (spec/05 EX-2; spec/11 IE-23): the JSON document of `symbolon account export`, a writer that
// streams it (attachment contents are never held in memory as a whole) and the parser that imports it.

// SymUnsupported is the type of an exported revision whose plaintext is outside the schema (04 IT-13).
const SymUnsupported = "unsupported"

// History ends (EX-2): why the exported history stops before the item's first revision.
const (
	HistoryWindow   = "window"
	HistoryWithheld = "withheld"
	HistoryNoKey    = "no-key"
)

// Skip codes of the own export and of every import (IE-9, IE-23).
const (
	SkipAgent    = "agent record (a grant, not data; never imported)"
	SkipReserved = "Symbolon client record (vault, org, group or contact; never imported)"
)

// SymHeader is the start of the document. NewSymWriter sets Format and Version.
type SymHeader struct {
	Format  string     `json:"format"`
	Version int        `json:"version"`
	Created string     `json:"created"`
	Server  string     `json:"server"`
	Account SymAccount `json:"account"`
}

// SymAccount names the exporting account.
type SymAccount struct {
	ID          string `json:"id"`
	Handle      string `json:"handle"`
	Fingerprint string `json:"fingerprint"`
}

// SymVault is one exported vault.
type SymVault struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	Name  string    `json:"name"`
	Items []SymItem `json:"items"`
}

// SymItem is one exported item: its accepted revision, its history (newest first) and why the history ends early.
type SymItem struct {
	ID string `json:"id"`
	SymRevision
	History    []SymRevision `json:"history,omitempty"`
	HistoryEnd string        `json:"history_end,omitempty"`
}

// SymRevision is one revision of an item: the keys of its plaintext (04 §1.1).
type SymRevision struct {
	Rev         uint64          `json:"rev"`
	Type        string          `json:"type"`
	Title       string          `json:"title,omitempty"`
	URLs        []string        `json:"urls,omitempty"`
	Fields      []SymField      `json:"fields,omitempty"`
	Notes       string          `json:"notes,omitempty"`
	TOTP        *SymTOTP        `json:"totp,omitempty"`
	Passkey     *SymPasskey     `json:"passkey,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	Attachments []SymAttachment `json:"attachments,omitempty"`
	SSH         *SymSSH         `json:"ssh,omitempty"`
	Agent       *SymAgent       `json:"agent,omitempty"`
	Trashed     uint64          `json:"trashed,omitempty"`
	PwChanged   uint64          `json:"pw_changed,omitempty"`
	SignIn      []SymSignIn     `json:"signin,omitempty"`
}

// SymSignIn is a way to sign in.
type SymSignIn struct {
	Kind  string `json:"kind"`
	Where string `json:"where,omitempty"`
}

// SymField is a field.
type SymField struct {
	Kind  string `json:"kind"`
	Label string `json:"label,omitempty"`
	Value string `json:"value"`
}

// SymTOTP is a TOTP configuration; the secret is base32 without padding, as in otpauth URIs.
type SymTOTP struct {
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm,omitempty"`
	Digits    uint64 `json:"digits,omitempty"`
	Period    uint64 `json:"period,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	Account   string `json:"account,omitempty"`
}

// SymPasskey is a passkey; byte strings are unpadded base64url.
type SymPasskey struct {
	CredentialID string `json:"credential_id"`
	RPID         string `json:"rp_id"`
	UserHandle   string `json:"user_handle"`
	UserName     string `json:"user_name,omitempty"`
	PrivateKey   string `json:"private_key"`
	Counter      uint64 `json:"counter,omitempty"`
	DeviceBound  bool   `json:"device_bound,omitempty"`
}

// SymAttachment is an attachment reference without its key. Data is the content (unpadded base64url) at the
// attachment's newest occurrence in the item; a writer may instead set Content, which SymWriter streams.
type SymAttachment struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
	Length    uint64 `json:"length"`
	Data      string `json:"data,omitempty"`
	// Content writes the attachment's Length bytes to w (SymWriter only).
	Content func(w io.Writer) error `json:"-"`
}

// SymSSH are the agent rules of an ssh-key item (09 SA-6); host keys are unpadded base64url.
type SymSSH struct {
	Confirm    bool         `json:"confirm,omitempty"`
	Hosts      []SymSSHHost `json:"hosts,omitempty"`
	Namespaces []string     `json:"namespaces,omitempty"`
}

// SymSSHHost is an allowed destination of an SSH key.
type SymSSHHost struct {
	Key string `json:"key"`
	CA  bool   `json:"ca,omitempty"`
}

// SymAgent is the record of an agent item (23 §2.2). It is exported, never imported (IE-9).
type SymAgent struct {
	ID      string           `json:"id"`
	Kid     string           `json:"kid"`
	Expires uint64           `json:"expires,omitempty"`
	Secrets []SymAgentSecret `json:"secrets"`
}

// SymAgentSecret is one secret of an agent record.
type SymAgentSecret struct {
	Handle string   `json:"handle"`
	Item   string   `json:"item"`
	Field  string   `json:"field,omitempty"`
	Hosts  []string `json:"hosts"`
	Plain  bool     `json:"plain,omitempty"`
	Window uint64   `json:"window,omitempty"`
}

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// SymRevisionOf converts the plaintext of revision rev for the export; nil (a plaintext outside the schema) is
// exported as unsupported with its revision number only.
func SymRevisionOf(rev uint64, p *items.Plain) SymRevision {
	r := SymRevision{Rev: rev, Type: SymUnsupported}
	if p == nil {
		return r
	}
	r.Type, r.Title, r.URLs, r.Notes, r.Tags, r.Trashed, r.PwChanged = p.Type, p.Title, p.URLs, p.Notes, p.Tags,
		p.Trashed, p.PwChanged
	for _, f := range p.Fields {
		r.Fields = append(r.Fields, SymField{Kind: f.Kind, Label: f.Label, Value: f.Value})
	}
	for _, w := range p.SignIn {
		r.SignIn = append(r.SignIn, SymSignIn{Kind: w.Kind, Where: w.Where})
	}
	if t := p.TOTP; t != nil {
		r.TOTP = &SymTOTP{Secret: base32NoPad.EncodeToString(t.Secret), Algorithm: t.Algorithm, Digits: t.Digits,
			Period: t.Period, Issuer: t.Issuer, Account: t.Account}
	}
	if k := p.Passkey; k != nil {
		r.Passkey = &SymPasskey{CredentialID: b64url.EncodeToString(k.CredentialID), RPID: k.RPID,
			UserHandle: b64url.EncodeToString(k.UserHandle), UserName: k.UserName,
			PrivateKey: b64url.EncodeToString(k.PrivateKey), Counter: k.Counter, DeviceBound: k.DeviceBound}
	}
	for _, a := range p.Attachments {
		r.Attachments = append(r.Attachments, SymAttachment{ID: hex.EncodeToString(a.ID[:]), Name: a.Name,
			MediaType: a.MediaType, Length: a.Length})
	}
	if s := p.SSH; s != nil {
		r.SSH = &SymSSH{Confirm: s.Confirm, Namespaces: s.Namespaces}
		for _, h := range s.Hosts {
			r.SSH.Hosts = append(r.SSH.Hosts, SymSSHHost{Key: b64url.EncodeToString(h.Key), CA: h.CA})
		}
	}
	if a := p.Agent; a != nil {
		r.Agent = &SymAgent{ID: hex.EncodeToString(a.ID[:]), Kid: b64url.EncodeToString(a.Kid), Expires: a.Expires,
			Secrets: []SymAgentSecret{}}
		for _, s := range a.Secrets {
			r.Agent.Secrets = append(r.Agent.Secrets, SymAgentSecret{Handle: s.Handle, Item: hex.EncodeToString(s.Item[:]),
				Field: s.Field, Hosts: s.Hosts, Plain: s.Plain, Window: s.Window})
		}
	}
	return r
}

// SymWriter streams the document (EX-2) to w: NewSymWriter writes the header, Vault starts a vault, Item writes
// an item with the content of its attachments, Close ends the document. The first error sticks and Close returns
// it; after an error nothing more is written and no Content is called.
type SymWriter struct {
	w   io.Writer
	err error
	// vaultSep starts the next vault and vaultEnd ends the last one ("" before the first vault); itemSep starts
	// the next item of the current vault
	vaultSep, vaultEnd, itemSep string
}

// NewSymWriter writes the header of a document.
func NewSymWriter(w io.Writer, h SymHeader) *SymWriter {
	h.Format, h.Version = ExportKind, ExportVersion
	s := &SymWriter{w: w}
	s.raw("{")
	s.object(&h)
	s.raw(`,"vaults":[`)
	return s
}

// Vault ends the previous vault (if any) and starts the next.
func (s *SymWriter) Vault(id, kind, name string) {
	s.raw(s.vaultSep)
	s.vaultSep, s.vaultEnd, s.itemSep = "]},", "]}", ""
	s.raw("\n{")
	s.object(&SymVault{ID: id, Kind: kind, Name: name})
	s.raw(`,"items":[`)
}

// Item writes one item of the current vault.
func (s *SymWriter) Item(it *SymItem) {
	s.raw(s.itemSep)
	s.itemSep = ","
	s.raw("\n{")
	s.object(&struct {
		ID string `json:"id"`
	}{it.ID})
	s.raw(",")
	s.revision(&it.SymRevision)
	if len(it.History) > 0 {
		s.raw(`,"history":[`)
		sep := ""
		for i := range it.History {
			s.raw(sep + "{")
			s.revision(&it.History[i])
			s.raw("}")
			sep = ","
		}
		s.raw("]")
	}
	if it.HistoryEnd != "" {
		s.raw(`,"history_end":`)
		s.value(it.HistoryEnd)
	}
	s.raw("}")
}

// Close ends the document with the server's export (EX-1; raw JSON, null when empty) and returns the first error.
func (s *SymWriter) Close(serverData json.RawMessage) error {
	s.raw(s.vaultEnd)
	s.raw("\n],\"server_data\":")
	if len(serverData) == 0 {
		serverData = json.RawMessage("null")
	}
	s.raw(string(serverData))
	s.raw("}\n")
	return s.err
}

// revision writes the keys of a revision without the surrounding braces; attachments are written last, with the
// content of those that carry it.
func (s *SymWriter) revision(r *SymRevision) {
	q := *r
	q.Attachments = nil
	s.object(&q) // never empty: rev and type are always there
	if len(r.Attachments) == 0 {
		return
	}
	s.raw(`,"attachments":[`)
	sep := ""
	for i := range r.Attachments {
		s.raw(sep)
		s.attachment(&r.Attachments[i])
		sep = ","
	}
	s.raw("]")
}

func (s *SymWriter) attachment(a *SymAttachment) {
	s.raw("{")
	s.object(a)
	if a.Content != nil {
		s.raw(`,"data":"`)
		s.content(a)
		s.raw(`"`)
	}
	s.raw("}")
}

// content streams an attachment as base64url and checks that it has the length its reference names.
func (s *SymWriter) content(a *SymAttachment) {
	if s.err != nil {
		return
	}
	enc := base64.NewEncoder(b64url, &errWriter{s: s})
	c := &countWriter{w: enc}
	s.fail(a.Content(c))
	_ = enc.Close() // a write error is recorded by errWriter
	if c.n != a.Length {
		s.fail(ErrFormat)
	}
}

// object writes the members of v's JSON object without the braces.
func (s *SymWriter) object(v any) {
	b, _ := json.Marshal(v) // strings, numbers, booleans and slices of them
	s.raw(string(b[1 : len(b)-1]))
}

func (s *SymWriter) value(v string) {
	b, _ := json.Marshal(v)
	s.raw(string(b))
}

func (s *SymWriter) raw(text string) {
	if s.err != nil {
		return
	}
	_, err := io.WriteString(s.w, text)
	s.fail(err)
}

func (s *SymWriter) fail(err error) {
	if s.err == nil {
		s.err = err
	}
}

// errWriter writes to the document's writer and records its error. It sits behind the base64 encoder, which
// stops writing after the first error, and content starts only without an error.
type errWriter struct{ s *SymWriter }

func (e *errWriter) Write(p []byte) (int, error) {
	n, err := e.s.w.Write(p)
	e.s.fail(err)
	return n, err
}

// countWriter counts what passes through it.
type countWriter struct {
	w io.Writer
	n uint64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += uint64(n) //nolint:gosec // G115: non-negative
	return n, err
}

// Import (IE-23).

// symDoc is the whole document as the importer reads it.
type symDoc struct {
	SymHeader
	Vaults     []SymVault      `json:"vaults"`
	ServerData json.RawMessage `json:"server_data"`
}

// symJSONStart matches the start of a plaintext export: format is its first key (EX-2).
var symJSONStart = regexp.MustCompile(`^\{\s*"format"\s*:\s*"symbolon-export"`)

// trimJSON drops the white space and byte order mark a JSON document may start with.
func trimJSON(b []byte) []byte { return bytes.TrimLeft(b, " \t\r\n\ufeff") }

func parseSymbolon(data []byte, o *Options, r *Result) error {
	doc := data
	if !bytes.HasPrefix(trimJSON(data), []byte("{")) {
		plain, err := openContainer(data, o)
		if err != nil {
			return err
		}
		doc = plain
	}
	d, err := decodeSym(doc)
	if err != nil {
		return err
	}
	for i := range d.Vaults {
		v := &d.Vaults[i]
		for j := range v.Items {
			symItem(r, v, &v.Items[j].SymRevision)
		}
	}
	return nil
}

// openContainer decrypts an encrypted export with the export code given as the file's password.
func openContainer(data []byte, o *Options) ([]byte, error) {
	if !o.UsePassword {
		return nil, ErrNeedPassword
	}
	code, _ := crypto.ParseCode(string(o.Password)) // a malformed code is nil and opens nothing: ErrPassword
	var buf bytes.Buffer
	buf.Grow(len(data)) // the document is shorter than the container
	if err := OpenExport(bytes.NewReader(data), code, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeSym decodes the document strictly: format and version first, then every key known, nothing after it.
func decodeSym(doc []byte) (*symDoc, error) {
	if !nestingOK(doc) {
		return nil, ErrTooLarge
	}
	var h SymHeader
	// Unmarshal checks the syntax of the whole input (trailing data included) before it fills h, so a document that
	// does not parse has no format and is refused below; type errors are left to the strict decoder
	_ = json.Unmarshal(doc, &h)
	if h.Format != ExportKind {
		return nil, ErrFormat
	}
	if h.Version != ExportVersion {
		return nil, ErrUnsupported
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	d := &symDoc{}
	if err := dec.Decode(d); err != nil {
		return nil, ErrFormat
	}
	return d, nil // Unmarshal above left a document with trailing data without format
}

// symItem imports the accepted revision of an exported item with its attachments into r (IE-23).
func symItem(r *Result, v *SymVault, it *SymRevision) {
	if code := symSkip(it); code != "" {
		r.skip(it.Title, code)
		return
	}
	p, ok := it.plain()
	if !ok {
		r.skip(it.Title, SkipInvalid)
		return
	}
	b := &builder{p: *p}
	if p.Notes != "" {
		b.notes = []string{p.Notes}
	}
	if v.Kind != vaultPersonal {
		b.tag(v.Name)
	}
	for i := range it.Attachments {
		a := &it.Attachments[i]
		data, ok := a.content()
		if !ok {
			r.skip(it.Title, SkipInvalid)
			return
		}
		addAttachmentAs(r, b, a.Name, a.MediaType, data)
	}
	b.finish(r)
}

// vaultPersonal is the kind of the personal vault; its items keep their tags as they are.
const vaultPersonal = "personal"

// symSkip returns why a revision is not imported, or "".
func symSkip(it *SymRevision) string {
	switch {
	case it.Type == SymUnsupported:
		return SkipType
	case it.Type == items.TypeAgent:
		return SkipAgent
	case it.Trashed != 0:
		return SkipTrash
	}
	return ""
}

// plain converts a revision back to a plaintext without attachments, trash marker and password time; ok is false
// when a value does not decode.
func (s *SymRevision) plain() (*items.Plain, bool) {
	p := &items.Plain{Type: s.Type, Title: s.Title, URLs: s.URLs, Notes: s.Notes, Tags: s.Tags}
	for _, f := range s.Fields {
		p.Fields = append(p.Fields, items.Field{Kind: f.Kind, Label: f.Label, Value: f.Value})
	}
	for _, w := range s.SignIn {
		p.SignIn = append(p.SignIn, items.SignIn{Kind: w.Kind, Where: w.Where})
	}
	var errs decodeErrs
	if t := s.TOTP; t != nil {
		p.TOTP = &items.TOTP{Secret: errs.decode(base32NoPad, t.Secret), Algorithm: t.Algorithm, Digits: t.Digits,
			Period: t.Period, Issuer: t.Issuer, Account: t.Account}
	}
	if k := s.Passkey; k != nil {
		p.Passkey = &items.Passkey{CredentialID: errs.decode(b64url, k.CredentialID), RPID: k.RPID,
			UserHandle: errs.decode(b64url, k.UserHandle), UserName: k.UserName,
			PrivateKey: errs.decode(b64url, k.PrivateKey), Counter: k.Counter, DeviceBound: k.DeviceBound}
	}
	if h := s.SSH; h != nil {
		p.SSH = &items.SSHRules{Confirm: h.Confirm, Namespaces: h.Namespaces}
		for _, host := range h.Hosts {
			p.SSH.Hosts = append(p.SSH.Hosts, items.SSHHostRule{Key: errs.decode(b64url, host.Key), CA: host.CA})
		}
	}
	return p, !errs.failed
}

// decoder is a base32 or base64 encoding.
type decoder interface {
	DecodeString(s string) ([]byte, error)
}

// decodeErrs decodes several values and remembers whether one failed.
type decodeErrs struct{ failed bool }

func (e *decodeErrs) decode(d decoder, s string) []byte {
	b, err := d.DecodeString(s)
	if err != nil {
		e.failed = true
	}
	return b
}

// content decodes an attachment's data; ok is false when it does not decode to Length bytes.
func (a *SymAttachment) content() ([]byte, bool) {
	data, err := b64url.DecodeString(a.Data)
	if err != nil {
		return nil, false
	}
	return data, uint64(len(data)) == a.Length
}

// reserved reports whether a tag list carries a tag of the CLI's own records (IE-9).
func reserved(tags []string) bool {
	return slices.ContainsFunc(tags, func(t string) bool { return strings.HasPrefix(t, items.RecordTag) })
}
