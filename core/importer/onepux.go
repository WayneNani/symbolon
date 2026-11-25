package importer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
)

// 1Password .1pux exports (IE-16): a zip archive with export.data (JSON) and the files of documents and file
// fields under files/<documentId>__<name>.

// Limits of a 1pux archive (IE-8).
const (
	MaxZipEntries  = 10_000
	MaxExportData  = 64 << 20
	MaxUnzipped    = 512 << 20
	onepuxData     = "export.data"
	onepuxFiles    = "files/"
	onepuxActive   = "active"
	onepuxArchived = "archived"
)

type opData struct {
	Accounts []struct {
		Vaults []struct {
			Attrs struct {
				Name string `json:"name"`
			} `json:"attrs"`
			Items []opItem `json:"items"`
		} `json:"vaults"`
	} `json:"accounts"`
}

type opItem struct {
	State    string `json:"state"`
	Category string `json:"categoryUuid"`
	Details  struct {
		LoginFields []struct {
			Value       string `json:"value"`
			Name        string `json:"name"`
			Designation string `json:"designation"`
			FieldType   string `json:"fieldType"`
		} `json:"loginFields"`
		NotesPlain string `json:"notesPlain"`
		Password   string `json:"password"`
		Sections   []struct {
			Title  string    `json:"title"`
			Fields []opField `json:"fields"`
		} `json:"sections"`
		Document *opFile `json:"documentAttributes"`
	} `json:"details"`
	Overview struct {
		Title string   `json:"title"`
		URL   string   `json:"url"`
		Tags  []string `json:"tags"`
		URLs  []struct {
			URL string `json:"url"`
		} `json:"urls"`
	} `json:"overview"`
}

type opField struct {
	Title string                     `json:"title"`
	ID    string                     `json:"id"`
	Value map[string]json.RawMessage `json:"value"`
}

type opFile struct {
	FileName   string `json:"fileName"`
	DocumentID string `json:"documentId"`
}

// 1Password categories.
var opTypes = map[string]string{
	"001": items.TypeLogin, "005": items.TypeLogin, "002": items.TypeCard, "003": items.TypeNote,
	"004": items.TypeIdentity, "006": items.TypeFile, "112": items.TypeAPIKey, "114": items.TypeSSHKey,
}

// onepux is an opened archive: its files by name and the uncompressed bytes read so far.
type onepux struct {
	files map[string]*zip.File
	read  uint64
}

func parse1PUX(data []byte, _ *Options, r *Result) error {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return ErrFormat
	}
	if len(z.File) > MaxZipEntries {
		return ErrTooLarge
	}
	a := &onepux{files: map[string]*zip.File{}}
	for _, f := range z.File {
		if !zipNameOK(f.Name) {
			return ErrFormat
		}
		a.files[f.Name] = f
	}
	raw, err := a.open(onepuxData, MaxExportData)
	if err != nil {
		return err
	}
	if !nestingOK(raw) {
		return ErrTooLarge
	}
	var d opData
	if err := json.Unmarshal(raw, &d); err != nil {
		return ErrFormat
	}
	for _, acc := range d.Accounts {
		for _, v := range acc.Vaults {
			for i := range v.Items {
				if err := a.item(r, &v.Items[i], v.Attrs.Name); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// zipNameOK refuses absolute names, backslashes and ".." components (IE-8).
func zipNameOK(name string) bool {
	if strings.HasPrefix(name, "/") {
		return false
	}
	if strings.Contains(name, `\`) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// open reads one file of the archive through a limited reader: at most limit bytes, and at most MaxUnzipped bytes
// over the whole archive (a zip bomb ends at the limit).
func (a *onepux) open(name string, limit uint64) ([]byte, error) {
	f, ok := a.files[name]
	if !ok {
		return nil, ErrFormat
	}
	if f.UncompressedSize64 > limit {
		return nil, ErrTooLarge
	}
	if a.read+f.UncompressedSize64 > MaxUnzipped {
		return nil, ErrTooLarge
	}
	rc, err := f.Open()
	if err != nil {
		return nil, ErrFormat
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc) // archive/zip stops at the declared size and checks it and the CRC
	if err != nil {
		return nil, ErrFormat
	}
	a.read += uint64(len(b))
	return b, nil
}

// item maps one item (IE-16).
func (a *onepux) item(r *Result, it *opItem, vault string) error {
	title := clean(it.Overview.Title)
	switch it.State {
	case onepuxActive:
	case onepuxArchived:
		r.skip(title, SkipArchived)
		return nil
	default:
		r.skip(title, SkipTrash)
		return nil
	}
	typ, ok := opTypes[it.Category]
	if !ok {
		typ = items.TypeNote
	}
	b := newBuilder(typ)
	b.title(it.Overview.Title)
	b.tag(vault)
	for _, t := range it.Overview.Tags {
		b.tag(t)
	}
	b.url(it.Overview.URL)
	for _, u := range it.Overview.URLs {
		b.url(u.URL)
	}
	for _, f := range it.Details.LoginFields {
		kind := opLoginKind(f.Designation, f.FieldType)
		label := f.Name
		if f.Designation != "" {
			label = "" // the designated username and password need no label
		}
		b.field(kind, label, f.Value)
	}
	b.field(items.KindPassword, "", it.Details.Password)
	b.note(it.Details.NotesPlain)
	for _, s := range it.Details.Sections {
		for _, f := range s.Fields {
			if err := a.field(r, b, &f); err != nil {
				return err
			}
		}
	}
	if it.Details.Document != nil {
		if err := a.attach(r, b, it.Details.Document); err != nil {
			return err
		}
	}
	b.finish(r)
	return nil
}

// opLoginKind maps a login field by its designation, else by its field type (P: password).
func opLoginKind(designation, fieldType string) string {
	switch designation {
	case "username":
		return items.KindUsername
	case "password":
		return items.KindPassword
	}
	if fieldType == "P" {
		return items.KindHidden
	}
	return items.KindText
}

// field maps one section field by its value type.
func (a *onepux) field(r *Result, b *builder, f *opField) error {
	for kind, raw := range f.Value {
		switch kind {
		case "file":
			var file opFile
			_ = json.Unmarshal(raw, &file) // a malformed reference names no file of the archive: attach fails
			return a.attach(r, b, &file)
		case "sshKey":
			opSSHKey(b, raw)
		case "passkey":
			r.partial(b.p.Title, SkipPasskeyNoKey) // 1Password does not export the private key (IE-13)
		default:
			opValue(r, b, kind, f.Title, raw)
		}
	}
	return nil
}

// opValue maps a scalar or structured field value.
func opValue(r *Result, b *builder, kind, label string, raw json.RawMessage) {
	s := opString(raw)
	switch kind {
	case "creditCardNumber":
		b.field(items.KindCardNumber, label, s)
	case "concealed":
		b.field(opConcealed(b.p.Type), label, s)
	case "totp":
		b.otp(r, label, s)
	case "url":
		b.url(s)
	case "email":
		b.field(items.KindEmail, label, opEmail(raw))
	case "phone":
		b.field(items.KindPhone, label, s)
	case "date":
		b.field(items.KindDate, label, s)
	case "address":
		b.field(items.KindAddress, label, opAddress(raw))
	default:
		b.field(items.KindText, label, s)
	}
}

// opConcealed maps a concealed value: the key of an API credential, a hidden field otherwise.
func opConcealed(typ string) string {
	if typ == items.TypeAPIKey {
		return items.KindAPIKey
	}
	return items.KindHidden
}

// opString returns a JSON string value, or the JSON text of a number (dates, month-years).
func opString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}

func opEmail(raw json.RawMessage) string {
	var e struct {
		Address string `json:"email_address"`
	}
	if json.Unmarshal(raw, &e) == nil {
		return e.Address
	}
	return opString(raw)
}

func opAddress(raw json.RawMessage) string {
	var a struct {
		Street, City, Country, Zip, State string
	}
	_ = json.Unmarshal(raw, &a)
	return joinLines(a.Street, strings.TrimSpace(a.Zip+" "+a.City), a.State, a.Country)
}

func opSSHKey(b *builder, raw json.RawMessage) {
	var k struct {
		PrivateKey string `json:"privateKey"`
	}
	_ = json.Unmarshal(raw, &k)
	b.field(items.KindSSHPrivateKey, "", trimKey(k.PrivateKey))
}

// attach adds a file of the archive as an attachment (IE-16); a file over the limits is reported.
func (a *onepux) attach(r *Result, b *builder, f *opFile) error {
	data, err := a.open(onepuxFiles+f.DocumentID+"__"+f.FileName, MaxAttachment)
	if errors.Is(err, ErrTooLarge) {
		r.partial(b.p.Title, SkipAttachment)
		return nil
	}
	if err != nil {
		return err
	}
	addAttachment(r, b, clean(path.Base(f.FileName)), data)
	return nil
}

// mediaType guesses a media type from a file extension (a small fixed table: the worker reads no system files).
func mediaType(name string) string {
	types := map[string]string{".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg",
		".jpeg": "image/jpeg", ".gif": "image/gif", ".txt": "text/plain", ".json": "application/json",
		".csv": "text/csv", ".zip": "application/zip", ".pub": "text/plain", ".ppk": "text/plain",
		".pem": "application/x-pem-file", ".key": "application/octet-stream"}
	if t, ok := types[strings.ToLower(path.Ext(name))]; ok {
		return t
	}
	return "application/octet-stream"
}
