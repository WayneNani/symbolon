package importer

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
)

// Export in foreign formats (IE-20, IE-21). Both are plaintext; the CLI applies the rules of IE-22.

// ExportItem is one item to export: its id and plaintext.
type ExportItem struct {
	ID    []byte
	Plain *items.Plain
}

// ExportVault is one vault to export.
type ExportVault struct {
	ID    []byte
	Name  string
	Items []ExportItem
}

// ExportAccount names the exporting account.
type ExportAccount struct {
	ID     []byte
	Handle string
}

// Notes of exports.
const (
	OmitAttachments = "attachments are not part of the file"
	OmitPasskey     = "passkey with a signature counter or bound to its device (CXF cannot carry it)"
	OmitSSHKey      = "SSH key that does not load"
	OmitSignIn      = "ways to sign in outside the item"
	OmitFields      = "fields that the format has no column for (in the notes)"
)

// CXFRPID is the exporter RP id of Symbolon: CXF names the exporting credential provider with it (the program, like
// "bitwarden.com"), not the relying party of exported or own passkeys. It stays the project's domain for every
// deployment; an account's own RP ID (02 §13) is not involved (spec/11 IE-20).
const CXFRPID = "symbolon.space"

var b64url = base64.RawURLEncoding

// ExportCXF writes a CXF 1.0 document with one account, one collection per vault and every item (IE-20). It
// returns the document and notes on what was left out.
func ExportCXF(acc ExportAccount, vaults []ExportVault, now uint64) ([]byte, []Note) {
	var notes []Note
	a := cxfAccountOut{ID: b64url.EncodeToString(acc.ID), Username: acc.Handle, Collections: []cxfCollection{},
		Items: []cxfItemOut{}}
	for _, v := range vaults {
		c := cxfCollection{ID: b64url.EncodeToString(v.ID), Title: v.Name, Items: []cxfLinkedItem{}}
		for _, it := range v.Items {
			ci, n := cxfExportItem(it)
			notes = append(notes, n...)
			a.Items = append(a.Items, ci)
			c.Items = append(c.Items, cxfLinkedItem{Item: ci.ID})
		}
		a.Collections = append(a.Collections, c)
	}
	h := cxfHeaderOut{Version: cxfVersion{Major: 1}, ExporterRPID: CXFRPID, ExporterDisplayName: "Symbolon",
		Timestamp: now, Accounts: []cxfAccountOut{a}}
	b, _ := json.MarshalIndent(h, "", "  ") // strings, numbers and slices only
	return b, notes
}

// cxfOut is the JSON form of one exported credential (only the keys of its type are set).
type cxfOut map[string]any

type cxfHeaderOut struct {
	Version             cxfVersion      `json:"version"`
	ExporterRPID        string          `json:"exporterRpId"`
	ExporterDisplayName string          `json:"exporterDisplayName"`
	Timestamp           uint64          `json:"timestamp"`
	Accounts            []cxfAccountOut `json:"accounts"`
}

type cxfAccountOut struct {
	ID          string          `json:"id"`
	Username    string          `json:"username"`
	Email       string          `json:"email"`
	Collections []cxfCollection `json:"collections"`
	Items       []cxfItemOut    `json:"items"`
}

type cxfItemOut struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Scope       *cxfScope `json:"scope,omitempty"`
	Credentials []cxfOut  `json:"credentials"`
	Tags        []string  `json:"tags,omitempty"`
}

func editable(fieldType, value, label string) map[string]string {
	f := map[string]string{"fieldType": fieldType, "value": value}
	if label != "" {
		f["label"] = label
	}
	return f
}

// cxfExportItem converts one item.
func cxfExportItem(it ExportItem) (cxfItemOut, []Note) {
	p := it.Plain
	ci := cxfItemOut{ID: b64url.EncodeToString(it.ID), Title: p.Title, Tags: p.Tags, Credentials: []cxfOut{}}
	if len(p.URLs) > 0 {
		ci.Scope = &cxfScope{URLs: p.URLs, AndroidApps: []any{}}
	}
	x := &cxfExport{p: p, used: make([]bool, len(p.Fields))}
	x.typed()
	if p.TOTP != nil {
		x.creds = append(x.creds, cxfTOTPOut(p.TOTP))
	}
	x.passkey()
	if p.Notes != "" {
		x.creds = append(x.creds, cxfOut{"type": "note", "content": editable("string", p.Notes, "")})
	}
	x.custom()
	x.notes = append(x.notes, omitted(p)...)
	ci.Credentials = append(ci.Credentials, x.creds...)
	return ci, x.notes
}

type cxfExport struct {
	p     *items.Plain
	used  []bool
	creds []cxfOut
	notes []Note
}

// first returns the value of the first field of a kind and marks it used (each kind is asked for once).
func (x *cxfExport) first(kind string) string {
	for i, f := range x.p.Fields {
		if f.Kind == kind {
			x.used[i] = true
			return f.Value
		}
	}
	return ""
}

// typed adds the credential of the item's type.
func (x *cxfExport) typed() {
	switch x.p.Type {
	case items.TypeLogin:
		x.login()
	case items.TypeCard:
		x.card()
	case items.TypeSSHKey:
		x.sshKey()
	case items.TypeAPIKey:
		x.apiKey()
	case items.TypeIdentity:
		x.identity()
	}
}

func (x *cxfExport) login() {
	c := cxfOut{"type": "basic-auth"}
	if u := x.first(items.KindUsername); u != "" {
		c["username"] = editable("string", u, "")
	}
	if pw := x.first(items.KindPassword); pw != "" {
		c["password"] = editable("concealed-string", pw, "")
	}
	if len(c) > 1 {
		x.creds = append(x.creds, c)
	}
}

func (x *cxfExport) card() {
	c := cxfOut{"type": "credit-card"}
	set := func(key, kind, fieldType string) {
		if v := x.first(kind); v != "" {
			c[key] = editable(fieldType, v, "")
		}
	}
	set("number", items.KindCardNumber, "concealed-string")
	set("fullName", items.KindCardHolder, "string")
	set("verificationNumber", items.KindCardCVV, "concealed-string")
	set("pin", items.KindPIN, "concealed-string")
	if e := yearMonth(x.p.Fields, x.used); e != "" {
		c["expiryDate"] = editable("year-month", e, "")
	}
	x.creds = append(x.creds, c)
}

// yearMonth converts the first card expiry of the form MM/YYYY or MM/YY to YYYY-MM and marks it used ("" if there
// is none in that form; it then stays a custom field).
func yearMonth(fields []items.Field, used []bool) string {
	for i, f := range fields {
		if f.Kind != items.KindCardExpiry {
			continue
		}
		m, y, _ := strings.Cut(f.Value, "/") // without a slash y is empty and fails the checks below
		if len(y) == 2 {
			y = "20" + y
		}
		if _, err := strconv.ParseUint(m+y, 10, 32); err != nil {
			return ""
		}
		if len(m) != 2 {
			return ""
		}
		if len(y) != 4 {
			return ""
		}
		used[i] = true
		return y + "-" + m
	}
	return ""
}

// sshKey exports the key as PKCS#8 (an encrypted key is opened with the item's passphrase).
func (x *cxfExport) sshKey() {
	k, err := x.p.SSHKey()
	if err != nil {
		x.notes = append(x.notes, Note{Title: x.p.Title, Code: OmitSSHKey, Partial: true})
		return
	}
	x.first(items.KindSSHPrivateKey)
	x.first(items.KindPassphrase)
	x.first(items.KindSSHPublicKey)
	c := cxfOut{"type": "ssh-key", "keyType": k.Key.Type(), "privateKey": b64url.EncodeToString(k.Key.PKCS8())}
	if k.Comment != "" {
		c["keyComment"] = k.Comment
	}
	x.creds = append(x.creds, c)
}

func (x *cxfExport) apiKey() {
	c := cxfOut{"type": "api-key"}
	if v := x.first(items.KindAPIKey); v != "" {
		c["key"] = editable("concealed-string", v, "")
	}
	if v := x.first(items.KindUsername); v != "" {
		c["username"] = editable("string", v, "")
	}
	if len(x.p.URLs) > 0 {
		c["url"] = editable("string", x.p.URLs[0], "")
	}
	x.creds = append(x.creds, c)
}

func (x *cxfExport) identity() {
	n := cxfOut{"type": "person-name"}
	if v := x.first(items.KindGivenName); v != "" {
		n["given"] = editable("string", v, "")
	}
	if v := x.first(items.KindFamilyName); v != "" {
		n["surname"] = editable("string", v, "")
	}
	if len(n) > 1 {
		x.creds = append(x.creds, n)
	}
	if v := x.first(items.KindAddress); v != "" {
		x.creds = append(x.creds, cxfOut{"type": "address", "streetAddress": editable("string", v, "")})
	}
}

// passkey exports a passkey with a zero counter that is not device-bound (CXF excludes or cannot express the others).
func (x *cxfExport) passkey() {
	k := x.p.Passkey
	if k == nil {
		return
	}
	if k.Counter != 0 || k.DeviceBound {
		x.notes = append(x.notes, Note{Title: x.p.Title, Code: OmitPasskey, Partial: true})
		return
	}
	x.creds = append(x.creds, cxfOut{"type": "passkey", "credentialId": b64url.EncodeToString(k.CredentialID),
		"rpId": k.RPID, "username": k.UserName, "userDisplayName": k.UserName,
		"userHandle": b64url.EncodeToString(k.UserHandle), "key": b64url.EncodeToString(k.PrivateKey)})
}

// custom exports the fields not used above as one custom-fields credential.
func (x *cxfExport) custom() {
	var fields []map[string]string
	for i, f := range x.p.Fields {
		if x.used[i] {
			continue
		}
		fields = append(fields, editable(cxfFieldType(f.Kind), f.Value, labelOr(f.Label, f.Kind)))
	}
	if len(fields) > 0 {
		x.creds = append(x.creds, cxfOut{"type": "custom-fields", "fields": fields})
	}
}

// cxfFieldType maps a field kind to an EditableField type.
func cxfFieldType(kind string) string {
	if items.SecretKind(kind) {
		return "concealed-string"
	}
	switch kind {
	case items.KindEmail:
		return "email"
	case items.KindDate:
		return "date"
	}
	return "string"
}

// cxfTOTPOut is the totp credential (secret base32 without padding, the defaults written out).
func cxfTOTPOut(t *items.TOTP) cxfOut {
	alg := strings.ToLower(labelOr(t.Algorithm, items.TOTPSHA1))
	digits, period := t.Digits, t.Period
	if digits == 0 {
		digits = 6
	}
	if period == 0 {
		period = 30
	}
	c := cxfOut{"type": "totp", "secret": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(t.Secret),
		"algorithm": alg, "digits": digits, "period": period}
	if t.Issuer != "" {
		c["issuer"] = t.Issuer
	}
	if t.Account != "" {
		c["username"] = t.Account
	}
	return c
}

// CSVHeader is the header of the CSV export (IE-21).
var CSVHeader = []string{"vault", "type", "title", "username", "password", "url", "totp", "notes", "tags"}

// ExportCSV writes one row per item (IE-21). Fields without a column go into the notes as "label: value" lines,
// which is reported.
func ExportCSV(vaults []ExportVault) ([]byte, []Note) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(CSVHeader) // a bytes.Buffer does not fail
	var notes []Note
	for _, v := range vaults {
		for _, it := range v.Items {
			row, extra := csvExportRow(v.Name, it.Plain)
			notes = append(notes, extra...)
			_ = w.Write(row)
		}
	}
	w.Flush()
	return buf.Bytes(), notes
}

func csvExportRow(vault string, p *items.Plain) ([]string, []Note) {
	x := &cxfExport{p: p, used: make([]bool, len(p.Fields))}
	username := x.first(items.KindUsername)
	password := x.first(items.KindPassword)
	totp := ""
	if p.TOTP != nil {
		totp = OTPAuthURI(p.TOTP, p.Title)
	}
	var lines []string
	for i, f := range p.Fields {
		if x.used[i] {
			continue
		}
		lines = append(lines, labelOr(f.Label, f.Kind)+": "+f.Value)
	}
	notes := p.Notes
	var out []Note
	if len(lines) > 0 {
		notes = strings.TrimSpace(notes + "\n\n" + strings.Join(lines, "\n"))
		out = append(out, Note{Title: p.Title, Code: OmitFields, Partial: true})
	}
	out = append(out, omitted(p)...)
	return []string{vault, p.Type, p.Title, username, password, strings.Join(p.URLs, "\n"), totp, notes,
		strings.Join(p.Tags, "\n")}, out
}

// omitted names what neither CXF nor CSV can hold.
func omitted(p *items.Plain) []Note {
	var out []Note
	if len(p.Attachments) > 0 {
		out = append(out, Note{Title: p.Title, Code: OmitAttachments, Partial: true})
	}
	if len(p.SignIn) > 0 {
		out = append(out, Note{Title: p.Title, Code: OmitSignIn, Partial: true})
	}
	return out
}

// OTPAuthURI formats a TOTP configuration as an otpauth://totp URI.
func OTPAuthURI(t *items.TOTP, title string) string {
	q := url.Values{}
	q.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(t.Secret))
	if t.Algorithm != "" {
		q.Set("algorithm", t.Algorithm)
	}
	if t.Digits != 0 {
		q.Set("digits", strconv.FormatUint(t.Digits, 10))
	}
	if t.Period != 0 {
		q.Set("period", strconv.FormatUint(t.Period, 10))
	}
	if t.Issuer != "" {
		q.Set("issuer", t.Issuer)
	}
	label := labelOr(t.Account, title)
	if t.Issuer != "" {
		label = t.Issuer + ":" + label
	}
	return "otpauth://totp/" + url.PathEscape(label) + "?" + q.Encode()
}
