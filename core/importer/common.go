package importer

import (
	"encoding/base32"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
)

// Building items within the schema (IE-9, IE-10).

const (
	kdfAES    = "aes-kdf"
	kdfPBKDF2 = "pbkdf2"
	// labelURL labels a URL kept as a field of a type without URLs.
	labelURL = "URL"
)

// clean makes text valid UTF-8 in NFC (EN-4) and trims surrounding white space.
func clean(s string) string {
	return strings.TrimSpace(norm.NFC.String(strings.ToValidUTF8(s, "\uFFFD")))
}

// urlTypes are the item types with a urls key.
var urlTypes = []string{items.TypeLogin, items.TypeTOTP, items.TypeAPIKey}

// builder assembles one item. Values that do not fit the type are moved to fields or notes; values that exceed a
// limit make the item a skip (finish).
type builder struct {
	p    items.Plain
	atts []Attachment
	// notes are the paragraphs of the notes and their total length; finish joins them (appending to a string
	// one by one would be quadratic for a hostile file with many notes)
	notes    []string
	notesLen int
}

func newBuilder(typ string) *builder { return &builder{p: items.Plain{Type: typ}} }

func (b *builder) title(s string) { b.p.Title = clean(s) }

// field adds a field; empty values are dropped. A kind the type does not allow becomes hidden (secret kinds) or
// text, labelled with the kind if it has no label; a type without fields gets a line in its notes.
func (b *builder) field(kind, label, value string) {
	value = norm.NFC.String(strings.ToValidUTF8(value, "\uFFFD"))
	if strings.TrimSpace(value) == "" {
		return
	}
	label = clean(label)
	if !items.AllowsKey(b.p.Type, "fields") {
		b.note(labelOr(label, kind) + ": " + value) // file and totp items have notes but no fields
		return
	}
	if !items.AllowsKind(b.p.Type, kind) {
		label = labelOr(label, kind)
		kind = fallbackKind(kind)
	}
	if len(b.p.Fields) > items.MaxFields {
		return // already too many: the item is skipped, and a hostile file stays linear
	}
	b.p.Fields = append(b.p.Fields, items.Field{Kind: kind, Label: label, Value: value})
}

// labelOr returns label, or def if label is empty.
func labelOr(label, def string) string {
	if label == "" {
		return def
	}
	return label
}

// fallbackKind maps a kind the type does not allow to hidden (secret kinds) or text.
func fallbackKind(kind string) string {
	if items.SecretKind(kind) {
		return items.KindHidden
	}
	return items.KindText
}

// url adds a URL (types with URLs) or a text field labelled URL.
func (b *builder) url(s string) {
	s = clean(s)
	if s == "" {
		return
	}
	if !slices.Contains(urlTypes, b.p.Type) {
		b.field(items.KindText, labelURL, s)
		return
	}
	if len(b.p.URLs) > items.MaxURLs {
		return // already too many: the item is skipped, and the duplicate check stays linear
	}
	if slices.Contains(b.p.URLs, s) {
		return
	}
	b.p.URLs = append(b.p.URLs, s)
}

// tag adds a tag; a tag longer than the limit is replaced by its last path component, or dropped.
func (b *builder) tag(s string) {
	s = clean(s)
	if len(s) > items.MaxTag {
		s = clean(s[strings.LastIndex(s, "/")+1:])
	}
	if s == "" {
		return
	}
	if len(s) > items.MaxTag {
		return
	}
	if len(b.p.Tags) > items.MaxTags {
		return // already too many (see url)
	}
	if slices.Contains(b.p.Tags, s) {
		return
	}
	b.p.Tags = append(b.p.Tags, s)
}

// note appends a paragraph to the notes.
func (b *builder) note(s string) {
	s = strings.TrimSpace(norm.NFC.String(strings.ToValidUTF8(s, "\uFFFD")))
	if s == "" {
		return
	}
	if b.notesLen > items.MaxPlain {
		return // already too long: the item is skipped
	}
	b.notes = append(b.notes, s)
	b.notesLen += len(s) + 2
}

// otp sets the TOTP configuration from an otpauth URI or a base32 secret (IE-11). Login and totp items carry it;
// for other types, and for values that are no valid TOTP, the value is kept as a hidden field and reported.
func (b *builder) otp(r *Result, label, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	t := parseOTP(value)
	if t == nil {
		b.field(items.KindHidden, labelOr(label, "TOTP"), value)
		r.partial(b.p.Title, SkipTOTP)
		return
	}
	b.totp(t, label, value)
}

// totp sets a parsed TOTP configuration, or keeps it as a hidden field where the type has no TOTP or one is set.
func (b *builder) totp(t *items.TOTP, label, value string) {
	if b.p.TOTP != nil {
		b.field(items.KindHidden, labelOr(label, "TOTP"), value)
		return
	}
	if !items.AllowsKey(b.p.Type, "totp") {
		b.field(items.KindHidden, labelOr(label, "TOTP"), value)
		return
	}
	b.p.TOTP = t
}

// finish returns the item, or the reason it cannot be imported: no content, or a value beyond the item limits
// (checked by encoding it and parsing it back as the writer's parent will, IE-9).
func (b *builder) finish(r *Result) {
	b.p.Notes = b.notesText()
	if b.empty() {
		r.skip(b.p.Title, SkipEmpty)
		return
	}
	if b.p.Title == "" {
		b.p.Title = b.fallbackTitle()
	}
	if !fits(&b.p) {
		r.skip(b.p.Title, SkipLimits)
		return
	}
	if code := validatePlain(&b.p, b.atts); code != "" {
		r.skip(b.p.Title, code) // what the parent would refuse (an ssh-key item without a key that loads)
		return
	}
	if r.room() {
		r.Items = append(r.Items, Item{Plain: &b.p, Attachments: b.atts})
	}
}

// notesText returns the notes paragraphs separated by blank lines.
func (b *builder) notesText() string { return strings.Join(b.notes, "\n\n") }

// empty reports whether the item carries nothing worth importing.
func (b *builder) empty() bool {
	if b.p.Title != "" {
		return false
	}
	if len(b.p.Fields) > 0 {
		return false
	}
	if len(b.p.URLs) > 0 {
		return false
	}
	if b.p.TOTP != nil {
		return false
	}
	if b.p.Passkey != nil {
		return false
	}
	if len(b.atts) > 0 {
		return false
	}
	return len(b.notes) == 0
}

// fallbackTitle is the first URL's host or "Imported item".
func (b *builder) fallbackTitle() string {
	if len(b.p.URLs) > 0 {
		u, err := url.Parse(b.p.URLs[0])
		if err == nil {
			if u.Host != "" {
				return clean(u.Host)
			}
		}
	}
	return "Imported item"
}

// fits reports whether p is a valid plaintext of a known type (items.ParsePlain, the reader's check).
func fits(p *items.Plain) bool {
	if len(p.Attachments) > 0 {
		return false
	}
	enc, _ := encodePending(p) // a file item with fields encodes to nil, which does not parse
	q, err := items.ParsePlain(enc)
	if err != nil {
		return false
	}
	return q.Supported()
}

// encodePending encodes an item plaintext before its attachment references exist: a file item (which requires
// them) is encoded as a note; it carries no fields, which a note would allow and a file does not.
func encodePending(p *items.Plain) ([]byte, error) {
	if p.Type != items.TypeFile {
		return cbor.Marshal(p)
	}
	if len(p.Fields) > 0 {
		return nil, ErrFormat
	}
	q := *p
	q.Type = items.TypeNote
	return cbor.Marshal(&q)
}

// parseOTP parses an otpauth://totp URI or a bare base32 secret; nil if the value is no TOTP this client supports.
func parseOTP(v string) *items.TOTP {
	if !strings.HasPrefix(strings.ToLower(v), "otpauth://") {
		t := totpSecret(v)
		if t == nil {
			return nil
		}
		return &t.TOTP
	}
	u, err := url.Parse(v)
	if err != nil {
		return nil
	}
	if !strings.EqualFold(u.Host, "totp") {
		return nil // hotp and others
	}
	q := u.Query()
	t := totpSecret(q.Get("secret"))
	if t == nil {
		return nil
	}
	if !t.setAlgorithm(q.Get("algorithm")) {
		return nil
	}
	if !t.setDigits(q.Get("digits")) {
		return nil
	}
	if !t.setPeriod(q.Get("period")) {
		return nil
	}
	label := strings.TrimPrefix(u.Path, "/")
	issuer, account, found := strings.Cut(label, ":")
	if !found {
		account, issuer = issuer, ""
	}
	t.Issuer = clean(q.Get("issuer"))
	if t.Issuer == "" {
		t.Issuer = clean(issuer)
	}
	t.Account = clean(account)
	if !t.labelsOK() {
		return nil
	}
	return &t.TOTP
}

// otpConf wraps a TOTP configuration under construction.
type otpConf struct{ items.TOTP }

// totpSecret decodes a base32 secret (case-insensitive, spaces and padding ignored) of 1…128 bytes.
func totpSecret(s string) *otpConf {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil
	}
	if len(b) == 0 {
		return nil
	}
	if len(b) > items.MaxTOTPSecret {
		return nil
	}
	return &otpConf{items.TOTP{Secret: b}}
}

// setAlgorithm accepts SHA1 (the default, stored as absent), SHA256 and SHA512 in any case.
func (t *otpConf) setAlgorithm(a string) bool {
	switch strings.ToUpper(strings.ReplaceAll(a, "-", "")) {
	case "", "SHA1", "HMACSHA1":
		return true
	case "SHA256", "HMACSHA256":
		t.Algorithm = items.TOTPSHA256
		return true
	case "SHA512", "HMACSHA512":
		t.Algorithm = items.TOTPSHA512
		return true
	}
	return false
}

// setDigits accepts 6 (the default, stored as absent), 7 and 8.
func (t *otpConf) setDigits(d string) bool {
	switch d {
	case "", "6":
		return true
	case "7", "8":
		t.Digits = uint64(d[0] - '0')
		return true
	}
	return false
}

// setPeriod accepts 1…300 seconds; 30 (the default) is stored as absent.
func (t *otpConf) setPeriod(p string) bool {
	if p == "" {
		return true
	}
	n, _ := strconv.ParseUint(p, 10, 16) // not a number: 0; too large: 65535; both refused below
	if n < 1 {
		return false
	}
	if n > items.MaxTOTPPeriod {
		return false
	}
	if n != 30 {
		t.Period = n
	}
	return true
}

// labelsOK checks the issuer and account limits.
func (t *otpConf) labelsOK() bool {
	if len(t.Issuer) > items.MaxTOTPLabel {
		return false
	}
	return len(t.Account) <= items.MaxTOTPLabel
}

// nestingOK reports whether a JSON document nests arrays and objects at most MaxNesting deep (IE-8). It scans the
// bytes once, skipping strings, before any decoder runs.
func nestingOK(b []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, c := range b {
		if inString {
			inString, escaped = stringStep(c, escaped)
			continue
		}
		switch c {
		case '"':
			inString = true
		case '[', '{':
			depth++
			if depth > MaxNesting {
				return false
			}
		case ']', '}':
			depth--
		}
	}
	return true
}

// stringStep advances the scanner inside a JSON string: it returns whether the string continues and whether the
// next byte is escaped.
func stringStep(c byte, escaped bool) (inString, nextEscaped bool) {
	if escaped {
		return true, false
	}
	if c == '\\' {
		return true, true
	}
	return c != '"', false
}

// validUTF8 reports whether b is UTF-8 (JSON and XML documents must be).
func validUTF8(b []byte) bool { return utf8.Valid(b) }
