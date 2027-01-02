package importer

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// The XML document of a KDBX file (IE-17): read into a small tree with the protected values decrypted in document
// order, then mapped entry by entry.

const (
	// MaxKDBXNodes bounds the elements of the XML document.
	MaxKDBXNodes = 4_000_000
	// MaxGroupDepth bounds the nesting of groups.
	MaxGroupDepth = 32
)

// xnode is an element of the XML tree: its name, the attributes this reader uses, its text and its children.
type xnode struct {
	name      string
	protected bool
	ref       string
	id        string
	zipped    bool
	hash      string
	text      []byte
	kids      []*xnode
}

// child returns the first child of a name (an empty node if there is none).
func (n *xnode) child(name string) *xnode {
	for _, k := range n.kids {
		if k.name == name {
			return k
		}
	}
	return &xnode{}
}

// children returns every child of a name.
func (n *xnode) children(name string) []*xnode {
	var out []*xnode
	for _, k := range n.kids {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

func (n *xnode) str() string { return string(n.text) }

// kdbxDoc is a decrypted KDBX document.
type kdbxDoc struct {
	root       *xnode
	binaries   [][]byte // KDBX 4: inner header; KDBX 3.1: Meta/Binaries by position of their ID
	v3         bool
	headerHash [32]byte // KDBX 3.1: compared with Meta/HeaderHash
	pool3      map[string][]byte
}

// start creates the inner random stream and reads the XML tree.
func (d *kdbxDoc) start(xmlData []byte, streamID uint32, streamKey []byte) (*kdbxDoc, error) {
	stream, err := crypto.NewKDBXInnerStream(streamID, streamKey)
	if err != nil {
		return nil, ErrUnsupported
	}
	root, err := parseXML(xmlData, stream, MaxKDBXNodes)
	if err != nil {
		return nil, err
	}
	d.root = root
	return d, nil
}

// parseXML reads an XML document into a tree. No DTD is accepted and Go's decoder expands no entities except the
// five predefined ones (IE-8); nesting and the number of elements are bounded.
func parseXML(b []byte, stream *crypto.KeyStream, maxNodes int) (*xnode, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	top := &xnode{}
	stack := []*xnode{top}
	nodes := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return finishXML(stack)
		}
		if err != nil {
			return nil, ErrFormat
		}
		cur := stack[len(stack)-1]
		switch t := tok.(type) {
		case xml.StartElement:
			nodes++
			if nodes > maxNodes {
				return nil, ErrTooLarge
			}
			if len(stack) > MaxNesting {
				return nil, ErrTooLarge
			}
			n := newXNode(t)
			cur.kids = append(cur.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if err := cur.unprotect(stream); err != nil {
				return nil, err
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			cur.text = append(cur.text, t...)
		case xml.Directive:
			return nil, ErrFormat // no DTD
		}
	}
}

// finishXML returns the document element of a complete document (the decoder refuses unbalanced elements).
func finishXML(stack []*xnode) (*xnode, error) {
	if len(stack[0].kids) != 1 {
		return nil, ErrFormat
	}
	return stack[0].kids[0], nil
}

func newXNode(t xml.StartElement) *xnode {
	n := &xnode{name: t.Name.Local}
	for _, a := range t.Attr {
		switch a.Name.Local {
		case "Protected":
			n.protected = strings.EqualFold(a.Value, "True")
		case "Ref":
			n.ref = a.Value
		case "ID":
			n.id = a.Value
		case "Compressed":
			n.zipped = strings.EqualFold(a.Value, "True")
		case "Hash":
			n.hash = a.Value
		}
	}
	return n
}

// unprotect decrypts a protected value with the next bytes of the inner stream.
func (n *xnode) unprotect(stream *crypto.KeyStream) error {
	if !n.protected {
		return nil
	}
	if stream == nil {
		return ErrFormat // a key file has no protected values
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(n.text)))
	if err != nil {
		return ErrFormat
	}
	n.text = stream.XOR(raw)
	return nil
}

// items maps the groups and entries of the document.
func (d *kdbxDoc) items(r *Result, o *Options) error {
	if d.root.name != "KeePassFile" {
		return ErrFormat
	}
	meta := d.root.child("Meta")
	if err := d.meta3(meta); err != nil {
		return err
	}
	w := &kdbxWalk{doc: d, r: r, o: o, recycle: strings.TrimSpace(meta.child("RecycleBinUUID").str())}
	return w.group(d.root.child("Root").child("Group"), "", 0, false)
}

// meta3 checks the header hash and reads the binary pool of a KDBX 3.1 document.
func (d *kdbxDoc) meta3(meta *xnode) error {
	if !d.v3 {
		return nil
	}
	if h := strings.TrimSpace(meta.child("HeaderHash").str()); h != "" {
		got, _ := base64.StdEncoding.DecodeString(h) // invalid base64 fails the comparison
		if crypto.EqualMAC(got, d.headerHash[:]) != nil {
			return ErrFormat
		}
	}
	d.pool3 = map[string][]byte{}
	bins := meta.child("Binaries").children("Binary")
	if len(bins) > MaxKDBXBinaries {
		return ErrTooLarge
	}
	for _, b := range bins {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b.str()))
		if err != nil {
			return ErrFormat
		}
		if b.zipped {
			if data, err = gunzip(data, MaxAttachment); err != nil {
				return err
			}
		}
		d.pool3[b.id] = data
	}
	return nil
}

// binary returns the attachment data of a reference (nil if it does not exist).
func (d *kdbxDoc) binary(ref string) []byte {
	if d.v3 {
		return d.pool3[ref]
	}
	i, err := strconv.Atoi(ref)
	if err != nil {
		return nil
	}
	if i < 0 {
		return nil
	}
	if i >= len(d.binaries) {
		return nil
	}
	return d.binaries[i]
}

type kdbxWalk struct {
	doc     *kdbxDoc
	r       *Result
	o       *Options
	recycle string
}

// group maps the entries of a group and its subgroups; the recycle bin and its subgroups are skipped (IE-17).
func (w *kdbxWalk) group(g *xnode, path string, depth int, trashed bool) error {
	if depth > MaxGroupDepth {
		return ErrTooLarge
	}
	if w.recycle != "" {
		if strings.TrimSpace(g.child("UUID").str()) == w.recycle {
			trashed = true
		}
	}
	for _, k := range g.kids {
		switch k.name {
		case "Entry":
			w.entry(k, path, trashed)
		case "Group":
			sub := clean(k.child("Name").str())
			if path != "" {
				sub = path + "/" + sub
			}
			if err := w.group(k, sub, depth+1, trashed); err != nil {
				return err
			}
		}
	}
	return nil
}

// kdbxEntry is an entry's strings (with their protection flags) and attachments.
type kdbxEntry struct {
	strs      map[string]string
	protected map[string]bool
	order     []string
	bins      []Attachment
}

func (w *kdbxWalk) readEntry(e *xnode) *kdbxEntry {
	en := &kdbxEntry{strs: map[string]string{}, protected: map[string]bool{}}
	for _, s := range e.children("String") {
		k := s.child("Key").str()
		v := s.child("Value")
		if _, dup := en.strs[k]; !dup {
			en.order = append(en.order, k)
		}
		en.strs[k], en.protected[k] = v.str(), v.protected
	}
	for _, b := range e.children("Binary") {
		data := w.doc.binary(b.child("Value").ref)
		if data == nil {
			continue
		}
		en.bins = append(en.bins, Attachment{Name: clean(b.child("Key").str()), Data: data})
	}
	return en
}

// take returns a string value and marks it as used (it does not become a field).
func (en *kdbxEntry) take(key string) string {
	v := en.strs[key]
	delete(en.strs, key)
	return v
}

// entry maps one entry (IE-17): a login (or a note without credentials), or an ssh-key item for KeeAgent.
func (w *kdbxWalk) entry(e *xnode, path string, trashed bool) {
	en := w.readEntry(e)
	title := clean(en.strs["Title"])
	if trashed {
		w.r.skip(title, SkipTrash)
		return
	}
	b := w.keeAgent(en, title)
	if b == nil {
		b = newBuilder(kdbxType(en))
		b.field(items.KindUsername, "", en.take("UserName"))
		b.field(items.KindPassword, "", en.take("Password"))
		b.url(en.take("URL"))
	}
	b.title(en.take("Title"))
	b.note(en.take("Notes"))
	b.tag(path)
	for _, t := range strings.FieldsFunc(e.child("Tags").str(), tagSeparator) {
		b.tag(t)
	}
	w.otp(b, en)
	w.passkey(b, en)
	for _, k := range en.order {
		v := en.strs[k] // taken values are gone: empty values are not added
		kind := items.KindText
		if en.protected[k] {
			kind = items.KindHidden
		}
		b.field(kind, k, v)
	}
	for _, a := range en.bins {
		addAttachment(w.r, b, a.Name, a.Data)
	}
	b.finish(w.r)
}

// tagSeparator splits tags at ";", "," (KeePass) and newlines (the CSV export).
func tagSeparator(c rune) bool {
	switch c {
	case ';', ',', '\n':
		return true
	}
	return false
}

// kdbxType is login for an entry with credentials, note otherwise.
func kdbxType(en *kdbxEntry) string {
	for _, k := range []string{"UserName", "Password", "URL", "otp", "TOTP Seed", "TimeOtp-Secret-Base32",
		"TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base64", "KPEX_PASSKEY_PRIVATE_KEY_PEM"} {
		if strings.TrimSpace(en.strs[k]) != "" {
			return items.TypeLogin
		}
	}
	return items.TypeNote
}

// otp reads the TOTP configuration of an entry: KeePassXC's otp URI, KeePass 2.47+ TimeOtp-* fields, or the
// KeeTrayTOTP fields (IE-11).
func (w *kdbxWalk) otp(b *builder, en *kdbxEntry) {
	b.otp(w.r, "otp", en.take("otp")) // an empty value adds nothing
	w.keeTray(b, en.take("TOTP Seed"), en.take("TOTP Settings"))
	w.timeOtp(b, en)
}

// keeTray maps "TOTP Seed" and "TOTP Settings" ("period;digits", optionally a third part; "S" digits is Steam).
func (w *kdbxWalk) keeTray(b *builder, seed, settings string) {
	t := totpSecret(seed)
	period, digits, _ := strings.Cut(settings, ";")
	digits, _, _ = strings.Cut(digits, ";")
	if t == nil {
		b.otp(w.r, "TOTP Seed", seed) // empty: nothing; else reported as unsupported
		return
	}
	if !t.setPeriod(strings.TrimSpace(period)) {
		b.otp(w.r, "TOTP Seed", seed+"?")
		return
	}
	if !t.setDigits(strings.TrimSpace(digits)) {
		b.otp(w.r, "TOTP Seed", seed+"?")
		return
	}
	b.totp(&t.TOTP, "TOTP Seed", seed)
}

// timeOtp maps the KeePass 2.47+ fields TimeOtp-Secret[-Hex|-Base32|-Base64], -Length, -Period, -Algorithm.
func (w *kdbxWalk) timeOtp(b *builder, en *kdbxEntry) {
	secret, label := timeOtpSecret(en)
	length, period, alg := en.take("TimeOtp-Length"), en.take("TimeOtp-Period"), en.take("TimeOtp-Algorithm")
	if label == "" {
		return
	}
	t := &otpConf{items.TOTP{Secret: secret}}
	ok := len(secret) > 0
	if len(secret) > items.MaxTOTPSecret {
		ok = false
	}
	if !t.setDigits(length) {
		ok = false
	}
	if !t.setPeriod(period) {
		ok = false
	}
	if !t.setAlgorithm(alg) {
		ok = false
	}
	if !ok {
		b.field(items.KindHidden, label, hex.EncodeToString(secret))
		w.r.partial(b.p.Title, SkipTOTP)
		return
	}
	b.totp(&t.TOTP, label, hex.EncodeToString(secret))
}

// timeOtpSecret returns the decoded secret (nil if it does not decode) and the name of the field it came from (""
// if there is none); the first field of TimeOtp-Secret, -Hex, -Base32, -Base64 wins.
func timeOtpSecret(en *kdbxEntry) ([]byte, string) {
	decoders := []struct {
		key    string
		decode func(string) []byte
	}{
		{"TimeOtp-Secret", func(s string) []byte { return []byte(s) }},
		{"TimeOtp-Secret-Hex", func(s string) []byte { return orNil(hex.DecodeString(strings.ReplaceAll(s, " ", ""))) }},
		{"TimeOtp-Secret-Base32", totpSecretBytes},
		{"TimeOtp-Secret-Base64", func(s string) []byte { return orNil(base64.StdEncoding.DecodeString(s)) }},
	}
	var secret []byte
	label := ""
	for _, d := range decoders {
		v := en.take(d.key)
		if v == "" {
			continue
		}
		if label != "" {
			continue // the first one wins
		}
		secret, label = d.decode(strings.TrimSpace(v)), d.key
	}
	return secret, label
}

// orNil returns b, or nil if err is set (decoders return partial results with an error).
func orNil(b []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return b
}

// totpSecretBytes decodes a base32 TOTP secret (nil if it is none).
func totpSecretBytes(s string) []byte {
	t := totpSecret(s)
	if t == nil {
		return nil
	}
	return t.Secret
}

// passkey reads a passkey stored by KeePassXC (KPEX_PASSKEY_* fields) with its private key (IE-13). KeePassXC
// registered the ones without the BE flag as not backup-eligible (29 PA-4).
func (w *kdbxWalk) passkey(b *builder, en *kdbxEntry) {
	keyPEM := en.take("KPEX_PASSKEY_PRIVATE_KEY_PEM")
	id := en.take("KPEX_PASSKEY_CREDENTIAL_ID")
	rp := en.take("KPEX_PASSKEY_RELYING_PARTY")
	user := en.take("KPEX_PASSKEY_USERNAME")
	handle := en.take("KPEX_PASSKEY_USER_HANDLE")
	eligible := en.take("KPEX_PASSKEY_FLAG_BE") == "1"
	en.take("KPEX_PASSKEY_FLAG_BS") // the backup state follows BE
	if keyPEM == "" {
		if id != "" {
			w.r.partial(b.p.Title, SkipPasskeyNoKey)
		}
		return
	}
	var der []byte
	if blk, _ := pem.Decode([]byte(keyPEM)); blk != nil {
		der = blk.Bytes
	}
	setPasskey(w.r, b, &items.Passkey{CredentialID: decodeB64(id), RPID: clean(rp), UserHandle: decodeB64(handle),
		UserName: clean(user), PrivateKey: der, DeviceBound: !eligible})
}

// addAttachment adds an attachment with the media type its name suggests (addAttachmentAs).
func addAttachment(r *Result, b *builder, name string, data []byte) {
	addAttachmentAs(r, b, name, mediaType(name), data)
}

// addAttachmentAs adds an attachment unless it exceeds the limits (IE-8), which is reported.
func addAttachmentAs(r *Result, b *builder, name, mt string, data []byte) {
	if !items.AllowsKey(b.p.Type, "attachments") {
		r.partial(b.p.Title, SkipAttachment)
		return
	}
	if len(b.atts) >= items.MaxAttachments {
		r.partial(b.p.Title, SkipAttachment)
		return
	}
	if !nameOK(name) {
		r.partial(b.p.Title, SkipAttachment)
		return
	}
	if len(data) > MaxAttachment {
		r.partial(b.p.Title, SkipAttachment)
		return
	}
	if r.attBytes+len(data) > MaxAttachmentTotal {
		r.partial(b.p.Title, SkipAttachment)
		return
	}
	r.attBytes += len(data)
	b.atts = append(b.atts, Attachment{Name: name, MediaType: mt, Data: data})
}

// xmlKeyFile reads a KeePass XML key file; ok is false when the file is not one (it is then hashed).
func xmlKeyFile(file []byte) (crypto.Secret, bool, error) {
	if !bytes.Contains(file[:min(len(file), 512)], []byte("<KeyFile")) {
		return nil, false, nil
	}
	root, err := parseXML(file, nil, MaxKDBXNodes)
	if err != nil {
		return nil, false, nil
	}
	if root.name != "KeyFile" {
		return nil, false, nil
	}
	version := strings.TrimSpace(root.child("Meta").child("Version").str())
	data := root.child("Key").child("Data")
	text := strings.Join(strings.Fields(data.str()), "")
	switch version {
	case "1.0", "1.00":
		k, err := base64.StdEncoding.DecodeString(text)
		return keyFileResult(k, err)
	case "2.0", "2.00":
		k, _ := hex.DecodeString(text) // an invalid string decodes short, which keyFileResult refuses
		sum := crypto.Hash(k)
		if !strings.EqualFold(hex.EncodeToString(sum[:4]), data.hash) {
			return nil, true, ErrFormat
		}
		return keyFileResult(k, nil)
	}
	return nil, true, ErrUnsupported
}

// keyFileResult checks a decoded XML key (32 bytes).
func keyFileResult(k []byte, err error) (crypto.Secret, bool, error) {
	if err != nil {
		return nil, true, ErrFormat
	}
	if len(k) != crypto.KeySize {
		return nil, true, ErrFormat
	}
	return crypto.Secret(k), true, nil
}
