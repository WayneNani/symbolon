package sharelink

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/linkkey"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/text"
)

// Error is the type of the sentinel errors of this package. Messages never contain key material or content.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors (see the package documentation).
const (
	ErrLink      Error = "sharelink: invalid link"
	ErrPassword  Error = "sharelink: invalid password"
	ErrMeta      Error = "sharelink: invalid or mismatching meta"
	ErrContent   Error = "sharelink: invalid content"
	ErrIntegrity Error = "sharelink: content changed or wrong password"
)

// Format constants of v1 (spec 08). None of them is ever read from the server (SL-2).
const (
	Version           = 1
	IDSize            = linkkey.IDSize
	KeySize           = linkkey.KeySize
	ModePlain         = linkkey.ModePlain
	ModePassword      = linkkey.ModePassword
	ModeEmail         = linkkey.ModeEmail
	ModeEmailPassword = linkkey.ModeEmailPassword
	// MailSize is the size of the sealed address E of a share with email (MC-4).
	MailSize = mailconfirm.SealedSize
	// FragmentLen is the length of the URL fragment: base64url without padding of mode ‖ id ‖ K_link (49 bytes).
	FragmentLen = 66
	Iterations  = linkkey.Iterations
	MaxPassword = linkkey.MaxPassword
	// MaxViews is the largest view limit of a share.
	MaxViews = 100
	// MaxLifetime is the longest time between created and expires, in seconds (30 days).
	MaxLifetime = 30 * 24 * 60 * 60
	// MaxMeta is the largest meta encoding.
	MaxMeta = 256
	// MaxTitle, MaxName and MaxValue bound the text of the content in bytes; MaxFields the number of fields.
	MaxTitle  = 200
	MaxName   = 200
	MaxValue  = 16384
	MaxFields = 32
	// MaxContent is the largest content encoding including padding; PadBlock its length granularity.
	MaxContent = 65536
	PadBlock   = linkkey.PadBlock
	// MinBlob and MaxBlob bound the ciphertext (CAEAD-GCM overhead plus content).
	MinBlob = crypto.GCMOverhead
	MaxBlob = MaxContent + crypto.GCMOverhead
	// Path is where the server serves the recipient page; a link is origin ‖ Path ‖ "#" ‖ fragment.
	Path = "/share/"
)

// Labels (spec 01 §13).
const (
	labelShare = "share"
)

// Link is the secret part of a share link (SL-5): the share id, the link key, whether a password is needed and
// whether the recipient confirms an email address (MC-1).
type Link struct {
	linkkey.Base
}

// Fragment returns the URL fragment base64url(mode ‖ id ‖ K_link) without padding.
func (l Link) Fragment() string { return l.Base.Fragment(nil) }

// URL returns origin ‖ "/share/#" ‖ fragment. origin is the server's public origin without trailing slash.
func (l Link) URL(origin string) string { return origin + Path + "#" + l.Fragment() }

// ParseFragment parses a URL fragment (without "#"): exactly FragmentLen base64url characters without padding whose
// unused trailing bits are zero, and a known mode (SL-5).
func ParseFragment(s string) (Link, error) {
	b, _, ok := linkkey.Parse(s, 0)
	if !ok {
		return Link{}, ErrLink
	}
	return Link{Base: b}, nil
}

// Meta is the share's metadata (08 §4), the associated data of its ciphertext.
type Meta struct {
	V        uint64 `cbor:"v"`
	ID       []byte `cbor:"id"`
	Password bool   `cbor:"password"`
	Created  uint64 `cbor:"created"`
	Expires  uint64 `cbor:"expires"`
	MaxViews uint64 `cbor:"max_views"`
}

// ParseMeta decodes a meta strictly: at most MaxMeta bytes, canonical CBOR with exactly the keys of Meta, v = 1, a
// 16-byte id, 1 ≤ max_views ≤ MaxViews and created < expires ≤ created + MaxLifetime. The server uses it to take the
// enforced expiry and view limit from the bytes the recipient will see (SL-10).
func ParseMeta(b []byte) (Meta, error) {
	if len(b) > MaxMeta {
		return Meta{}, ErrMeta
	}
	var m Meta
	if err := cbor.Unmarshal(b, &m); err != nil {
		return Meta{}, ErrMeta
	}
	if err := checkMeta(m); err != nil {
		return Meta{}, err
	}
	return m, nil
}

func checkMeta(m Meta) error {
	if m.V != Version {
		return ErrMeta
	}
	if len(m.ID) != IDSize {
		return ErrMeta
	}
	if m.MaxViews < 1 {
		return ErrMeta
	}
	if m.MaxViews > MaxViews {
		return ErrMeta
	}
	if m.Expires <= m.Created {
		return ErrMeta
	}
	if m.Expires-m.Created > MaxLifetime {
		return ErrMeta
	}
	return nil
}

// Field is one field of the shared content. Concealed values are hidden by the page until the recipient asks.
type Field struct {
	Name      string `cbor:"name" json:"name"`
	Value     string `cbor:"value" json:"value"`
	Concealed bool   `cbor:"concealed" json:"concealed"`
}

// Content is what a share carries: a title and 1…MaxFields fields (08 §4). Text must be NFC.
type Content struct {
	Title  string
	Fields []Field
}

// contentWire is the encoding of Content with version and padding.
type contentWire struct {
	V      uint64  `cbor:"v"`
	Title  string  `cbor:"title"`
	Fields []Field `cbor:"fields"`
	Pad    []byte  `cbor:"pad"`
}

func checkContent(title string, fields []Field) error {
	if err := checkText(title, MaxTitle); err != nil {
		return err
	}
	if len(fields) < 1 {
		return ErrContent
	}
	if len(fields) > MaxFields {
		return ErrContent
	}
	for _, f := range fields {
		if err := checkText(f.Name, MaxName); err != nil {
			return err
		}
		if err := checkText(f.Value, MaxValue); err != nil {
			return err
		}
	}
	return nil
}

func checkText(s string, limit int) error {
	if len(s) > limit {
		return ErrContent
	}
	if text.CheckNFC(s) != nil {
		return ErrContent
	}
	return nil
}

// encodeContent returns the padded encoding of c: the pad makes the length a multiple of PadBlock.
func encodeContent(c Content) ([]byte, error) {
	if err := checkContent(c.Title, c.Fields); err != nil {
		return nil, err
	}
	w := contentWire{V: Version, Title: c.Title, Fields: c.Fields, Pad: []byte{}}
	w.Pad = linkkey.Pad(len(must(cbor.Marshal(w))))
	b := must(cbor.Marshal(w))
	if len(b) > MaxContent {
		return nil, ErrContent
	}
	return b, nil
}

// decodeContent decodes the content strictly (SL-9). Its only caller (Opener.Open) has bounded the ciphertext, so
// b is at most MaxContent bytes.
func decodeContent(b []byte) (Content, error) {
	var w contentWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return Content{}, ErrContent
	}
	if w.V != Version {
		return Content{}, ErrContent
	}
	if err := checkContent(w.Title, w.Fields); err != nil {
		return Content{}, err
	}
	if !linkkey.IsPad(w.Pad) {
		return Content{}, ErrContent
	}
	return Content{Title: w.Title, Fields: w.Fields}, nil
}

// Verifier returns V = H(LABEL("share-access") ‖ access), what the server stores and compares (SL-11).
func Verifier(access []byte) [crypto.HashSize]byte {
	return linkkey.Share.Verifier(access)
}

// Options are the sender's choices for a share.
type Options struct {
	// Password is the optional password; "" creates a link without one.
	Password string
	// Created and Expires are Unix seconds; Expires - Created is at most MaxLifetime.
	Created, Expires uint64
	// MaxViews is 1…MaxViews.
	MaxViews uint64
	// Email is the optional address the recipient must confirm (18 §10, MC-3); "" creates a link without email.
	Email string
}

// Share is a created share: the link for the recipient and what the server stores. Mail is the sealed address E of
// a share with email (MailSize bytes), nil otherwise.
type Share struct {
	Link     Link
	Meta     []byte
	Blob     []byte
	Verifier [crypto.HashSize]byte
	Mail     []byte
}

// Create encrypts a copy of c as a new share with a random id and link key (08 §2-§4).
func Create(c Content, o Options) (*Share, error) {
	body, err := encodeContent(c)
	if err != nil {
		return nil, err
	}
	base, address, err := linkkey.New(o.Password, o.Email)
	if err != nil {
		return nil, err
	}
	l := Link{Base: base}
	m := Meta{V: Version, ID: l.ID[:], Password: l.Password, Created: o.Created, Expires: o.Expires,
		MaxViews: o.MaxViews}
	if err := checkMeta(m); err != nil {
		return nil, err
	}
	k, ok := linkkey.Share.Derive(l.Base, o.Password)
	if !ok {
		return nil, ErrPassword
	}
	meta := must(cbor.Marshal(m))
	blob := must(crypto.CAEADGCMSeal(k.Enc, labelShare, meta, body))
	s := &Share{Link: l, Meta: meta, Blob: blob, Verifier: Verifier(k.Access)}
	if l.Email {
		s.Mail = must(mailconfirm.Seal(k.Mail, mailconfirm.KindShare, l.ID, address))
	}
	return s, nil
}

// Opener is the recipient side of one link: it derives the keys once (the password costs one PBKDF2 run), hands
// out the access secret for the server and opens what the server returns.
type Opener struct {
	link Link
	k    linkkey.Keys
}

// NewOpener derives the keys of a link. password is "" for a link without password.
func NewOpener(l Link, password string) (*Opener, error) {
	k, ok := linkkey.Share.Derive(l.Base, password)
	if !ok {
		return nil, ErrPassword
	}
	return &Opener{link: l, k: k}, nil
}

// Access returns the access secret A that OpenShareLink sends to the server.
func (o *Opener) Access() []byte { return bytes.Clone(o.k.Access) }

// MailKey returns the address key K_mail that SendShareLinkCode sends to the server (18 MC-5), or nil for a link
// without email.
func (o *Opener) MailKey() []byte {
	if !o.link.Email {
		return nil
	}
	return bytes.Clone(o.k.Mail)
}

// Open checks a meta and ciphertext served for the link (SL-8) and returns the content and the authenticated meta.
// The meta must decode strictly and name the link's id and password mode; the ciphertext must open with the meta
// bytes exactly as received as associated data.
func (o *Opener) Open(meta, blob []byte) (Content, Meta, error) {
	m, err := ParseMeta(meta)
	if err != nil {
		return Content{}, Meta{}, err
	}
	if !bytes.Equal(m.ID, o.link.ID[:]) {
		return Content{}, Meta{}, ErrMeta
	}
	if m.Password != o.link.Password {
		return Content{}, Meta{}, ErrMeta
	}
	if len(blob) > MaxBlob {
		return Content{}, Meta{}, ErrIntegrity
	}
	pt, err := crypto.CAEADGCMOpen(o.k.Enc, labelShare, meta, blob)
	if err != nil {
		return Content{}, Meta{}, ErrIntegrity
	}
	c, err := decodeContent(pt)
	if err != nil {
		return Content{}, Meta{}, err
	}
	return c, m, nil
}

// invariantPanic is the panic value of must: a bug in this package, never bad input.
const invariantPanic = "sharelink: internal invariant violated"

// must unwraps results that can only fail on programming errors (encoding fixed types, CAEAD with a 32-byte key).
func must[T any](v T, err error) T {
	if err != nil {
		panic(invariantPanic)
	}
	return v
}
