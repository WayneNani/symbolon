package requestlink

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/text"
)

// Error is the type of the sentinel errors of this package. Messages never contain key material or content.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors (see the package documentation).
const (
	ErrLink       Error = "requestlink: invalid link"
	ErrPassword   Error = "requestlink: invalid password"
	ErrTerms      Error = "requestlink: invalid or mismatching terms"
	ErrForm       Error = "requestlink: invalid form"
	ErrIntegrity  Error = "requestlink: request changed or wrong password"
	ErrPin        Error = "requestlink: request does not match the link"
	ErrPayload    Error = "requestlink: values do not fit the form"
	ErrState      Error = "requestlink: invalid or foreign request state"
	ErrSubmission Error = "requestlink: damaged submission"
)

// Format constants of v1 (spec 18). None of them is ever read from the server (SL-2 applies).
const (
	Version      = 1
	IDSize       = 16
	KeySize      = 32
	PinSize      = 32
	AccessSize   = 32
	ModePlain    = 0x01
	ModePassword = 0x02
	// ModeEmail and ModeEmailPassword add the email confirmation of 18 §10 (MC-1).
	ModeEmail         = 0x03
	ModeEmailPassword = 0x04
	// MailSize is the size of the sealed address E of a request with email (MC-4).
	MailSize = mailconfirm.SealedSize
	// FragmentLen is the length of the URL fragment: base64url without padding of mode ‖ id ‖ K_link ‖ pin (81 bytes).
	FragmentLen = 108
	// Iterations is the PBKDF2-HMAC-SHA-256 iteration count of the password (18 §4).
	Iterations = 600_000
	// MaxPassword is the longest password in bytes after NFC normalisation.
	MaxPassword = 1024
	// MaxSubmissions is the largest submission limit of a request.
	MaxSubmissions = 10
	// MaxLifetime is the longest time between created and expires, in seconds (30 days).
	MaxLifetime = 30 * 24 * 60 * 60
	// MaxTerms is the largest terms encoding.
	MaxTerms = 256
	// KEMX25519 is suite 1 (RL-20), the only suite of v1.
	KEMX25519 = 1
	// MaxPurpose and MaxName bound the text of the form in bytes; MaxFields the number of fields.
	MaxPurpose = 1000
	MaxName    = 200
	MaxFields  = 16
	// MaxForm is the largest form encoding including padding; PadBlock the length granularity of form and payload.
	MaxForm  = 4096
	PadBlock = 256
	// MaxValue bounds one submitted value in bytes, MaxPayload the payload encoding including padding.
	MaxValue   = 8192
	MaxPayload = 16384
	// MinBlob and MaxBlob bound the sealed form (CAEAD-GCM overhead plus form).
	MinBlob = crypto.GCMOverhead
	MaxBlob = MaxForm + crypto.GCMOverhead
	// EncSize is the size of a submission's encapsulated key; MinCiphertext and MaxCiphertext bound its ciphertext
	// (a padded payload plus the 16-byte tag).
	EncSize       = crypto.RequestEncSize
	MinCiphertext = PadBlock + 16
	MaxCiphertext = MaxPayload + 16
	// MaxState is the largest stored requester state.
	MaxState = 8192
	// Path is where the server serves the submitter page; a link is origin ‖ Path ‖ "#" ‖ fragment.
	Path = "/request/"
)

// Labels (spec 01 §13).
const (
	labelKey      = "request-key"
	labelPassword = "request-password"
	labelAccess   = "request-access"
	labelMeta     = "request-meta"
	labelPin      = "request-pin"
	labelSubmit   = "request"
	labelState    = "request-sk"
)

const linkSize = 1 + IDSize + KeySize + PinSize

// cause returns e with the underlying error in its chain (a decoder or crypto sentinel, never secret material), so
// that callers and tests can tell the failing step from the class.
func cause(e Error, err error) error { return fmt.Errorf("%w: %w", e, err) }

// errMismatch reports terms that decode but belong to another request or password mode (18 §4).
var errMismatch = fmt.Errorf("%w: another request or password mode", ErrTerms)

// Link is the secret part of a request link (RL-5): the request id, the link key, whether a password is needed,
// whether the submitter confirms an email address (MC-1), and the pin over the exact terms and form (RL-1).
type Link struct {
	ID       [IDSize]byte
	Key      crypto.Secret
	Password bool
	Email    bool
	Pin      [PinSize]byte
}

// mode returns the mode byte of the link.
func (l Link) mode() byte {
	m := byte(ModePlain)
	if l.Password {
		m = ModePassword
	}
	if l.Email {
		m += ModeEmail - ModePlain
	}
	return m
}

// Fragment returns the URL fragment base64url(mode ‖ id ‖ K_link ‖ pin) without padding.
func (l Link) Fragment() string {
	b := make([]byte, 0, linkSize)
	b = append(b, l.mode())
	b = append(b, l.ID[:]...)
	b = append(b, l.Key...)
	b = append(b, l.Pin[:]...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// URL returns origin ‖ "/request/#" ‖ fragment. origin is the server's public origin without trailing slash.
func (l Link) URL(origin string) string { return origin + Path + "#" + l.Fragment() }

// ParseFragment parses a URL fragment (without "#"): exactly FragmentLen base64url characters without padding whose
// unused trailing bits are zero, and a known mode (RL-5).
func ParseFragment(s string) (Link, error) {
	if len(s) != FragmentLen {
		return Link{}, ErrLink
	}
	// FragmentLen characters encode exactly linkSize bytes without unused bits, so every decode error (a character
	// outside the alphabet) leaves b short; the decoder also skips '\r' and '\n', so a fragment of the right length
	// can decode short without an error. The length is the one check for both.
	b, _ := base64.RawURLEncoding.Strict().DecodeString(s)
	if len(b) != linkSize {
		return Link{}, ErrLink
	}
	var l Link
	switch b[0] {
	case ModePlain:
	case ModePassword:
		l.Password = true
	case ModeEmail:
		l.Email = true
	case ModeEmailPassword:
		l.Password, l.Email = true, true
	default:
		return Link{}, ErrLink
	}
	copy(l.ID[:], b[1:1+IDSize])
	l.Key = crypto.Secret(bytes.Clone(b[1+IDSize : 1+IDSize+KeySize]))
	copy(l.Pin[:], b[1+IDSize+KeySize:])
	return l, nil
}

// Terms are the request's clear terms (RL-8): the associated data of the sealed form and what the server enforces.
type Terms struct {
	V              uint64 `cbor:"v"`
	ID             []byte `cbor:"id"`
	Password       bool   `cbor:"password"`
	Created        uint64 `cbor:"created"`
	Expires        uint64 `cbor:"expires"`
	MaxSubmissions uint64 `cbor:"max_submissions"`
}

// ParseTerms decodes terms strictly: at most MaxTerms bytes, canonical CBOR with exactly the keys of Terms, v = 1, a
// 16-byte id, 1 ≤ max_submissions ≤ MaxSubmissions and created < expires ≤ created + MaxLifetime. The server uses
// it to take the enforced expiry and limit from the bytes the submitter will see (RL-10).
func ParseTerms(b []byte) (Terms, error) {
	if len(b) > MaxTerms {
		return Terms{}, ErrTerms
	}
	var t Terms
	if err := cbor.Unmarshal(b, &t); err != nil {
		return Terms{}, cause(ErrTerms, err)
	}
	if err := checkTerms(t); err != nil {
		return Terms{}, err
	}
	return t, nil
}

func checkTerms(t Terms) error {
	if t.V != Version {
		return ErrTerms
	}
	if len(t.ID) != IDSize {
		return ErrTerms
	}
	if t.MaxSubmissions < 1 {
		return ErrTerms
	}
	if t.MaxSubmissions > MaxSubmissions {
		return ErrTerms
	}
	if t.Expires <= t.Created {
		return ErrTerms
	}
	if t.Expires-t.Created > MaxLifetime {
		return ErrTerms
	}
	return nil
}

// Field is one requested field. Concealed fields are masked on the page and hidden by the requester's client.
type Field struct {
	Name      string `cbor:"name" json:"name"`
	Concealed bool   `cbor:"concealed" json:"concealed"`
}

// Form is what the submitter sees (RL-9): the requester's public key, the purpose and the fields.
type Form struct {
	Key     []byte
	Purpose string
	Fields  []Field
}

// formWire is the encoding of Form with version, suite and padding.
type formWire struct {
	V       uint64  `cbor:"v"`
	KEM     uint64  `cbor:"kem"`
	PK      []byte  `cbor:"pk"`
	Purpose string  `cbor:"purpose"`
	Fields  []Field `cbor:"fields"`
	Pad     []byte  `cbor:"pad"`
}

func checkForm(purpose string, fields []Field) error {
	if purpose == "" {
		return ErrForm
	}
	if err := checkText(purpose, MaxPurpose, ErrForm); err != nil {
		return err
	}
	if len(fields) < 1 {
		return ErrForm
	}
	if len(fields) > MaxFields {
		return ErrForm
	}
	seen := map[string]bool{}
	for _, f := range fields {
		if f.Name == "" {
			return ErrForm
		}
		if err := checkText(f.Name, MaxName, ErrForm); err != nil {
			return err
		}
		if seen[f.Name] {
			return ErrForm
		}
		seen[f.Name] = true
	}
	return nil
}

func checkText(s string, limit int, e Error) error {
	if len(s) > limit {
		return e
	}
	if text.CheckNFC(s) != nil {
		return e
	}
	return nil
}

// encodeForm returns the padded encoding of the form with suite 1 and public key pk.
func encodeForm(pk []byte, purpose string, fields []Field) ([]byte, error) {
	if err := checkForm(purpose, fields); err != nil {
		return nil, err
	}
	w := formWire{V: Version, KEM: KEMX25519, PK: pk, Purpose: purpose, Fields: fields, Pad: []byte{}}
	w.Pad = make([]byte, padLen(len(must(cbor.Marshal(w)))))
	b := must(cbor.Marshal(w))
	if len(b) > MaxForm {
		return nil, ErrForm
	}
	return b, nil
}

// decodeForm decodes a form strictly (RL-9).
func decodeForm(b []byte) (Form, error) {
	if len(b) > MaxForm {
		return Form{}, ErrForm
	}
	var w formWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return Form{}, cause(ErrForm, err)
	}
	if w.V != Version {
		return Form{}, ErrForm
	}
	if w.KEM != KEMX25519 {
		return Form{}, ErrForm
	}
	if crypto.CheckRequestPublic(w.PK) != nil {
		return Form{}, ErrForm
	}
	if err := checkForm(w.Purpose, w.Fields); err != nil {
		return Form{}, err
	}
	if err := checkPad(w.Pad, ErrForm); err != nil {
		return Form{}, err
	}
	return Form{Key: w.PK, Purpose: w.Purpose, Fields: w.Fields}, nil
}

func checkPad(pad []byte, e Error) error {
	for _, p := range pad {
		if p != 0 {
			return e
		}
	}
	return nil
}

// padLen returns the number of pad bytes k for which an encoding of n bytes with an empty pad (one header byte)
// grows to a multiple of PadBlock: n - 1 + header(k) + k.
func padLen(n int) int {
	for k := 0; ; k++ {
		if (n-1+byteStringHeader(k)+k)%PadBlock == 0 {
			return k
		}
	}
}

// byteStringHeader is the size of the CBOR header of a byte string of length k (k < 65536).
func byteStringHeader(k int) int {
	if k < 24 {
		return 1
	}
	if k < 256 {
		return 2
	}
	return 3
}

// pinOf is H(LABEL("request-pin") ‖ H(terms) ‖ H(form)) over the exact encodings (RL-1).
func pinOf(terms, form []byte) [PinSize]byte {
	th, fh := crypto.Hash(terms), crypto.Hash(form)
	return crypto.Hash(crypto.Label(labelPin), th[:], fh[:])
}

// keys holds the form key K_form, the access secret A and the address key K_mail of a link (18 §4, MC-2).
type keys struct {
	enc    crypto.Secret
	access []byte
	mail   crypto.Secret
}

// deriveKeys runs the key schedule (RL-6, RL-7). A password link needs a non-empty password; a link without
// password refuses one.
func deriveKeys(l Link, password string) (keys, error) {
	ikm := crypto.Secret(bytes.Clone(l.Key))
	if l.Password {
		p, err := passwordKey(password, l.ID)
		if err != nil {
			return keys{}, err
		}
		ikm = append(ikm, p...)
	}
	if !l.Password {
		if password != "" {
			return keys{}, ErrPassword
		}
	}
	info := append(crypto.Label(labelKey), l.mode())
	okm := must(crypto.HKDF(ikm, l.ID[:], info, 3*KeySize))
	return keys{enc: okm[:KeySize], access: bytes.Clone(okm[KeySize : 2*KeySize]), mail: okm[2*KeySize:]}, nil
}

// passwordKey is P = PBKDF2-HMAC-SHA-256(UTF-8(NFC(password)), LABEL("request-password") ‖ id, 600 000, 32).
func passwordKey(password string, id [IDSize]byte) (crypto.Secret, error) {
	if password == "" {
		return nil, ErrPassword
	}
	pw, err := text.NFC(password)
	if err != nil {
		return nil, ErrPassword
	}
	if len(pw) > MaxPassword {
		return nil, ErrPassword
	}
	salt := append(crypto.Label(labelPassword), id[:]...)
	return must(crypto.PBKDF2([]byte(pw), salt, Iterations, KeySize)), nil
}

// Verifier returns V = H(LABEL("request-access") ‖ access), what the server stores and compares (RL-12).
func Verifier(access []byte) [crypto.HashSize]byte {
	return crypto.Hash(crypto.Label(labelAccess), access)
}

// submitInfo is the HPKE info LABEL("request") ‖ id of a submission (18 §6).
func submitInfo(id [IDSize]byte) []byte { return append(crypto.Label(labelSubmit), id[:]...) }

// payloadWire is the submitted payload (18 §6).
type payloadWire struct {
	V      uint64   `cbor:"v"`
	Values []string `cbor:"values"`
	Pad    []byte   `cbor:"pad"`
}

// encodePayload returns the padded payload for a form of n fields; values are normalised to NFC.
func encodePayload(values []string, n int) ([]byte, error) {
	if len(values) != n {
		return nil, ErrPayload
	}
	norm := make([]string, 0, n)
	for _, v := range values {
		s, err := text.NFC(v)
		if err != nil {
			return nil, ErrPayload
		}
		if len(s) > MaxValue {
			return nil, ErrPayload
		}
		norm = append(norm, s)
	}
	w := payloadWire{V: Version, Values: norm, Pad: []byte{}}
	w.Pad = make([]byte, padLen(len(must(cbor.Marshal(w)))))
	b := must(cbor.Marshal(w))
	if len(b) > MaxPayload {
		return nil, ErrPayload
	}
	return b, nil
}

// decodePayload decodes a payload strictly for a form of n fields (RL-11). Its only caller (Inbox.Open) has bounded
// the ciphertext, so b is at most MaxPayload bytes.
func decodePayload(b []byte, n int) ([]string, error) {
	var w payloadWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, cause(ErrSubmission, err)
	}
	if w.V != Version {
		return nil, ErrSubmission
	}
	if len(w.Values) != n {
		return nil, ErrSubmission
	}
	for _, v := range w.Values {
		if err := checkText(v, MaxValue, ErrSubmission); err != nil {
			return nil, err
		}
	}
	if err := checkPad(w.Pad, ErrSubmission); err != nil {
		return nil, err
	}
	return w.Values, nil
}

// Owner names the requester's account and the account key that wraps the state (18 §5).
type Owner struct {
	Account [IDSize]byte
	AK      crypto.Secret
	Epoch   uint64
}

// stateWire is the requester's state, storedWire what the server keeps, stateAD the AD of the wrap (18 §5).
type stateWire struct {
	V     uint64 `cbor:"v"`
	SK    []byte `cbor:"sk"`
	Vault []byte `cbor:"vault"`
	Terms []byte `cbor:"terms"`
	Form  []byte `cbor:"form"`
}

type storedWire struct {
	AKEpoch uint64 `cbor:"ak_epoch"`
	Wrapped []byte `cbor:"wrapped"`
}

type stateAD struct {
	Account []byte `cbor:"account"`
	AKEpoch uint64 `cbor:"ak_epoch"`
	Request []byte `cbor:"request"`
}

// Options are the requester's choices for a request.
type Options struct {
	// Purpose is shown to the submitter (1…MaxPurpose bytes, NFC).
	Purpose string
	// Fields are the requested fields (1…MaxFields, unique names).
	Fields []Field
	// Password is the optional password; "" creates a link without one.
	Password string
	// Created and Expires are Unix seconds; Expires - Created is at most MaxLifetime.
	Created, Expires uint64
	// MaxSubmissions is 1…MaxSubmissions.
	MaxSubmissions uint64
	// Vault is the target vault; it exists only inside the wrapped state (RL-2).
	Vault [IDSize]byte
	// Email is the optional address the submitter must confirm (18 §10, MC-3); "" creates a link without email.
	Email string
}

// Request is a created request: the link for the submitter and what the server stores. Mail is the sealed address
// E of a request with email (MailSize bytes), nil otherwise.
type Request struct {
	Link     Link
	Terms    []byte
	Blob     []byte
	Verifier [crypto.HashSize]byte
	State    []byte
	Mail     []byte
}

// Create builds a new request with a fresh key pair, id and link key (18 §3-§5).
func Create(o Options, w Owner) (*Request, error) {
	key := crypto.GenerateRequestKey()
	form, err := encodeForm(key.Public(), o.Purpose, o.Fields)
	if err != nil {
		return nil, err
	}
	address, err := normalizeEmail(o.Email)
	if err != nil {
		return nil, err
	}
	l := Link{Key: randomBytes(KeySize), Password: o.Password != "", Email: address != ""}
	copy(l.ID[:], randomBytes(IDSize))
	t := Terms{V: Version, ID: l.ID[:], Password: l.Password, Created: o.Created, Expires: o.Expires,
		MaxSubmissions: o.MaxSubmissions}
	if err := checkTerms(t); err != nil {
		return nil, err
	}
	k, err := deriveKeys(l, o.Password)
	if err != nil {
		return nil, err
	}
	terms := must(cbor.Marshal(t))
	st := stateWire{V: Version, SK: key.Bytes(), Vault: bytes.Clone(o.Vault[:]), Terms: terms, Form: form}
	ad := must(cbor.Marshal(stateAD{Account: w.Account[:], AKEpoch: w.Epoch, Request: l.ID[:]}))
	wrapped, err := crypto.Wrap(w.AK, labelState, ad, must(cbor.Marshal(st)))
	if err != nil {
		return nil, ErrState
	}
	l.Pin = pinOf(terms, form)
	r := &Request{Link: l, Terms: terms, Blob: must(crypto.CAEADGCMSeal(k.enc, labelMeta, terms, form)),
		Verifier: Verifier(k.access), State: must(cbor.Marshal(storedWire{AKEpoch: w.Epoch, Wrapped: wrapped}))}
	if l.Email {
		r.Mail = must(mailconfirm.Seal(k.mail, mailconfirm.KindRequest, l.ID, address))
	}
	return r, nil
}

// normalizeEmail returns "" for no address and the normalised address (MC-3) otherwise.
func normalizeEmail(address string) (string, error) {
	if address == "" {
		return "", nil
	}
	return mailconfirm.NormalizeAddress(address)
}

// Submitter is the submitter side of one link (the Go twin of the page): it derives the keys once, hands out the
// access secret, opens and checks the form the server returns and seals the values to the requester's key.
type Submitter struct {
	link Link
	k    keys
	form *Form
}

// NewSubmitter derives the keys of a link. password is "" for a link without password.
func NewSubmitter(l Link, password string) (*Submitter, error) {
	k, err := deriveKeys(l, password)
	if err != nil {
		return nil, err
	}
	return &Submitter{link: l, k: k}, nil
}

// Access returns the access secret A that OpenRequestLink and SubmitRequestLink send to the server.
func (s *Submitter) Access() []byte { return bytes.Clone(s.k.access) }

// MailKey returns the address key K_mail that SendRequestLinkCode sends to the server (18 MC-5), or nil for a link
// without email.
func (s *Submitter) MailKey() []byte {
	if !s.link.Email {
		return nil
	}
	return bytes.Clone(s.k.mail)
}

// Open checks terms and sealed form served for the link (18 §4) and returns them: the terms must decode strictly
// and name the link's id and password mode, the form must open with the terms bytes exactly as received as
// associated data, terms and form must hash to the link's pin, and the form must decode strictly.
func (s *Submitter) Open(terms, blob []byte) (Terms, Form, error) {
	t, err := ParseTerms(terms)
	if err != nil {
		return Terms{}, Form{}, err
	}
	if !bytes.Equal(t.ID, s.link.ID[:]) {
		return Terms{}, Form{}, errMismatch
	}
	if t.Password != s.link.Password {
		return Terms{}, Form{}, errMismatch
	}
	if len(blob) > MaxBlob {
		return Terms{}, Form{}, ErrIntegrity
	}
	pt, err := crypto.CAEADGCMOpen(s.k.enc, labelMeta, terms, blob)
	if err != nil {
		return Terms{}, Form{}, ErrIntegrity
	}
	pin := pinOf(terms, pt)
	if subtle.ConstantTimeCompare(pin[:], s.link.Pin[:]) != 1 {
		return Terms{}, Form{}, ErrPin
	}
	f, err := decodeForm(pt)
	if err != nil {
		return Terms{}, Form{}, err
	}
	s.form = &f
	return t, f, nil
}

// Seal encodes one value per field of the opened form (normalised to NFC) and seals them to the requester's key
// (18 §6). It returns enc and ct for SubmitRequestLink; before a successful Open it is ErrPayload.
func (s *Submitter) Seal(values []string) (enc, ct []byte, err error) {
	if s.form == nil {
		return nil, nil, ErrPayload
	}
	body, err := encodePayload(values, len(s.form.Fields))
	if err != nil {
		return nil, nil, err
	}
	enc, ct, err = crypto.RequestSeal(s.form.Key, submitInfo(s.link.ID), s.link.Pin[:], body)
	return enc, must(ct, err), nil
}

// Inbox is the requester's side of one request: the opened state with the private key, the target vault and the
// pinned terms and form.
type Inbox struct {
	id    [IDSize]byte
	key   *crypto.RequestKey
	vault [IDSize]byte
	terms Terms
	form  Form
	pin   [PinSize]byte
}

// OpenState opens the stored state of request id of account (18 §5): it decodes strictly, takes AK of the stated
// epoch from akOf, unwraps with the AD {account, ak_epoch, request}, decodes the state and checks that its terms name
// the request, its form decodes and the private key belongs to the form's public key. Every failure is ErrState, with
// the failing step's error in the chain where there is one.
func OpenState(stored []byte, id, account [IDSize]byte, akOf func(epoch uint64) (crypto.Secret, bool)) (*Inbox, error) {
	if len(stored) > MaxState {
		return nil, ErrState
	}
	var sw storedWire
	if err := cbor.Unmarshal(stored, &sw); err != nil {
		return nil, cause(ErrState, err)
	}
	ak, ok := akOf(sw.AKEpoch)
	if !ok {
		return nil, ErrState
	}
	ad := must(cbor.Marshal(stateAD{Account: account[:], AKEpoch: sw.AKEpoch, Request: id[:]}))
	pt, err := crypto.Unwrap(ak, labelState, ad, sw.Wrapped)
	if err != nil {
		return nil, cause(ErrState, err)
	}
	var st stateWire
	if err := cbor.Unmarshal(pt, &st); err != nil {
		return nil, cause(ErrState, err)
	}
	return checkState(st, id)
}

func checkState(st stateWire, id [IDSize]byte) (*Inbox, error) {
	if st.V != Version {
		return nil, ErrState
	}
	if len(st.Vault) != IDSize {
		return nil, ErrState
	}
	key, err := crypto.RequestKeyFromBytes(st.SK)
	if err != nil {
		return nil, cause(ErrState, err)
	}
	t, err := ParseTerms(st.Terms)
	if err != nil {
		return nil, cause(ErrState, err)
	}
	if !bytes.Equal(t.ID, id[:]) {
		return nil, ErrState
	}
	f, err := decodeForm(st.Form)
	if err != nil {
		return nil, cause(ErrState, err)
	}
	if !bytes.Equal(f.Key, key.Public()) {
		return nil, ErrState
	}
	in := &Inbox{id: id, key: key, terms: t, form: f, pin: pinOf(st.Terms, st.Form)}
	copy(in.vault[:], st.Vault)
	return in, nil
}

// ID returns the request id.
func (in *Inbox) ID() [IDSize]byte { return in.id }

// Vault returns the target vault chosen when the request was created (RL-2).
func (in *Inbox) Vault() [IDSize]byte { return in.vault }

// Terms returns the request's terms as the requester created them.
func (in *Inbox) Terms() Terms { return in.terms }

// Form returns the request's form as the requester created it.
func (in *Inbox) Form() Form { return in.form }

// Open opens one submission (RL-11): HPKE suite 1 with the request's key, the request id in the info and the pin as
// aad, then a strict payload with one value per field. The values are unauthenticated (RL-3). Every failure is
// ErrSubmission.
func (in *Inbox) Open(enc, ct []byte) ([]string, error) {
	if len(ct) > MaxCiphertext {
		return nil, ErrSubmission
	}
	pt, err := crypto.RequestOpen(in.key, enc, submitInfo(in.id), in.pin[:], ct)
	if err != nil {
		return nil, cause(ErrSubmission, err)
	}
	return decodePayload(pt, len(in.form.Fields))
}

// randomBytes returns n bytes from crypto/rand (it never fails since Go 1.24).
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// invariantPanic is the panic value of must: a bug in this package, never bad input.
const invariantPanic = "requestlink: internal invariant violated"

// must unwraps results that can only fail on programming errors (encoding fixed types, CAEAD with a 32-byte key,
// HPKE to a key the form decoder accepted).
func must[T any](v T, err error) T {
	if err != nil {
		panic(invariantPanic)
	}
	return v
}
