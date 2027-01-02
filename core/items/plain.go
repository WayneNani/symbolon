package items

import (
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/text"
)

// RecordTag starts the tags of the clients' own records (IT-15).
const RecordTag = "symbolon:"

// Item types (spec 04 §1 Plain.type). Values outside this list are "unsupported items" (IT-9).
const (
	TypeLogin     = "login"
	TypeNote      = "note"
	TypeTOTP      = "totp"
	TypeCard      = "card"
	TypeIdentity  = "identity"
	TypeSSHKey    = "ssh-key"
	TypeAPIKey    = "api-key"
	TypeFile      = "file"
	TypeAgent     = "agent" // spec/23 §2.2
	TypeTombstone = "tombstone"
)

// Field kinds. Every kind is display data only; no field kind ever drives a network request (IT-8).
const (
	KindText          = "text"
	KindHidden        = "hidden"
	KindEmail         = "email"
	KindPhone         = "phone"
	KindDate          = "date"
	KindUsername      = "username"
	KindPassword      = "password"
	KindPIN           = "pin"
	KindCardHolder    = "card-holder"
	KindCardNumber    = "card-number"
	KindCardExpiry    = "card-expiry"
	KindCardCVV       = "card-cvv"
	KindGivenName     = "given-name"
	KindFamilyName    = "family-name"
	KindAddress       = "address"
	KindCompany       = "company"
	KindSSHPrivateKey = "ssh-private-key"
	KindSSHPublicKey  = "ssh-public-key"
	KindPassphrase    = "passphrase"
	KindAPIKey        = "api-key"
	KindAPISecret     = "api-secret"
)

// TOTP algorithms.
const (
	TOTPSHA1   = "SHA1"
	TOTPSHA256 = "SHA256"
	TOTPSHA512 = "SHA512"
)

// Schema limits (bytes for text and byte strings, elements for lists).
const (
	MaxTitle        = 1024
	MaxURL          = 2048
	MaxURLs         = 64
	MaxFields       = 256
	MaxFieldLabel   = 256
	MaxFieldValue   = 64 << 10
	MaxTags         = 64
	MaxTag          = 128
	MaxAttachments  = 64
	MaxName         = 255
	MaxTOTPSecret   = 128
	MaxTOTPPeriod   = 300
	MaxTOTPLabel    = 256
	MaxCredentialID = 1023
	MaxRPID         = 253
	MaxUserHandle   = 64
	MaxUserName     = 256
	MaxPasskeyKey   = 512
	MaxSignIn       = 32
	MaxSignInWhere  = 128
)

// Plain is the item plaintext (spec 04 §1). Optional values are absent when empty: an encoded empty text or list is
// not canonical and is rejected. Every text value must be valid UTF-8 in NFC (EN-4); writers normalise user input
// before sealing. Plain holds secrets and prints as crypto.Redacted.
type Plain struct {
	redacted    `cbor:"-"`
	Type        string          `cbor:"type"`
	Title       string          `cbor:"title,omitempty"`
	URLs        []string        `cbor:"urls,omitempty"`
	Fields      []Field         `cbor:"fields,omitempty"`
	Notes       string          `cbor:"notes,omitempty"`
	TOTP        *TOTP           `cbor:"totp,omitempty"`
	Passkey     *Passkey        `cbor:"passkey,omitempty"`
	Tags        []string        `cbor:"tags,omitempty"`
	Attachments []AttachmentRef `cbor:"attachments,omitempty"`
	// Trashed is the writer's clock in Unix seconds when the item was moved to the trash (TR-1); 0 (absent) for a
	// live item.
	Trashed uint64 `cbor:"trashed,omitempty"`
	// PwChanged is the writer's clock in Unix seconds when a password field value of a login item last changed
	// (IT-14); 0 (absent) when unknown. Informational: used only for the health check's "old" hint (spec 10 HE-26).
	PwChanged uint64    `cbor:"pw_changed,omitempty"`
	SSH       *SSHRules `cbor:"ssh,omitempty"` // agent rules of an ssh-key item (spec/09 SA-6), sshkey.go
	// Agent is the record of an agent item (spec/23 AG-2), agent.go.
	Agent *AgentRecord `cbor:"agent,omitempty"`
	// SignIn are the ways to sign in that are outside this login item (IT-16), signin.go.
	SignIn []SignIn `cbor:"signin,omitempty"`
	// Unchecked says that the author of the revision took over title and values that somebody else wrote (IT-18).
	Unchecked bool `cbor:"unchecked,omitempty"`
}

// Field is a typed item field. Its value is display data only.
type Field struct {
	redacted `cbor:"-"`
	Kind     string `cbor:"kind"`
	Label    string `cbor:"label,omitempty"`
	Value    string `cbor:"value"`
}

// TOTP is an RFC 6238 configuration. Zero values mean the defaults SHA1, 6 digits, 30 seconds.
type TOTP struct {
	redacted  `cbor:"-"`
	Secret    []byte `cbor:"secret"`
	Algorithm string `cbor:"algorithm,omitempty"`
	Digits    uint64 `cbor:"digits,omitempty"`
	Period    uint64 `cbor:"period,omitempty"`
	Issuer    string `cbor:"issuer,omitempty"`
	Account   string `cbor:"account,omitempty"`
}

// Passkey is a stored WebAuthn credential. RPID is a relying-party identifier, not a URL; it is never used for
// network requests (IT-8).
type Passkey struct {
	redacted     `cbor:"-"`
	CredentialID []byte `cbor:"credential_id"`
	RPID         string `cbor:"rp_id"`
	UserHandle   []byte `cbor:"user_handle"`
	UserName     string `cbor:"user_name,omitempty"`
	PrivateKey   []byte `cbor:"private_key"`
	Counter      uint64 `cbor:"counter,omitempty"`
	// DeviceBound marks an imported credential that was registered as not backup-eligible, which stays fixed for its
	// life (29 PA-4).
	DeviceBound bool `cbor:"device_bound,omitempty"`
}

// keySet is a bit set of the optional Plain keys.
type keySet uint16

const (
	keyTitle keySet = 1 << iota
	keyURLs
	keyFields
	keyNotes
	keyTOTP
	keyPasskey
	keyTags
	keyAttachments
	keyTrashed
	keyPwChanged
	keySSH
	keyAgent
	keySignIn
	keyUnchecked
)

// typeSpec states which optional keys and field kinds a known type allows and which keys it requires.
type typeSpec struct {
	allowed  keySet
	required keySet
	kinds    []string
}

var commonKinds = []string{KindText, KindHidden, KindEmail, KindPhone, KindDate}

const (
	stateKeys = keyTrashed | keyUnchecked
	docKeys   = keyTitle | keyFields | keyNotes | keyTags | keyAttachments | stateKeys
)

var typeSpecs = map[string]typeSpec{
	TypeLogin: {allowed: docKeys | keyURLs | keyTOTP | keyPasskey | keyPwChanged | keySignIn,
		kinds: append([]string{KindUsername, KindPassword, KindPIN}, commonKinds...)},
	TypeNote: {allowed: docKeys, kinds: commonKinds},
	TypeTOTP: {allowed: keyTitle | keyURLs | keyNotes | keyTags | keyTOTP | stateKeys, required: keyTOTP},
	TypeCard: {allowed: docKeys,
		kinds: append([]string{KindCardHolder, KindCardNumber, KindCardExpiry, KindCardCVV, KindPIN}, commonKinds...)},
	TypeIdentity: {allowed: docKeys,
		kinds: append([]string{KindGivenName, KindFamilyName, KindAddress, KindCompany, KindUsername}, commonKinds...)},
	TypeSSHKey: {allowed: docKeys | keySSH,
		kinds: append([]string{KindSSHPrivateKey, KindSSHPublicKey, KindPassphrase}, commonKinds...)},
	TypeAPIKey: {allowed: docKeys | keyURLs,
		kinds: append([]string{KindAPIKey, KindAPISecret, KindUsername}, commonKinds...)},
	TypeFile:      {allowed: keyTitle | keyNotes | keyTags | keyAttachments | stateKeys, required: keyAttachments},
	TypeAgent:     {allowed: keyTitle | keyNotes | keyTags | keyTrashed | keyAgent, required: keyTitle | keyAgent},
	TypeTombstone: {},
}

// keyNames are the names of the optional keys AllowsKey accepts.
var keyNames = map[string]keySet{"title": keyTitle, "urls": keyURLs, "fields": keyFields, "notes": keyNotes,
	"totp": keyTOTP, "passkey": keyPasskey, "tags": keyTags, "attachments": keyAttachments, "ssh": keySSH}

// AllowsKey reports whether items of a known type may carry the optional key (IT-11); importers use it to place
// values (spec/11 IE-10).
func AllowsKey(typ, key string) bool {
	return typeSpecs[typ].allowed&keyNames[key] != 0 // an unknown key or type is 0
}

// AllowsKind reports whether items of a known type may carry fields of a kind (IT-11).
func AllowsKind(typ, kind string) bool { return contains(typeSpecs[typ].kinds, kind) }

// Supported reports whether p has a known type (IT-9). Unsupported items are shown as such and never interpreted.
func (p *Plain) Supported() bool {
	_, ok := typeSpecs[p.Type]
	return ok
}

// IsTombstone reports whether p marks a deleted item (IT-7).
func (p *Plain) IsTombstone() bool { return p.Type == TypeTombstone }

// StampPassword sets PwChanged of a login to now if its password fields differ from those of old, the revision before it
// (nil for a new item); otherwise the value carried over from old stays (IT-14).
func (p *Plain) StampPassword(old *Plain, now uint64) {
	if p.Type == TypeLogin && !slices.Equal(old.passwords(), p.passwords()) {
		p.PwChanged = now
	}
}

// TakenFrom marks p, which takes over title or values of rev, as unchecked if account did not check them there (IT-18).
// Agent records and tombstones have no mark.
func (p *Plain) TakenFrom(rev *Revision, account ID) {
	if !rev.CheckedBy(account) {
		p.Unchecked = typeSpecs[p.Type].allowed&keyUnchecked != 0
	}
}

func (p *Plain) passwords() []string {
	var out []string
	if p == nil {
		return out
	}
	for _, f := range p.Fields {
		if f.Kind == KindPassword {
			out = append(out, f.Value)
		}
	}
	return out
}

// NetworkURLs returns the only values of an item that a client may use for network requests (icons, matching),
// and only after a user action or through the icon proxy (IT-8, R13, paper BW06/LP03). No other field, including
// field values that look like URLs and the passkey RP ID, is ever returned here. Unsupported items return nil.
func (p *Plain) NetworkURLs() []string {
	if !p.Supported() {
		return nil
	}
	return append([]string(nil), p.URLs...)
}

// present returns the set of optional keys that p carries.
func (p *Plain) present() keySet {
	var s keySet
	s |= flag(p.Title != "", keyTitle)
	s |= flag(len(p.URLs) > 0, keyURLs)
	s |= flag(len(p.Fields) > 0, keyFields)
	s |= flag(p.Notes != "", keyNotes)
	s |= flag(p.TOTP != nil, keyTOTP)
	s |= flag(p.Passkey != nil, keyPasskey)
	s |= flag(len(p.Tags) > 0, keyTags)
	s |= flag(len(p.Attachments) > 0, keyAttachments)
	s |= flag(p.Trashed != 0, keyTrashed)
	s |= flag(p.PwChanged != 0, keyPwChanged)
	s |= flag(p.SSH != nil, keySSH)
	s |= flag(p.Agent != nil, keyAgent)
	s |= flag(len(p.SignIn) > 0, keySignIn)
	s |= flag(p.Unchecked, keyUnchecked)
	return s
}

// flag returns k if b, else 0.
func flag(b bool, k keySet) keySet {
	if b {
		return k
	}
	return 0
}

// textOK reports whether s is valid UTF-8 in NFC (EN-4) of at most max bytes.
func textOK(s string, max int) bool {
	if len(s) > max {
		return false
	}
	return text.CheckNFC(s) == nil
}

// nonEmptyText reports whether s is non-empty, valid UTF-8 in NFC of at most max bytes.
func nonEmptyText(s string, max int) bool {
	if s == "" {
		return false
	}
	return textOK(s, max)
}

// bytesOK reports whether 1 ≤ len(b) ≤ max.
func bytesOK(b []byte, max int) bool {
	if len(b) == 0 {
		return false
	}
	return len(b) <= max
}

// textsOK reports whether list has at most maxN elements, each non-empty text of at most max bytes.
func textsOK(list []string, maxN, max int) bool {
	if len(list) > maxN {
		return false
	}
	for _, s := range list {
		if !nonEmptyText(s, max) {
			return false
		}
	}
	return true
}

// contains reports whether list contains s.
func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Valid checks p against the item schema, as Seal does. Unsupported types are only checked for the generic limits.
func (p *Plain) Valid() bool {
	if !textOK(p.Type, MaxName) {
		return false
	}
	if !p.genericOK() {
		return false
	}
	spec, known := typeSpecs[p.Type]
	if !known {
		return true
	}
	have := p.present()
	if have&^spec.allowed != 0 {
		return false
	}
	if have&spec.required != spec.required {
		return false
	}
	for _, f := range p.Fields {
		if !contains(spec.kinds, f.Kind) {
			return false
		}
	}
	return true
}

// genericOK checks the limits that apply to every key regardless of the type.
func (p *Plain) genericOK() bool {
	if p.Type == "" {
		return false
	}
	if !textOK(p.Title, MaxTitle) {
		return false
	}
	if !textsOK(p.URLs, MaxURLs, MaxURL) {
		return false
	}
	if !fieldsOK(p.Fields) {
		return false
	}
	if !textOK(p.Notes, MaxPlain) {
		return false
	}
	if !p.TOTP.ok() {
		return false
	}
	if !p.Passkey.ok() {
		return false
	}
	if !textsOK(p.Tags, MaxTags, MaxTag) {
		return false
	}
	if !p.SSH.ok() {
		return false
	}
	if !p.Agent.ok() {
		return false
	}
	if !signInOK(p.SignIn) {
		return false
	}
	return attachmentsOK(p.Attachments)
}

// fieldsOK checks the field list limits.
func fieldsOK(fields []Field) bool {
	if len(fields) > MaxFields {
		return false
	}
	for _, f := range fields {
		if !nonEmptyText(f.Kind, MaxName) {
			return false
		}
		if !textOK(f.Label, MaxFieldLabel) {
			return false
		}
		if !textOK(f.Value, MaxFieldValue) {
			return false
		}
	}
	return true
}

// attachmentsOK checks the attachment list.
func attachmentsOK(list []AttachmentRef) bool {
	if len(list) > MaxAttachments {
		return false
	}
	seen := make(map[ID]bool, len(list))
	for i := range list {
		if !list[i].ok() {
			return false
		}
		if seen[list[i].ID] {
			return false
		}
		seen[list[i].ID] = true
	}
	return true
}

// ok checks a TOTP configuration; nil is valid (absent).
func (t *TOTP) ok() bool {
	if t == nil {
		return true
	}
	if !bytesOK(t.Secret, MaxTOTPSecret) {
		return false
	}
	if !totpAlgorithm(t.Algorithm) {
		return false
	}
	if !totpDigits(t.Digits) {
		return false
	}
	if t.Period > MaxTOTPPeriod {
		return false
	}
	if !textOK(t.Issuer, MaxTOTPLabel) {
		return false
	}
	return textOK(t.Account, MaxTOTPLabel)
}

// totpAlgorithm reports whether a is an allowed TOTP algorithm or empty (SHA1).
func totpAlgorithm(a string) bool {
	switch a {
	case "", TOTPSHA1, TOTPSHA256, TOTPSHA512:
		return true
	}
	return false
}

// totpDigits reports whether d is 6, 7, 8 or 0 (default 6).
func totpDigits(d uint64) bool {
	switch d {
	case 0, 6, 7, 8:
		return true
	}
	return false
}

// ok checks a passkey; nil is valid (absent).
func (k *Passkey) ok() bool {
	if k == nil {
		return true
	}
	if !bytesOK(k.CredentialID, MaxCredentialID) {
		return false
	}
	if !nonEmptyText(k.RPID, MaxRPID) {
		return false
	}
	if !bytesOK(k.UserHandle, MaxUserHandle) {
		return false
	}
	if !textOK(k.UserName, MaxUserName) {
		return false
	}
	return bytesOK(k.PrivateKey, MaxPasskeyKey)
}

// encode validates p and returns its canonical CBOR encoding (writer side).
func (p *Plain) encode() ([]byte, error) {
	if !p.Valid() {
		return nil, ErrInvalid
	}
	return must(cbor.Marshal(p)), nil
}

// ParsePlain decodes an item plaintext strictly and checks it against the item schema. Anything that is not a
// canonical Plain within the schema is ErrUnknownFormat. A plaintext of an unknown type that passes the generic
// limits is returned with Supported() == false (IT-9).
func ParsePlain(b []byte) (*Plain, error) {
	if len(b) > MaxPlain {
		return nil, ErrUnknownFormat
	}
	var p Plain
	if err := cbor.Unmarshal(b, &p); err != nil {
		return nil, ErrUnknownFormat
	}
	if !p.Valid() {
		return nil, ErrUnknownFormat
	}
	if !p.Supported() {
		return &Plain{Type: p.Type}, nil
	}
	return &p, nil
}
