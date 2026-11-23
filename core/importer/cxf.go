package importer

import (
	"encoding/json"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// FIDO Credential Exchange Format 1.0 (IE-18, IE-20): the JSON document, without the transfer protocol (CXP).

type cxfVersion struct {
	Major uint64 `json:"major"`
	Minor uint64 `json:"minor"`
}

type cxfCollection struct {
	ID             string          `json:"id"`
	Title          string          `json:"title"`
	Items          []cxfLinkedItem `json:"items"`
	SubCollections []cxfCollection `json:"subCollections,omitempty"`
}

type cxfLinkedItem struct {
	Item string `json:"item"`
}

type cxfItem struct {
	ID          string          `json:"id"`
	Title       string          `json:"title"`
	Subtitle    string          `json:"subtitle,omitempty"`
	Scope       *cxfScope       `json:"scope,omitempty"`
	Credentials []cxfCredential `json:"credentials"`
	Tags        []string        `json:"tags,omitempty"`
}

type cxfScope struct {
	URLs        []string `json:"urls"`
	AndroidApps []any    `json:"androidApps"`
}

// cxfField is an EditableField.
type cxfField struct {
	FieldType string `json:"fieldType"`
	Value     string `json:"value"`
	Label     string `json:"label,omitempty"`
}

// cxfCredential is the union of the credential types read and written here.
type cxfCredential struct {
	Type string `json:"type"`
	// basic-auth
	Username *cxfField `json:"username,omitempty"`
	Password *cxfField `json:"password,omitempty"`
	// passkey (username is a plain string there, see cxfPasskey)
	CredentialID    string `json:"credentialId,omitempty"`
	RPID            string `json:"rpId,omitempty"`
	UserDisplayName string `json:"userDisplayName,omitempty"`
	UserHandle      string `json:"userHandle,omitempty"`
	Key             any    `json:"key,omitempty"` // passkey: b64url text; api-key: EditableField
	// totp
	Secret    string `json:"secret,omitempty"`
	Period    uint64 `json:"period,omitempty"`
	Digits    uint64 `json:"digits,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	// note
	Content *cxfField `json:"content,omitempty"`
	// credit-card
	Number             *cxfField `json:"number,omitempty"`
	FullName           *cxfField `json:"fullName,omitempty"`
	CardType           *cxfField `json:"cardType,omitempty"`
	VerificationNumber *cxfField `json:"verificationNumber,omitempty"`
	PIN                *cxfField `json:"pin,omitempty"`
	ExpiryDate         *cxfField `json:"expiryDate,omitempty"`
	// ssh-key
	KeyType    string `json:"keyType,omitempty"`
	PrivateKey string `json:"privateKey,omitempty"`
	KeyComment string `json:"keyComment,omitempty"`
	// api-key
	URL *cxfField `json:"url,omitempty"`
	// wifi
	SSID       *cxfField `json:"ssid,omitempty"`
	Passphrase *cxfField `json:"passphrase,omitempty"`
	// custom-fields
	Label  string     `json:"label,omitempty"`
	Fields []cxfField `json:"fields,omitempty"`
	// generated-password: password is a plain string there (decoded separately)
}

// cxfPasskey and cxfGenerated hold the fields whose JSON type differs between credential types.
type cxfPasskey struct {
	Username string `json:"username"`
	Key      string `json:"key"`
}

type cxfGenerated struct {
	Password string `json:"password"`
}

func parseCXF(data []byte, _ *Options, r *Result) error {
	if !nestingOK(data) {
		return ErrTooLarge
	}
	var h struct {
		Version  cxfVersion        `json:"version"`
		Accounts []json.RawMessage `json:"accounts"`
	}
	if err := json.Unmarshal(data, &h); err != nil {
		return ErrFormat
	}
	if h.Version.Major != 1 {
		return ErrUnsupported
	}
	for _, raw := range h.Accounts {
		if err := cxfAccountOf(r, raw); err != nil {
			return err
		}
	}
	return nil
}

// cxfRawAccount reads credentials as raw JSON, because some keys change their type with the credential type.
type cxfRawAccount struct {
	Collections []cxfCollection `json:"collections"`
	Items       []struct {
		cxfItem
		Credentials []json.RawMessage `json:"credentials"`
	} `json:"items"`
}

func cxfAccountOf(r *Result, raw json.RawMessage) error {
	var a cxfRawAccount
	if err := json.Unmarshal(raw, &a); err != nil {
		return ErrFormat
	}
	tags := map[string][]string{}
	cxfTags(tags, a.Collections, "")
	for _, it := range a.Items {
		cxfItemOf(r, &it.cxfItem, it.Credentials, tags[it.ID])
	}
	return nil
}

// cxfTags maps item ids to the paths of the collections that link them.
func cxfTags(tags map[string][]string, cs []cxfCollection, prefix string) {
	for _, c := range cs {
		path := prefix + c.Title
		for _, l := range c.Items {
			tags[l.Item] = append(tags[l.Item], path)
		}
		cxfTags(tags, c.SubCollections, path+"/")
	}
}

// cxfItemType picks the item type from the credentials: a login when there is a basic-auth or passkey credential,
// else the type of the first credential that has one.
func cxfItemType(creds []cxfCredential) string {
	types := map[string]string{"basic-auth": items.TypeLogin, "passkey": items.TypeLogin,
		"credit-card": items.TypeCard, "ssh-key": items.TypeSSHKey, "api-key": items.TypeAPIKey,
		"address": items.TypeIdentity, "person-name": items.TypeIdentity, "identity-document": items.TypeIdentity,
		"passport": items.TypeIdentity, "drivers-license": items.TypeIdentity, "totp": items.TypeTOTP}
	best := items.TypeNote
	for _, c := range creds {
		t, ok := types[c.Type]
		if !ok {
			continue
		}
		if t == items.TypeLogin {
			return t
		}
		if best == items.TypeNote {
			best = t
		}
	}
	return best
}

func cxfItemOf(r *Result, it *cxfItem, raw []json.RawMessage, tags []string) {
	creds := make([]cxfCredential, 0, len(raw))
	for _, c := range raw {
		var cr cxfCredential
		_ = json.Unmarshal(c, &cr) // a credential whose keys have other types than expected keeps what decoded
		creds = append(creds, cr)
	}
	b := newBuilder(cxfItemType(creds))
	b.title(it.Title)
	if it.Scope != nil {
		for _, u := range it.Scope.URLs {
			b.url(u)
		}
	}
	for _, t := range it.Tags {
		b.tag(t)
	}
	for _, t := range tags {
		b.tag(t)
	}
	for i := range creds {
		cxfCredentialOf(r, b, &creds[i], raw[i])
	}
	b.finish(r)
}

// cxfCredentialOf adds one credential to the item.
func cxfCredentialOf(r *Result, b *builder, c *cxfCredential, raw json.RawMessage) {
	switch c.Type {
	case "basic-auth":
		cxfFieldOf(b, items.KindUsername, c.Username)
		cxfFieldOf(b, items.KindPassword, c.Password)
	case "passkey":
		cxfPasskeyOf(r, b, c, raw)
	case "totp":
		cxfTOTPOf(r, b, c)
	case "note":
		if c.Content != nil {
			b.note(c.Content.Value)
		}
	case "credit-card":
		cxfFieldOf(b, items.KindCardNumber, c.Number)
		cxfFieldOf(b, items.KindCardHolder, c.FullName)
		cxfFieldOf(b, items.KindCardCVV, c.VerificationNumber)
		cxfFieldOf(b, items.KindPIN, c.PIN)
		cxfFieldOf(b, items.KindCardExpiry, c.ExpiryDate)
		cxfFieldOf(b, items.KindText, c.CardType)
	case "ssh-key":
		cxfSSHKeyOf(r, b, c)
	case "api-key":
		cxfAPIKeyOf(b, c, raw)
	case "wifi":
		cxfFieldOf(b, items.KindText, c.SSID)
		cxfFieldOf(b, items.KindHidden, c.Passphrase)
	case "generated-password":
		var g cxfGenerated
		_ = json.Unmarshal(raw, &g)
		b.field(items.KindHidden, "Generated password", g.Password)
	case "file":
		r.partial(b.p.Title, SkipFile)
	case "item-reference":
		r.partial(b.p.Title, SkipReference)
	default:
		cxfGenericOf(r, b, c, raw)
	}
}

// cxfGenericOf maps credentials that are lists of editable fields: custom-fields, address, person-name and the
// identity documents. Anything else is reported.
func cxfGenericOf(r *Result, b *builder, c *cxfCredential, raw json.RawMessage) {
	switch c.Type {
	case "custom-fields":
		for _, f := range c.Fields {
			cxfFieldOf(b, cxfKind(f.FieldType), &f)
		}
		return
	case "address", "person-name", "identity-document", "passport", "drivers-license":
		var m map[string]json.RawMessage
		_ = json.Unmarshal(raw, &m)
		for _, k := range sortedKeys(m) {
			var f cxfField
			if json.Unmarshal(m[k], &f) != nil {
				continue
			}
			f.Label = labelOr(f.Label, k)
			cxfFieldOf(b, cxfKind(f.FieldType), &f)
		}
		return
	}
	r.partial(b.p.Title, SkipCredential)
}

// cxfKind maps an EditableField type to a field kind.
func cxfKind(t string) string {
	switch t {
	case "concealed-string":
		return items.KindHidden
	case "email":
		return items.KindEmail
	case "date":
		return items.KindDate
	}
	return items.KindText
}

// cxfFieldOf adds an editable field (nil: absent) as a field of the kind, keeping its label.
func cxfFieldOf(b *builder, kind string, f *cxfField) {
	if f == nil {
		return
	}
	b.field(kind, f.Label, f.Value)
}

func cxfPasskeyOf(r *Result, b *builder, c *cxfCredential, raw json.RawMessage) {
	var pk cxfPasskey
	_ = json.Unmarshal(raw, &pk)
	setPasskey(r, b, &items.Passkey{CredentialID: decodeB64(c.CredentialID), RPID: c.RPID,
		UserHandle: decodeB64(c.UserHandle), UserName: clean(pk.Username), PrivateKey: decodeB64(pk.Key)})
}

// cxfTOTPOf sets the TOTP of a login or totp item; an unknown algorithm is ignored, as the format requires.
func cxfTOTPOf(r *Result, b *builder, c *cxfCredential) {
	t := totpSecret(c.Secret)
	if t == nil {
		r.partial(b.p.Title, SkipTOTP)
		return
	}
	if !t.setAlgorithm(c.Algorithm) {
		return
	}
	period := ""
	if c.Period != 0 {
		period = jsonNumber(c.Period)
	}
	digits := ""
	if c.Digits != 0 {
		digits = jsonNumber(c.Digits)
	}
	if !t.setPeriod(period) {
		r.partial(b.p.Title, SkipTOTP)
		return
	}
	if !t.setDigits(digits) {
		r.partial(b.p.Title, SkipTOTP)
		return
	}
	t.Issuer = clean(c.Issuer)
	if !t.labelsOK() {
		r.partial(b.p.Title, SkipTOTP)
		return
	}
	b.totp(&t.TOTP, "TOTP", c.Secret)
}

func jsonNumber(n uint64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// cxfSSHKeyOf converts a PKCS#8 key to the OpenSSH format (IE-14); a key that does not parse skips the key.
func cxfSSHKeyOf(r *Result, b *builder, c *cxfCredential) {
	k, err := crypto.ParseSSHPKCS8(decodeB64(c.PrivateKey))
	if err != nil {
		r.partial(b.p.Title, SkipSSHKey)
		return
	}
	b.field(items.KindSSHPrivateKey, "", k.MarshalOpenSSH(clean(c.KeyComment), nil))
	b.field(items.KindSSHPublicKey, "", k.AuthorizedKey(clean(c.KeyComment)))
}

func cxfAPIKeyOf(b *builder, c *cxfCredential, raw json.RawMessage) {
	var k struct {
		Key      *cxfField `json:"key"`
		Username *cxfField `json:"username"`
	}
	_ = json.Unmarshal(raw, &k)
	cxfFieldOf(b, items.KindAPIKey, k.Key)
	cxfFieldOf(b, items.KindUsername, k.Username)
	if c.URL != nil {
		b.url(c.URL.Value)
	}
}

// sortedKeys returns the keys of m in order (values that are no editable field, such as "type", "id" and
// "extensions", are skipped by the caller).
func sortedKeys(m map[string]json.RawMessage) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
