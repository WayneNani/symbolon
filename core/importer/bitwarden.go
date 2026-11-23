package importer

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Bitwarden JSON exports (IE-15): unencrypted ("encrypted": false) and password-protected
// ("passwordProtected": true). Exports encrypted with the account key cannot be opened outside Bitwarden.

type bwFile struct {
	Encrypted         bool      `json:"encrypted"`
	PasswordProtected bool      `json:"passwordProtected"`
	Salt              string    `json:"salt"`
	KDFType           int       `json:"kdfType"`
	KDFIterations     uint64    `json:"kdfIterations"`
	KDFMemory         uint64    `json:"kdfMemory"`
	KDFParallelism    uint64    `json:"kdfParallelism"`
	Validation        string    `json:"encKeyValidation_DO_NOT_EDIT"`
	Data              string    `json:"data"`
	Folders           []bwNamed `json:"folders"`
	Collections       []bwNamed `json:"collections"`
	Items             []bwItem  `json:"items"`
}

type bwNamed struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type bwItem struct {
	Type          int         `json:"type"`
	Name          string      `json:"name"`
	Notes         string      `json:"notes"`
	FolderID      string      `json:"folderId"`
	CollectionIDs []string    `json:"collectionIds"`
	DeletedDate   string      `json:"deletedDate"`
	Fields        []bwField   `json:"fields"`
	Login         *bwLogin    `json:"login"`
	Card          *bwCard     `json:"card"`
	Identity      *bwIdentity `json:"identity"`
	SSHKey        *bwSSHKey   `json:"sshKey"`
}

type bwField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

type bwLogin struct {
	Username string      `json:"username"`
	Password string      `json:"password"`
	TOTP     string      `json:"totp"`
	URIs     []bwURI     `json:"uris"`
	FIDO2    []bwPasskey `json:"fido2Credentials"`
}

type bwURI struct {
	URI string `json:"uri"`
}

type bwPasskey struct {
	CredentialID string `json:"credentialId"`
	KeyValue     string `json:"keyValue"`
	RPID         string `json:"rpId"`
	UserHandle   string `json:"userHandle"`
	UserName     string `json:"userName"`
	Counter      string `json:"counter"`
}

type bwCard struct {
	CardholderName string `json:"cardholderName"`
	Brand          string `json:"brand"`
	Number         string `json:"number"`
	ExpMonth       string `json:"expMonth"`
	ExpYear        string `json:"expYear"`
	Code           string `json:"code"`
}

type bwIdentity struct {
	Title          string `json:"title"`
	FirstName      string `json:"firstName"`
	MiddleName     string `json:"middleName"`
	LastName       string `json:"lastName"`
	Address1       string `json:"address1"`
	Address2       string `json:"address2"`
	Address3       string `json:"address3"`
	City           string `json:"city"`
	State          string `json:"state"`
	PostalCode     string `json:"postalCode"`
	Country        string `json:"country"`
	Company        string `json:"company"`
	Email          string `json:"email"`
	Phone          string `json:"phone"`
	SSN            string `json:"ssn"`
	Username       string `json:"username"`
	PassportNumber string `json:"passportNumber"`
	LicenseNumber  string `json:"licenseNumber"`
}

type bwSSHKey struct {
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"`
}

// Bitwarden item types.
const (
	bwLoginType    = 1
	bwNoteType     = 2
	bwCardType     = 3
	bwIdentityType = 4
	bwSSHKeyType   = 5
	bwHidden       = 1 // field type
	bwKDFPBKDF2    = 0
	bwKDFArgon2id  = 1
)

func parseBitwarden(data []byte, o *Options, r *Result) error {
	f, err := decodeBitwarden(data)
	if err != nil {
		return err
	}
	if f.Encrypted {
		plain, err := openBitwarden(f, o)
		if err != nil {
			return err
		}
		if f, err = decodeBitwarden(plain); err != nil {
			return err
		}
		if f.Encrypted {
			return ErrFormat
		}
	}
	tags := map[string]string{}
	for _, n := range append(f.Folders, f.Collections...) {
		tags[n.ID] = n.Name
	}
	for i := range f.Items {
		bwItemOf(r, &f.Items[i], tags)
	}
	return nil
}

func decodeBitwarden(data []byte) (*bwFile, error) {
	if !nestingOK(data) {
		return nil, ErrTooLarge
	}
	var f bwFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, ErrFormat
	}
	return &f, nil
}

// openBitwarden decrypts the data of a password-protected export (IE-15).
func openBitwarden(f *bwFile, o *Options) ([]byte, error) {
	if !f.PasswordProtected {
		return nil, ErrRestricted
	}
	if !o.UsePassword {
		return nil, ErrNeedPassword
	}
	key, err := bitwardenKey(f, o)
	if err != nil {
		return nil, err
	}
	enc, _ := crypto.HKDFExpand(key, []byte("enc"), crypto.KeySize) // a 32-byte key and length never fail
	mac, _ := crypto.HKDFExpand(key, []byte("mac"), crypto.KeySize)
	if _, err := openEncString(f.Validation, enc, mac); err != nil {
		return nil, err
	}
	return openEncString(f.Data, enc, mac)
}

// bitwardenKey derives the file key: PBKDF2-SHA-256 over the salt as text, or Argon2id over SHA-256 of the salt
// (memory in MiB). The cost is checked against the confirmed limits first (IE-7).
func bitwardenKey(f *bwFile, o *Options) (crypto.Secret, error) {
	switch f.KDFType {
	case bwKDFPBKDF2:
		if f.KDFIterations > crypto.MaxPBKDF2Iterations {
			return nil, ErrKDFLimit
		}
		if f.KDFIterations > o.KDF.PBKDF2 {
			return nil, &NeedKDF{Cost: KDF{Kind: kdfPBKDF2, Iterations: f.KDFIterations}}
		}
		k, err := crypto.PBKDF2SHA256(o.Password, []byte(f.Salt), int(f.KDFIterations), crypto.KeySize) //nolint:gosec // G115: bounded above
		return k, kdfError(err)
	case bwKDFArgon2id:
		if f.KDFMemory > crypto.MaxArgon2Memory>>10 {
			return nil, ErrKDFLimit
		}
		salt := crypto.Hash([]byte(f.Salt))
		return argon2Key(crypto.Argon2id, salt[:], f.KDFMemory<<10, f.KDFIterations, f.KDFParallelism, o, o.Password)
	}
	return nil, ErrUnsupported
}

// kdfError maps a key derivation error: a hard limit is ErrKDFLimit, invalid parameters ErrFormat.
func kdfError(err error) error {
	switch err {
	case nil:
		return nil
	case crypto.ErrKDFLimit:
		return ErrKDFLimit
	}
	return ErrFormat
}

var argonNames = map[crypto.Argon2Variant]string{crypto.Argon2d: "argon2d", crypto.Argon2i: "argon2i",
	crypto.Argon2id: "argon2id"}

// argon2Key derives 32 bytes with Argon2 after checking the cost against the hard limits and then the confirmed
// limits (memory in KiB).
func argon2Key(v crypto.Argon2Variant, salt []byte, memory, iterations, parallelism uint64, o *Options,
	password []byte,
) (crypto.Secret, error) {
	p, err := argonParams(v, salt, memory, iterations, parallelism)
	if err != nil {
		return nil, err
	}
	if err := argonAllowed(p, o); err != nil {
		return nil, err
	}
	k, err := crypto.Argon2(*p, password, crypto.KeySize)
	return k, kdfError(err)
}

// argonParams converts and checks Argon2 parameters against the hard limits (IE-7).
func argonParams(v crypto.Argon2Variant, salt []byte, memory, iterations, parallelism uint64) (*crypto.Argon2Params, error) {
	if memory > crypto.MaxArgon2Memory {
		return nil, ErrKDFLimit
	}
	if iterations > crypto.MaxArgon2Iterations {
		return nil, ErrKDFLimit
	}
	if parallelism > crypto.MaxArgon2Parallelism {
		return nil, ErrKDFLimit
	}
	p := &crypto.Argon2Params{Variant: v, Memory: uint32(memory), Iterations: uint32(iterations), //nolint:gosec // G115: bounded above
		Parallelism: uint32(parallelism), Salt: salt} //nolint:gosec // G115: bounded above
	return p, nil // the other rules of RFC 9106 are checked by crypto.Argon2
}

// argonAllowed returns NeedKDF if the cost exceeds the confirmed limits.
func argonAllowed(p *crypto.Argon2Params, o *Options) error {
	cost := KDF{Kind: argonNames[p.Variant], Memory: uint64(p.Memory), Iterations: uint64(p.Iterations),
		Parallelism: uint64(p.Parallelism)}
	if cost.Memory > o.KDF.ArgonMemory {
		return &NeedKDF{Cost: cost}
	}
	if cost.Iterations > o.KDF.ArgonIterations {
		return &NeedKDF{Cost: cost}
	}
	if cost.Parallelism > o.KDF.ArgonParallelism {
		return &NeedKDF{Cost: cost}
	}
	return nil
}

// openEncString opens an EncString of type 2 ("2.iv|ct|mac", base64): the MAC is checked first; a mismatch means a
// wrong password (ErrPassword).
func openEncString(s string, enc, mac crypto.Secret) ([]byte, error) {
	body, ok := strings.CutPrefix(s, "2.")
	if !ok {
		return nil, ErrUnsupported
	}
	parts := strings.Split(body, "|")
	if len(parts) != 3 {
		return nil, ErrFormat
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			return nil, ErrFormat
		}
		raw[i] = b
	}
	pt, err := crypto.EncThenMACOpen(enc, mac, raw[0], raw[1], raw[2])
	switch err {
	case nil:
		return pt, nil
	case crypto.ErrAuth:
		return nil, ErrPassword
	}
	return nil, ErrFormat
}

// bwItemOf maps one item (IE-15).
func bwItemOf(r *Result, it *bwItem, tags map[string]string) {
	if it.DeletedDate != "" {
		r.skip(clean(it.Name), SkipTrash)
		return
	}
	types := map[int]string{bwLoginType: items.TypeLogin, bwNoteType: items.TypeNote, bwCardType: items.TypeCard,
		bwIdentityType: items.TypeIdentity, bwSSHKeyType: items.TypeSSHKey}
	typ, ok := types[it.Type]
	if !ok {
		r.skip(clean(it.Name), SkipType)
		return
	}
	b := newBuilder(typ)
	b.title(it.Name)
	b.note(it.Notes)
	b.tag(tags[it.FolderID])
	for _, c := range it.CollectionIDs {
		b.tag(tags[c])
	}
	bwLoginOf(r, b, it.Login)
	bwCardOf(b, it.Card)
	bwIdentityOf(b, it.Identity)
	bwSSHKeyOf(b, it.SSHKey)
	for _, f := range it.Fields {
		kind := items.KindText
		if f.Type == bwHidden {
			kind = items.KindHidden
		}
		b.field(kind, f.Name, f.Value)
	}
	b.finish(r)
}

func bwLoginOf(r *Result, b *builder, l *bwLogin) {
	if l == nil {
		return
	}
	b.field(items.KindUsername, "", l.Username)
	b.field(items.KindPassword, "", l.Password)
	for _, u := range l.URIs {
		b.url(u.URI)
	}
	b.otp(r, "", l.TOTP)
	for i := range l.FIDO2 {
		bwPasskeyOf(r, b, &l.FIDO2[i])
	}
}

// bwPasskeyOf imports a passkey with its key (IE-13). Bitwarden stores the credential id as a UUID or as
// "b64.<base64url>", the key as base64url PKCS#8 and the user handle as base64url.
func bwPasskeyOf(r *Result, b *builder, k *bwPasskey) {
	id := bwCredentialID(k.CredentialID)
	key := decodeB64(k.KeyValue)
	handle := decodeB64(k.UserHandle)
	counter, _ := strconv.ParseUint(k.Counter, 10, 32)
	setPasskey(r, b, &items.Passkey{CredentialID: id, RPID: k.RPID, UserHandle: handle, UserName: clean(k.UserName),
		PrivateKey: key, Counter: counter})
}

// bwCredentialID decodes a Bitwarden credential id: "b64.<base64url>" or a UUID (its 16 bytes).
func bwCredentialID(s string) []byte {
	if rest, ok := strings.CutPrefix(s, "b64."); ok {
		return decodeB64(rest)
	}
	return decodeUUID(s)
}

// setPasskey sets the passkey of a login if it has a key, credential id, user handle and RP id (IE-13).
func setPasskey(r *Result, b *builder, k *items.Passkey) {
	switch {
	case len(k.PrivateKey) == 0:
		r.partial(b.p.Title, SkipPasskeyNoKey)
		return
	case len(k.CredentialID) == 0, len(k.UserHandle) == 0, k.RPID == "":
		r.partial(b.p.Title, SkipPasskey)
		return
	case b.p.Passkey != nil, b.p.Type != items.TypeLogin:
		r.partial(b.p.Title, SkipPasskey) // one passkey per login item
		return
	}
	if crypto.CheckPasskeyKey(k.PrivateKey) != nil {
		r.partial(b.p.Title, SkipPasskey)
		return
	}
	b.p.Passkey = k
}

func bwCardOf(b *builder, c *bwCard) {
	if c == nil {
		return
	}
	b.field(items.KindCardHolder, "", c.CardholderName)
	b.field(items.KindCardNumber, "", c.Number)
	b.field(items.KindCardExpiry, "", expiry(c.ExpMonth, c.ExpYear))
	b.field(items.KindCardCVV, "", c.Code)
	b.field(items.KindText, "Brand", c.Brand)
}

// expiry formats a card expiry as MM/YYYY (or what is there).
func expiry(month, year string) string {
	month, year = strings.TrimSpace(month), strings.TrimSpace(year)
	if len(month) == 1 {
		month = "0" + month
	}
	if month == "" {
		return year
	}
	if year == "" {
		return month
	}
	return month + "/" + year
}

func bwIdentityOf(b *builder, id *bwIdentity) {
	if id == nil {
		return
	}
	b.field(items.KindText, "Title", id.Title)
	b.field(items.KindGivenName, "", strings.TrimSpace(id.FirstName+" "+id.MiddleName))
	b.field(items.KindFamilyName, "", id.LastName)
	b.field(items.KindCompany, "", id.Company)
	b.field(items.KindUsername, "", id.Username)
	b.field(items.KindEmail, "", id.Email)
	b.field(items.KindPhone, "", id.Phone)
	b.field(items.KindAddress, "", joinLines(id.Address1, id.Address2, id.Address3,
		strings.TrimSpace(id.PostalCode+" "+id.City), id.State, id.Country))
	b.field(items.KindHidden, "SSN", id.SSN)
	b.field(items.KindText, "Passport number", id.PassportNumber)
	b.field(items.KindText, "Licence number", id.LicenseNumber)
}

// joinLines joins the non-empty values with newlines.
func joinLines(parts ...string) string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return strings.Join(out, "\n")
}

func bwSSHKeyOf(b *builder, k *bwSSHKey) {
	if k == nil {
		return
	}
	b.field(items.KindSSHPrivateKey, "", trimKey(k.PrivateKey))
	b.field(items.KindSSHPublicKey, "", k.PublicKey)
}

// decodeB64 decodes base64 or base64url with or without padding (nil if it is neither).
func decodeB64(s string) []byte {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// decodeUUID decodes a UUID in its text form (nil if it is not one).
func decodeUUID(s string) []byte {
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 {
		return nil
	}
	b := make([]byte, 16)
	for i := range b {
		v, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil
		}
		b[i] = byte(v)
	}
	return b
}
