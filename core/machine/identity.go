package machine

import (
	"encoding/base64"
	"strings"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
)

// formatVersion is the format version of every stored or exchanged structure of this package.
const formatVersion = 1

// Size limits, checked before decoding.
const (
	// MaxLocal bounds the identity file.
	MaxLocal = 4 << 10
	// MaxRequest bounds a decoded machine request (a bundle is about 3.3 KiB).
	MaxRequest = 8 << 10
	// MaxGrant bounds a decoded grant (the TK envelope is at most 320 KiB, memserver.MaxEnvelope).
	MaxGrant = 330 << 10
	// MaxName is the longest machine or vault name in bytes.
	MaxName = 64
	// MinPlatformSecret is the shortest platform secret (02 §7: at least 32 bytes).
	MinPlatformSecret = 32
)

// Prefixes of the lines a machine and an admin exchange out of band (phase 1 has no server RPC for them).
const (
	RequestPrefix = "symbolon-machine:"
	GrantPrefix   = "symbolon-grant:"
)

// Store file names (sync.Store: lowercase letters, digits and hyphens).
const (
	fileLocal = "machine-identity"
	fileState = "machine-state"
)

// labelKEK is the HKDF info label of the device and machine KEK (02 §7).
const labelKEK = "device-kek"

// labelSeed is the wrap label of the machine seed under KEK_machine (MK-1); the AD is {machine: id}.
const labelSeed = "authority"

// Identity is a machine's own identity (MK-1): its id and authority keys. It is never printed.
type Identity struct {
	id   logs.ID
	keys *crypto.AuthorityKeys
}

// ID returns the machine id.
func (i *Identity) ID() logs.ID { return i.id }

// Keys returns the machine's private keys.
func (i *Identity) Keys() *crypto.AuthorityKeys { return i.keys }

// Fingerprint returns the machine fingerprint (01 §11, MK-2): 28 Crockford Base32 symbols in 7 groups of 4.
func (i *Identity) Fingerprint() string { return crypto.Fingerprint(i.keys.Kid()) }

// String returns a redacted marker; an identity holds private keys.
func (i *Identity) String() string { return crypto.Redacted }

// local is the identity file: the machine id, the wrapped seed and the wrapped state key (07 §2.2). It holds no
// clear secret.
type local struct {
	V        uint64  `cbor:"v"`
	Machine  logs.ID `cbor:"machine"`
	Seed     []byte  `cbor:"seed"`
	StateKey []byte  `cbor:"state_key"`
}

type seedAD struct {
	Machine logs.ID `cbor:"machine"`
}

// DeriveKEK returns KEK_machine = HKDF(platform_secret, salt = machine id, info = LABEL("device-kek"), 32) (02 §7).
func DeriveKEK(platform crypto.Secret, machine logs.ID) (crypto.Secret, error) {
	if len(platform) < MinPlatformSecret {
		return nil, ErrInvalid
	}
	return crypto.HKDF(platform, machine[:], crypto.Label(labelKEK), crypto.KeySize)
}

// newIdentity creates a machine id and keys (MK-1) and the identity file content with seed and state key wrapped
// under KEK_machine.
func newIdentity(platform crypto.Secret) (*Identity, crypto.Secret, *local, error) {
	id := logs.NewID()
	kek, err := DeriveKEK(platform, id)
	if err != nil {
		return nil, nil, nil, err
	}
	keys := crypto.GenerateAuthorityKeys()
	seed := keys.Seed()
	defer seed.Wipe()
	ws := must(crypto.Wrap(kek, labelSeed, must(cbor.Marshal(seedAD{Machine: id})), seed))
	sk, wk := must2(sync.NewStateKey(kek, id))
	return &Identity{id: id, keys: keys}, sk, &local{V: formatVersion, Machine: id, Seed: ws, StateKey: wk}, nil
}

// openIdentity decodes the identity file and unwraps the seed and the state key.
func openIdentity(platform crypto.Secret, b []byte) (*Identity, crypto.Secret, error) {
	l, err := decodeLocal(b)
	if err != nil {
		return nil, nil, err
	}
	kek, err := DeriveKEK(platform, l.Machine)
	if err != nil {
		return nil, nil, err
	}
	seed, err := crypto.Unwrap(kek, labelSeed, must(cbor.Marshal(seedAD{Machine: l.Machine})), l.Seed)
	if err != nil {
		return nil, nil, ErrState
	}
	defer seed.Wipe()
	keys, err := crypto.AuthorityKeysFromSeed(seed)
	if err != nil {
		return nil, nil, ErrState
	}
	sk, err := sync.OpenStateKey(kek, l.Machine, l.StateKey)
	if err != nil {
		return nil, nil, ErrState
	}
	return &Identity{id: l.Machine, keys: keys}, sk, nil
}

// decodeLocal decodes the identity file strictly.
func decodeLocal(b []byte) (*local, error) {
	if len(b) > MaxLocal {
		return nil, ErrState
	}
	var l local
	if err := cbor.Unmarshal(b, &l); err != nil {
		return nil, ErrState
	}
	if l.V != formatVersion {
		return nil, ErrState
	}
	return &l, nil
}

// must2 is must for two results.
func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic("machine: internal invariant violated")
	}
	return a, b
}

// crockford is the Crockford Base32 alphabet of fingerprints (01 §11).
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// fingerprintSymbols is the number of symbols of a fingerprint (140 bits).
const fingerprintSymbols = 28

// NormalizeFingerprint parses a typed fingerprint: case-insensitive, with or without the separating hyphens and
// spaces, the Crockford aliases I, L → 1 and O → 0. It returns the canonical form (7 groups of 4 joined by '-').
func NormalizeFingerprint(s string) (string, error) {
	var out []byte
	for _, r := range strings.ToUpper(s) {
		c, ok := fingerprintSymbol(r)
		if !ok {
			return "", ErrFingerprint
		}
		if c == 0 {
			continue
		}
		out = append(out, c)
		if len(out) > fingerprintSymbols {
			return "", ErrFingerprint
		}
	}
	if len(out) != fingerprintSymbols {
		return "", ErrFingerprint
	}
	groups := make([]string, 0, fingerprintSymbols/4)
	for i := 0; i < fingerprintSymbols; i += 4 {
		groups = append(groups, string(out[i:i+4]))
	}
	return strings.Join(groups, "-"), nil
}

// fingerprintSymbol maps one typed rune to its canonical symbol; 0 for a separator, false for anything else.
func fingerprintSymbol(r rune) (byte, bool) {
	switch r {
	case '-', ' ':
		return 0, true
	case 'I', 'L':
		return '1', true
	case 'O':
		return '0', true
	}
	i := strings.IndexRune(crockford, r)
	if i < 0 {
		return 0, false
	}
	return crockford[i], true
}

// MatchFingerprint reports whether a typed fingerprint names kid (ErrFingerprint for a malformed one, ErrTrust for
// another kid).
func MatchFingerprint(typed string, kid crypto.Kid) error {
	fp, err := NormalizeFingerprint(typed)
	if err != nil {
		return err
	}
	if fp != crypto.Fingerprint(kid) {
		return ErrTrust
	}
	return nil
}

// Request is what a machine hands to the approving admin (05 §10 steps 1–2): its id, a local name and its bundle.
// The admin compares the bundle's fingerprint with the one the machine printed (MK-2) before granting.
type Request struct {
	Machine logs.ID
	Name    string
	Bundle  *crypto.Bundle
}

type requestWire struct {
	V       uint64   `cbor:"v"`
	Machine logs.ID  `cbor:"machine"`
	Name    string   `cbor:"name"`
	Bundle  logs.Key `cbor:"bundle"`
}

// Fingerprint returns the fingerprint of the requesting machine's bundle.
func (r *Request) Fingerprint() string { return crypto.Fingerprint(r.Bundle.Kid()) }

// Encode returns the request line: RequestPrefix followed by base64url(CBOR).
func (r *Request) Encode() string {
	b := must(cbor.Marshal(requestWire{V: formatVersion, Machine: r.Machine, Name: r.Name, Bundle: logs.KeyOf(r.Bundle)}))
	return RequestPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// DecodeRequest decodes a request line strictly (prefix, size, canonical CBOR, valid bundle, valid name).
// Failures are ErrMalformed.
func DecodeRequest(line string) (*Request, error) {
	b, err := decodeLine(line, RequestPrefix, MaxRequest)
	if err != nil {
		return nil, err
	}
	var w requestWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrMalformed
	}
	if w.V != formatVersion {
		return nil, ErrMalformed
	}
	if checkName(w.Name) != nil {
		return nil, ErrMalformed
	}
	return &Request{Machine: w.Machine, Name: w.Name, Bundle: w.Bundle.B}, nil
}

// Grant is what the approving admin hands back to the machine: the vault (with a local name), the hash of the grant
// entry in the vault log and the TK envelope it references (VL-3). The machine checks both against the vault log it
// fetches itself; the line is not trusted.
type Grant struct {
	Name     string    `cbor:"name"`
	Vault    logs.ID   `cbor:"vault"`
	Entry    logs.Hash `cbor:"entry"`
	Envelope []byte    `cbor:"envelope"`
}

type grantWire struct {
	V        uint64    `cbor:"v"`
	Name     string    `cbor:"name"`
	Vault    logs.ID   `cbor:"vault"`
	Entry    logs.Hash `cbor:"entry"`
	Envelope []byte    `cbor:"envelope"`
}

// Encode returns the grant line: GrantPrefix followed by base64url(CBOR).
func (g *Grant) Encode() string {
	b := must(cbor.Marshal(grantWire{V: formatVersion, Name: g.Name, Vault: g.Vault, Entry: g.Entry, Envelope: g.Envelope}))
	return GrantPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// DecodeGrant decodes a grant line strictly. Failures are ErrMalformed.
func DecodeGrant(line string) (*Grant, error) {
	b, err := decodeLine(line, GrantPrefix, MaxGrant)
	if err != nil {
		return nil, err
	}
	var w grantWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrMalformed
	}
	if w.V != formatVersion {
		return nil, ErrMalformed
	}
	g := &Grant{Name: w.Name, Vault: w.Vault, Entry: w.Entry, Envelope: w.Envelope}
	if err := checkGrant(g); err != nil {
		return nil, ErrMalformed
	}
	return g, nil
}

// checkGrant checks the fields of a grant that are not covered by the CBOR schema.
func checkGrant(g *Grant) error {
	if err := checkName(g.Name); err != nil {
		return err
	}
	if len(g.Envelope) == 0 {
		return ErrInvalid
	}
	return nil
}

// decodeLine strips whitespace and the prefix and decodes base64url without padding, bounded by max bytes.
func decodeLine(line, prefix string, max int) ([]byte, error) {
	s, ok := strings.CutPrefix(strings.TrimSpace(line), prefix)
	if !ok {
		return nil, ErrMalformed
	}
	if base64.RawURLEncoding.DecodedLen(len(s)) > max {
		return nil, ErrMalformed
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrMalformed
	}
	return b, nil
}

// checkName checks a machine or vault name: 1…MaxName bytes of NFC text without control characters, slashes or
// whitespace (names appear in references symbolon://<vault>/…).
func checkName(n string) error {
	if len(n) == 0 {
		return ErrInvalid
	}
	if len(n) > MaxName {
		return ErrInvalid
	}
	if text.CheckNFC(n) != nil {
		return ErrInvalid
	}
	for _, r := range n {
		if !nameRune(r) {
			return ErrInvalid
		}
	}
	return nil
}

// nameRune reports whether r may appear in a name.
func nameRune(r rune) bool {
	if r <= ' ' {
		return false
	}
	switch r {
	case '/', '@', 0x7f:
		return false
	}
	return true
}

// CheckName reports whether n is a valid machine or vault name (ErrInvalid otherwise).
func CheckName(n string) error { return checkName(n) }
