package tuf

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Error is the type of the sentinel errors of this package. Messages never contain metadata content.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors of spec/16 §5. Every failure of Refresh, Repo and the release check is one of them or an error of the
// Remote or Store.
const (
	// ErrFormat: metadata or a release file that is not well-formed (UP-2, UP-3, UP-4).
	ErrFormat Error = "tuf: malformed metadata"
	// ErrSignature: fewer valid signatures than the role's threshold (UP-6).
	ErrSignature Error = "tuf: signature threshold not met"
	// ErrExpired: the metadata in use has expired (freeze protection, UP-8).
	ErrExpired Error = "tuf: metadata expired"
	// ErrRollback: a version older than the trusted one (UP-7).
	ErrRollback Error = "tuf: version older than trusted metadata"
	// ErrMismatch: a file does not match its reference (version, length or hash; mix-and-match, UP-9).
	ErrMismatch Error = "tuf: metadata does not match its reference"
	// ErrNotFound: the Remote or Store has no such file.
	ErrNotFound Error = "tuf: not found"
	// ErrNoRoot: neither the stored nor the shipped root is a valid self-signed root (UP-5).
	ErrNoRoot Error = "tuf: no trusted root"
	// ErrTarget: a downloaded file does not match its target (UP-11).
	ErrTarget Error = "tuf: file does not match its target"
	// ErrRelease: SHA256SUMS or its signature does not verify against the role release (UP-12).
	ErrRelease Error = "tuf: release signature invalid"
)

// Role and file names (spec/16 §2, §4).
const (
	RoleRoot      = "root"
	RoleTimestamp = "timestamp"
	RoleSnapshot  = "snapshot"
	RoleTargets   = "targets"
	RoleRelease   = "release"

	RootFile      = "root.json"
	TimestampFile = "timestamp.json"
	SnapshotFile  = "snapshot.json"
	TargetsFile   = "targets.json"
)

// Key types and signature schemes: the classical SSHSIG keys of UP-4 and the hybrid key of PQ-2 (spec/16 §10),
// whose ssh half is one of the classical types and whose second half is an SLH-DSA-SHAKE-128s public key.
const (
	KeyTypeEd25519   = crypto.SSHTypeEd25519
	KeyTypeSKEd25519 = crypto.SSHTypeSKEd25519
	SchemeSSHSIG     = "sshsig-sha512"
	KeyTypeHybrid    = "symbolon-hybrid-v1"
	SchemeHybrid     = "sshsig-sha512+slh-dsa-shake-128s"
)

// Namespaces of the SSHSIG signatures: metadata and SHA256SUMS of a release (spec/16 UP-4, UP-12).
const (
	NamespaceMetadata = "symbolon-tuf"
	NamespaceRelease  = "symbolon-release"
)

// SpecVersion is the spec_version written by the tooling; Refresh accepts any 1.x (UP-3).
const SpecVersion = "1.0.31"

// ExpiresLayout is the only accepted form of "expires" (UTC, seconds).
const ExpiresLayout = "2006-01-02T15:04:05Z"

// Limits (spec/16 UP-2, with the larger root, timestamp and release-signature limits of PQ-5 for every root). Every
// fetch is bounded; lengths of snapshot and targets come from the referencing role.
const (
	MaxRootSize      = 256 << 10
	MaxTimestampSize = 32 << 10
	MaxSnapshotSize  = 64 << 10
	MaxTargetsSize   = 4 << 20
	MaxRootRotations = 256
	MaxKeys          = 32
	MaxRoleKeys      = 16
	MaxSignatures    = 32
	MaxTargets       = 8192
	MaxTargetPath    = 255
	MaxTargetLength  = 1 << 30
	MaxSumsSize      = 64 << 10
	MaxHashes        = 4
	// MaxSigsSize and MaxReleaseSignatures bound SHA256SUMS.sigs (PQ-4, PQ-5).
	MaxSigsSize          = 128 << 10
	MaxReleaseSignatures = 16
)

// Hash algorithms of a hashes object (spec/16 UP-4). sha256 is required: it ties a target to SHA256SUMS. sha3-256
// is checked whenever it is present, so a break of SHA-2 alone does not suffice against metadata that lists it.
// Other names are ignored, so a later repository can add an algorithm without locking out this client.
const (
	HashSHA256 = "sha256"
	HashSHA3   = "sha3-256"
)

// Key is a public key of the repository: for a classical key keyval.public is the base64 SSH wire encoding (as in
// authorized_keys); a hybrid key (PQ-2) has keyval.ssh in the same encoding and keyval.slh-dsa-shake-128s, the
// SLH-DSA public key in lowercase hex.
type Key struct {
	KeyType string `json:"keytype"`
	Scheme  string `json:"scheme"`
	KeyVal  KeyVal `json:"keyval"`
}

// KeyVal holds the public part of a Key. The fields of the other key family are empty and absent from the
// canonical form, so the key ids of classical keys are those of UP-4.
type KeyVal struct {
	Public string `json:"public,omitempty"`
	SSH    string `json:"ssh,omitempty"`
	SLH    string `json:"slh-dsa-shake-128s,omitempty"`
}

// Role lists the keys of a role and how many of them must sign.
type Role struct {
	KeyIDs    []string `json:"keyids"`
	Threshold int      `json:"threshold"`
}

// MetaFile describes a metadata file referenced by timestamp or snapshot.
type MetaFile struct {
	Version int64             `json:"version"`
	Length  int64             `json:"length,omitempty"`
	Hashes  map[string]string `json:"hashes,omitempty"`
}

// TargetFile describes a target: its length and hashes.
type TargetFile struct {
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
}

// Signed is the signed part of every role; the fields beyond the header belong to one role each (root: keys,
// roles, consistent_snapshot; timestamp and snapshot: meta; targets: targets).
type Signed struct {
	Type               string                `json:"_type"`
	SpecVersion        string                `json:"spec_version"`
	Version            int64                 `json:"version"`
	Expires            string                `json:"expires"`
	ConsistentSnapshot bool                  `json:"consistent_snapshot,omitempty"`
	Keys               map[string]Key        `json:"keys,omitempty"`
	Roles              map[string]Role       `json:"roles,omitempty"`
	Meta               map[string]MetaFile   `json:"meta,omitempty"`
	Targets            map[string]TargetFile `json:"targets,omitempty"`
}

// Signature is one signature of a metadata file: the key id, the hex-encoded SSHSIG blob and, for a hybrid key, the
// SLH-DSA signature in lowercase hex (PQ-3).
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
	SLH   string `json:"slh,omitempty"`
}

// ReleaseSignatures is SHA256SUMS.sigs (PQ-4): the signatures of the role release over SHA256SUMS.
type ReleaseSignatures struct {
	Signatures []Signature `json:"signatures"`
}

// Envelope is a metadata file: signatures and the signed part.
type Envelope struct {
	Signatures []Signature     `json:"signatures"`
	Signed     json.RawMessage `json:"signed"`
}

// roleNames are the roles every root defines, exactly these (spec/16 §2).
var roleNames = []string{RoleRoot, RoleTimestamp, RoleSnapshot, RoleTargets, RoleRelease}

// metadata is a parsed and validated metadata file.
type metadata struct {
	Signed
	raw     []byte
	msg     []byte
	sigs    []Signature
	expires time.Time
	// keys are the public keys of a root; hybrid reports whether they are hybrid (all of them, PQ-2).
	keys   map[string]pubKey
	hybrid bool
}

// pubKey is a parsed key: the SSH key blob and, for a hybrid key, the SLH-DSA public key (nil for a classical one).
type pubKey struct {
	ssh, slh []byte
}

// Canonical returns the canonical JSON of s, the bytes that are signed (spec/16 UP-3).
func (s *Signed) Canonical() []byte { return canonical(s) }

// ID returns the key id: the hex SHA-256 of the canonical JSON of the key.
func (k Key) ID() string {
	sum := sha256.Sum256(canonical(k))
	return hex.EncodeToString(sum[:])
}

// KeyFromSSH returns the Key of an SSH public key in authorized_keys form ("type base64 [comment]"); only the key
// types of UP-4 are accepted.
func KeyFromSSH(line string) (Key, error) {
	blob, _ := crypto.ParseSSHSIGKey(line) // nil for a line that does not parse, which KeyFromBlob refuses
	return KeyFromBlob(blob)
}

// KeyFromBlob returns the Key of an SSH public key in wire encoding; only the key types of UP-4 are accepted.
func KeyFromBlob(blob []byte) (Key, error) {
	t, err := crypto.SSHSIGKeyType(blob)
	if err != nil {
		return Key{}, ErrFormat
	}
	return Key{KeyType: t, Scheme: SchemeSSHSIG, KeyVal: KeyVal{Public: base64.StdEncoding.EncodeToString(blob)}}, nil
}

// Check reports whether k is a well-formed key of UP-4 or PQ-2, as a root would accept it.
func (k Key) Check() error {
	_, err := k.parse()
	return err
}

// IsHybrid reports whether k is of the hybrid key type (PQ-2).
func (k Key) IsHybrid() bool { return k.KeyType == KeyTypeHybrid }

// SSHBlob returns the SSH wire encoding of k's SSHSIG key: keyval.public of a classical key, keyval.ssh of a hybrid
// one (nil if k does not decode).
func (k Key) SSHBlob() []byte {
	pub, _ := k.parse()
	return pub.ssh
}

// SLHPublic returns the SLH-DSA half of a hybrid key (nil for any other key).
func (k Key) SLHPublic() []byte {
	pub, _ := k.parse()
	return pub.slh
}

// HybridKey returns the hybrid Key (PQ-2) of an SSH public key in wire encoding (a type of UP-4) and an SLH-DSA
// public key.
func HybridKey(sshBlob, slhPub []byte) (Key, error) {
	if _, err := crypto.SSHSIGKeyType(sshBlob); err != nil {
		return Key{}, ErrFormat
	}
	if len(slhPub) != crypto.SLHPublicKeySize {
		return Key{}, ErrFormat
	}
	return Key{KeyType: KeyTypeHybrid, Scheme: SchemeHybrid, KeyVal: KeyVal{
		SSH: base64.StdEncoding.EncodeToString(sshBlob), SLH: hex.EncodeToString(slhPub)}}, nil
}

// parse checks the scheme, the encoding and the declared type of a key (UP-4, PQ-2) and returns its halves.
func (k Key) parse() (pubKey, error) {
	if k.KeyType == KeyTypeHybrid {
		return k.parseHybrid()
	}
	if k.Scheme != SchemeSSHSIG {
		return pubKey{}, ErrFormat
	}
	if k.KeyVal.SSH+k.KeyVal.SLH != "" {
		return pubKey{}, ErrFormat
	}
	blob, t, err := sshKey(k.KeyVal.Public)
	if err != nil {
		return pubKey{}, err
	}
	if t != k.KeyType {
		return pubKey{}, ErrFormat
	}
	return pubKey{ssh: blob}, nil
}

// parseHybrid checks a hybrid key (PQ-2): the scheme, no keyval.public, an ssh half of a type of UP-4 and an SLH
// half of exactly 64 lowercase hex characters.
func (k Key) parseHybrid() (pubKey, error) {
	if k.Scheme != SchemeHybrid {
		return pubKey{}, ErrFormat
	}
	if k.KeyVal.Public != "" {
		return pubKey{}, ErrFormat
	}
	blob, _, err := sshKey(k.KeyVal.SSH)
	if err != nil {
		return pubKey{}, err
	}
	slh, err := lowerHex(k.KeyVal.SLH, crypto.SLHPublicKeySize)
	if err != nil {
		return pubKey{}, err
	}
	return pubKey{ssh: blob, slh: slh}, nil
}

// sshKey decodes the canonical base64 of an SSH key blob and returns it with its type (one of UP-4). The text must
// be the canonical base64 of the blob: the decoder skips '\r' and '\n' even in strict mode, so without this check
// one key could appear under several key ids and meet a threshold alone. A decode error leaves a blob whose encoding
// differs from the text, so the comparison is the one check for both.
func sshKey(text string) ([]byte, string, error) {
	blob, _ := base64.StdEncoding.Strict().DecodeString(text)
	if base64.StdEncoding.EncodeToString(blob) != text {
		return nil, "", ErrFormat
	}
	t, err := crypto.SSHSIGKeyType(blob)
	if err != nil {
		return nil, "", ErrFormat
	}
	return blob, t, nil
}

// lowerHex decodes exactly n bytes from lowercase hex; any other text (upper case, another length) is refused, so a
// value has one encoding only (PQ-2, PQ-3).
func lowerHex(text string, n int) ([]byte, error) {
	b, _ := hex.DecodeString(text)
	if len(b) != n {
		return nil, ErrFormat
	}
	if hex.EncodeToString(b) != text {
		return nil, ErrFormat
	}
	return b, nil
}

// decodeStrict decodes exactly one JSON value into v, rejecting unknown fields and trailing data.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return ErrFormat
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrFormat
	}
	return nil
}

// ParseUnverified decodes and validates a metadata file of role (root, timestamp, snapshot or targets) without
// checking its signatures: for the repository tooling, never for trust decisions.
func ParseUnverified(b []byte, role string) (*Signed, []Signature, error) {
	m, err := parse(b, role)
	if err != nil {
		return nil, nil, err
	}
	return &m.Signed, m.sigs, nil
}

// Verify checks a hex-encoded SSHSIG blob over msg in namespace ns by a classical key k (a hybrid key needs both
// halves: VerifySignature).
func (k Key) Verify(ns string, msg []byte, sigHex string) error {
	return k.VerifySignature(ns, msg, Signature{Sig: sigHex})
}

// VerifySignature checks a signature entry over msg in namespace ns by k (UP-4, PQ-3): the SSHSIG half, and for a
// hybrid key the SLH-DSA half as well; a classical key's entry must have no SLH half.
func (k Key) VerifySignature(ns string, msg []byte, s Signature) error {
	pub, err := k.parse()
	if err != nil {
		return err
	}
	if !verifySig(pub, ns, msg, s) {
		return ErrSignature
	}
	return nil
}

// parse decodes and validates a metadata file of the given role. Signatures are not verified.
func parse(b []byte, role string) (*metadata, error) {
	validate, ok := validators[role]
	if !ok {
		return nil, ErrFormat
	}
	var env Envelope
	if err := decodeStrict(b, &env); err != nil {
		return nil, err
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, ErrFormat
	}
	m := &metadata{raw: b, sigs: env.Signatures}
	if err := decodeStrict(env.Signed, &m.Signed); err != nil {
		return nil, err
	}
	if m.Type != role {
		return nil, ErrFormat
	}
	if !strings.HasPrefix(m.SpecVersion, "1.") {
		return nil, ErrFormat
	}
	if m.Version < 1 {
		return nil, ErrFormat
	}
	t, err := time.Parse(ExpiresLayout, m.Expires)
	if err != nil {
		return nil, ErrFormat
	}
	m.expires = t
	if err := validate(m); err != nil {
		return nil, err
	}
	m.msg = canonical(&m.Signed)
	return m, nil
}

// validators check the role-specific part of a metadata file.
var validators = map[string]func(*metadata) error{
	RoleRoot:      validateRoot,
	RoleTimestamp: func(m *metadata) error { return validateMeta(m, SnapshotFile, MaxSnapshotSize) },
	RoleSnapshot:  func(m *metadata) error { return validateMeta(m, TargetsFile, MaxTargetsSize) },
	RoleTargets:   validateTargets,
}

func validateRoot(m *metadata) error {
	if !m.ConsistentSnapshot {
		return ErrFormat
	}
	if len(m.Keys) > MaxKeys {
		return ErrFormat
	}
	m.keys = make(map[string]pubKey, len(m.Keys))
	hybrid := 0
	for id, k := range m.Keys {
		if id != k.ID() {
			return ErrFormat
		}
		pub, err := k.parse()
		if err != nil {
			return err
		}
		m.keys[id] = pub
		if pub.slh != nil {
			hybrid++
		}
	}
	if err := checkHybrid(m, hybrid); err != nil {
		return err
	}
	// Exactly the five roles: no more, and each present (a missing role is the zero Role, which is invalid).
	if len(m.Roles) > len(roleNames) {
		return ErrFormat
	}
	for _, name := range roleNames {
		if err := validateRole(m.Roles[name], m.keys); err != nil {
			return err
		}
	}
	// A classical root has one signature file per release (SHA256SUMS.sig, UP-12); SHA256SUMS.sigs of a hybrid root
	// carries a threshold (PQ-4).
	if !m.hybrid && m.Roles[RoleRelease].Threshold > 1 {
		return ErrFormat
	}
	return nil
}

// checkHybrid sets m.hybrid and enforces PQ-2: the keys of a root are all hybrid or all classical, and no two hybrid
// keys share a half (an SLH key must not count twice for a threshold once Ed25519 falls). Two classical keys with the
// same blob have the same id.
func checkHybrid(m *metadata, hybrid int) error {
	m.hybrid = hybrid > 0
	if !m.hybrid {
		return nil
	}
	if hybrid != len(m.keys) {
		return ErrFormat
	}
	seen := map[string]bool{}
	for _, k := range m.keys {
		for _, half := range []string{"ssh:" + string(k.ssh), "slh:" + string(k.slh)} {
			if seen[half] {
				return ErrFormat
			}
			seen[half] = true
		}
	}
	return nil
}

func validateRole(r Role, keys map[string]pubKey) error {
	if r.Threshold < 1 {
		return ErrFormat
	}
	if len(r.KeyIDs) < r.Threshold {
		return ErrFormat
	}
	if len(r.KeyIDs) > MaxRoleKeys {
		return ErrFormat
	}
	seen := make(map[string]bool, len(r.KeyIDs))
	for _, id := range r.KeyIDs {
		if seen[id] {
			return ErrFormat
		}
		seen[id] = true
		if _, ok := keys[id]; !ok {
			return ErrFormat
		}
	}
	return nil
}

// validateMeta checks timestamp (snapshot.json) and snapshot (targets.json): exactly one entry, with version,
// length up to max and hashes.
func validateMeta(m *metadata, want string, maxLen int64) error {
	if len(m.Meta) > 1 {
		return ErrFormat
	}
	// A missing entry is the zero MetaFile, refused by its version.
	f := m.Meta[want]
	if f.Version < 1 {
		return ErrFormat
	}
	return checkFileInfo(f.Length, maxLen, f.Hashes)
}

func validateTargets(m *metadata) error {
	if len(m.Targets) > MaxTargets {
		return ErrFormat
	}
	for path, t := range m.Targets {
		if !TargetPathOK(path) {
			return ErrFormat
		}
		if checkFileInfo(t.Length, MaxTargetLength, t.Hashes) != nil {
			return ErrFormat
		}
	}
	return nil
}

// checkFileInfo requires 1 <= length <= maxLen and well-formed hashes.
func checkFileInfo(length, maxLen int64, hashes map[string]string) error {
	if length < 1 {
		return ErrFormat
	}
	if length > maxLen {
		return ErrFormat
	}
	_, err := parseHashes(hashes)
	return err
}

// digests are the hashes of a file that this client checks.
type digests struct {
	sha256  [sha256.Size]byte
	sha3    [32]byte // SHA3-256
	hasSHA3 bool
}

// parseHashes decodes a hashes object: at most MaxHashes entries, a hex SHA-256 (a missing entry is "" and
// refused by its length), a hex SHA3-256 if present; other entries are ignored.
func parseHashes(hashes map[string]string) (digests, error) {
	var d digests
	if len(hashes) > MaxHashes {
		return d, ErrFormat
	}
	if err := decodeHash(d.sha256[:], hashes[HashSHA256]); err != nil {
		return d, err
	}
	h, ok := hashes[HashSHA3]
	if !ok {
		return d, nil
	}
	d.hasSHA3 = true
	return d, decodeHash(d.sha3[:], h)
}

// decodeHash decodes h, exactly len(dst) bytes in hex, into dst.
func decodeHash(dst []byte, h string) error {
	if len(h) != 2*len(dst) {
		return ErrFormat
	}
	if _, err := hex.Decode(dst, []byte(h)); err != nil {
		return ErrFormat
	}
	return nil
}

// match reports whether b has the digests: its SHA-256 and, if listed, its SHA3-256.
func (d digests) match(b []byte) bool {
	if sha256.Sum256(b) != d.sha256 {
		return false
	}
	if !d.hasSHA3 {
		return true
	}
	return sha3.Sum256(b) == d.sha3
}

// TargetPathOK reports whether p is a valid target path (spec/16 UP-4): 1 to 255 bytes, segments separated by
// "/" of the characters a-z, A-Z, 0-9 and "._-", no empty segment, none that is "." or "..".
func TargetPathOK(p string) bool {
	if len(p) > MaxTargetPath {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if !segmentOK(seg) {
			return false
		}
	}
	return true
}

const segmentAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"

func segmentOK(s string) bool {
	if strings.Trim(s, ".") == "" {
		// empty, "." or ".." (and other dot-only names)
		return false
	}
	for i := range len(s) {
		if strings.IndexByte(segmentAlphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// canonical returns the canonical JSON (OLPC form as used by TUF: sorted keys, no whitespace, only `"` and `\`
// escaped in strings, integers only) of a value of this package's types.
func canonical(v any) []byte {
	raw := must(json.Marshal(v))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var g any
	must(&g, dec.Decode(&g))
	return []byte(canonicalValue(g))
}

// canonicalValue returns the canonical JSON of a decoded JSON value (types of encoding/json with UseNumber);
// other types are written as nothing.
func canonicalValue(v any) string {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, canonicalString(k)+":"+canonicalValue(x[k]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			parts = append(parts, canonicalValue(e))
		}
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		return canonicalString(x)
	case json.Number:
		return x.String()
	case bool:
		return boolText[x]
	case nil:
		return "null"
	}
	return ""
}

var boolText = map[bool]string{true: "true", false: "false"}

// canonicalString quotes s, escaping only `"` and `\`.
func canonicalString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// invariantPanic is the panic value of must. A panic means a bug in this package, never bad input.
const invariantPanic = "tuf: internal invariant violated"

// must unwraps results of standard-library calls that cannot fail on this package's own values.
func must[T any](v T, err error) T {
	if err != nil {
		panic(invariantPanic)
	}
	return v
}
