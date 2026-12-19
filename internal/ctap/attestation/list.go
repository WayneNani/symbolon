package attestation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed" // roots.json
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"sync"
)

const (
	listVersion   = 1
	sourceHashLen = 32 // SHA-256
)

// Errors of Parse; an error of a source or an entry is wrapped with its position.
var (
	errListJSON    = errors.New("attestation: list is not valid JSON")
	errListVersion = errors.New("attestation: list version is not 1")
	errListURL     = errors.New("attestation: source url is not https")
	errListHash    = errors.New("attestation: source sha256 is not 64 hex digits")
	errListSources = errors.New("attestation: list has entries but no sources")
	errListAAGUID  = errors.New("attestation: aaguid is not 32 hex digits")
	errListDup     = errors.New("attestation: duplicate aaguid")
	errListModel   = errors.New("attestation: model is empty")
	errListNoRoots = errors.New("attestation: entry has no roots")
	errListRootKey = errors.New("attestation: root key is not the lowercase hex SHA-256 of its DER")
	errListRootRef = errors.New("attestation: entry references an unknown root")
	errListUnused  = errors.New("attestation: root is used by no entry")
	errListBase64  = errors.New("attestation: root is not base64")
	errListCert    = errors.New("attestation: root is not an X.509 certificate")
	errListCA      = errors.New("attestation: root is not a CA certificate")
)

//go:embed roots.json
var rootsJSON []byte

// List is the attestation root list of SK-4a 3: for each AAGUID the model name and the roots its attestation chains
// end in. It is read-only after Parse and safe for concurrent use.
type List struct {
	entries map[[aaguidSize]byte]entry
}

type entry struct {
	model string
	roots *x509.CertPool
}

// listFile is the JSON form of a List (package comment).
type listFile struct {
	Version int               `json:"version"`
	Sources []listSource      `json:"sources"`
	Roots   map[string]string `json:"roots"` // hex SHA-256 of the DER → base64 DER
	Entries []listEntry       `json:"entries"`
}

// listSource is a vendor source the list was generated from (05 SK-4a 6).
type listSource struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type listEntry struct {
	AAGUID string   `json:"aaguid"`
	Model  string   `json:"model"`
	Roots  []string `json:"roots"` // keys of listFile.Roots
}

// Parse reads a list in the JSON format of the package comment. Unknown fields, trailing data, a version other than
// 1, a source without an https URL or SHA-256, entries without any source, a duplicate AAGUID and a root that is not
// a CA certificate are errors, as are a root whose key is not the SHA-256 of its DER, a root no entry uses and a
// reference to an unknown root (05 SK-4a 3, 6).
func Parse(b []byte) (*List, error) {
	f, err := decodeList(b)
	if err != nil {
		return nil, err
	}
	if err := checkHeader(f); err != nil {
		return nil, err
	}
	roots, err := parseRoots(f.Roots)
	if err != nil {
		return nil, err
	}
	used := make(map[string]bool, len(roots))
	l := &List{entries: make(map[[aaguidSize]byte]entry, len(f.Entries))}
	for i, le := range f.Entries {
		id, e, err := parseEntry(le, roots, used)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if _, dup := l.entries[id]; dup {
			return nil, fmt.Errorf("entry %d: %w", i, errListDup)
		}
		l.entries[id] = e
	}
	for _, key := range slices.Sorted(maps.Keys(roots)) {
		if !used[key] {
			return nil, fmt.Errorf("root %s: %w", key, errListUnused)
		}
	}
	return l, nil
}

// Model returns the model name of an AAGUID from the list, or "" for an AAGUID that is not 16 bytes or not listed
// and for a nil or empty list. The app shows with it the model of a key whose check passed (05 SK-4a).
func (l *List) Model(aaguid []byte) string {
	if len(aaguid) != aaguidSize {
		return ""
	}
	e, _ := l.lookup(aaguid)
	return e.model
}

// decodeList decodes exactly one JSON object without unknown fields.
func decodeList(b []byte) (*listFile, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f listFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %w", errListJSON, err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, errListJSON
	}
	return &f, nil
}

// checkHeader checks the fields outside the entries: the version and the sources, of which a list with entries has
// at least one (05 SK-4a 6).
func checkHeader(f *listFile) error {
	if f.Version != listVersion {
		return errListVersion
	}
	for i, src := range f.Sources {
		if err := checkSource(src); err != nil {
			return fmt.Errorf("source %d: %w", i, err)
		}
	}
	if len(f.Entries) > 0 && len(f.Sources) == 0 {
		return errListSources
	}
	return nil
}

// checkSource checks that a source has an https URL with a host and a hex SHA-256.
func checkSource(src listSource) error {
	u, err := url.Parse(src.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errListURL
	}
	b, err := hex.DecodeString(src.SHA256)
	if err != nil || len(b) != sourceHashLen {
		return errListHash
	}
	return nil
}

// parseRoots parses the roots by their key, in sorted order so that an error names the same root every time.
func parseRoots(m map[string]string) (map[string]*x509.Certificate, error) {
	roots := make(map[string]*x509.Certificate, len(m))
	for _, key := range slices.Sorted(maps.Keys(m)) {
		c, err := parseRoot(key, m[key])
		if err != nil {
			return nil, fmt.Errorf("root %s: %w", key, err)
		}
		roots[key] = c
	}
	return roots, nil
}

// parseEntry parses one entry: its AAGUID, model and the roots it references, which it marks in used.
func parseEntry(le listEntry, roots map[string]*x509.Certificate, used map[string]bool) ([aaguidSize]byte, entry, error) {
	var id [aaguidSize]byte
	if len(le.AAGUID) != hex.EncodedLen(aaguidSize) {
		return id, entry{}, errListAAGUID
	}
	if _, err := hex.Decode(id[:], []byte(le.AAGUID)); err != nil {
		return id, entry{}, errListAAGUID
	}
	if le.Model == "" {
		return id, entry{}, errListModel
	}
	if len(le.Roots) == 0 {
		return id, entry{}, errListNoRoots
	}
	pool := x509.NewCertPool()
	for _, key := range le.Roots {
		c, ok := roots[key]
		if !ok {
			return id, entry{}, errListRootRef
		}
		pool.AddCert(c)
		used[key] = true
	}
	return id, entry{model: le.Model, roots: pool}, nil
}

// parseRoot decodes one root: base64 (standard, padded) of a DER CA certificate whose SHA-256 in lowercase hex is
// key.
func parseRoot(key, s string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errListBase64
	}
	sum := sha256.Sum256(der)
	if key != hex.EncodeToString(sum[:]) {
		return nil, errListRootKey
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errListCert
	}
	// crypto/x509 sets IsCA only from a basic constraints extension.
	if !c.IsCA {
		return nil, errListCA
	}
	return c, nil
}

var embedded = sync.OnceValue(func() *List { return orEmpty(rootsJSON) })

// Embedded returns the list compiled into the binary: roots.json, generated from the vendors' signed sources,
// committed as a reviewed diff and regenerated and compared by CI (05 SK-4a 3, 6). It never panics: a roots.json
// that does not parse fails the package's tests, and at run time it would be an empty list, under which no key is
// confirmed.
func Embedded() *List {
	return embedded()
}

// orEmpty parses b and falls back to the empty list.
func orEmpty(b []byte) *List {
	l, err := Parse(b)
	if err != nil {
		return &List{}
	}
	return l
}
