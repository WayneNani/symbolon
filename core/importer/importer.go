// Package importer reads the export files of other password managers and writes Symbolon's exports in foreign
// formats (spec/11-import-export.md, rules IE-*). It is a strict package: every parser here handles files an
// attacker can craft, enforces its size limits before allocating, never panics and has a fuzz target.
//
// The parsers run in the import worker, a separate, sandboxed process (IE-1…IE-4, cmd/symbolon import-worker):
// Parse turns one file into a Result, WriteStream serialises it for the parent, and the parent reads it back with
// ReadStream under its own limits and validates every item against the item schema before writing (IE-9). The
// package does no I/O itself; cryptography (KDBX, Bitwarden, PuTTY) comes from core/crypto.
package importer

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Formats (IE-2).
const (
	FormatAuto      = "auto"
	FormatKDBX      = "kdbx"
	Format1PUX      = "1pux"
	FormatBitwarden = "bitwarden"
	FormatCSV       = "csv"
	FormatCXF       = "cxf"
	FormatPPK       = "ppk"
	FormatSymbolon  = "symbolon"
)

// Formats lists the formats Parse reads.
var Formats = []string{FormatKDBX, Format1PUX, FormatBitwarden, FormatCSV, FormatCXF, FormatPPK, FormatSymbolon}

// Limits of the input (IE-8).
const (
	// MaxInput bounds an import file.
	MaxInput = 128 << 20
	// MaxKeyFile bounds a KeePass key file.
	MaxKeyFile = 16 << 20
	// MaxItems bounds the items (and skips) of one import.
	MaxItems = 100_000
	// MaxAttachment bounds one attachment (the CLI's attachment limit, 04 AT-8).
	MaxAttachment = 256 << 20
	// MaxAttachmentTotal bounds the attachment data of one import.
	MaxAttachmentTotal = 384 << 20
	// MaxNesting bounds the nesting of JSON and XML documents.
	MaxNesting = 64
	// DetectSize is how much of a file Detect looks at.
	DetectSize = 4 << 10
)

// Error is the type of the errors of this package. Values are constants; messages never contain file content.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrFormat reports a file that does not follow its format (truncated, malformed, inconsistent).
	ErrFormat Error = "importer: malformed file"
	// ErrUnsupported reports a well-formed file of an unsupported version, cipher, KDF or variant.
	ErrUnsupported Error = "importer: unsupported file version or algorithm"
	// ErrTooLarge reports a file, a decompressed stream, a count or a nesting depth above a limit (IE-8).
	ErrTooLarge Error = "importer: file exceeds a limit"
	// ErrNeedPassword reports a file that needs a password (or key file) that was not given.
	ErrNeedPassword Error = "importer: the file needs a password"
	// ErrPassword reports a wrong password or key file.
	ErrPassword Error = "importer: wrong password or key file"
	// ErrKDFLimit reports key derivation parameters above the hard limits of IE-7.
	ErrKDFLimit Error = "importer: the file's key derivation exceeds the hard limits"
	// ErrRestricted reports a Bitwarden export encrypted with the account key (IE-15).
	ErrRestricted Error = "importer: account-restricted export; export it again with a file password"
	// ErrStream reports an import stream that violates the stream rules or limits (IE-5).
	ErrStream Error = "importer: invalid import stream"
)

// KDF is the cost of a key derivation from a file (IE-7). Memory is in KiB (Argon2 only).
type KDF struct {
	Kind        string `cbor:"kind"` // argon2d, argon2i, argon2id, aes-kdf, pbkdf2
	Memory      uint64 `cbor:"memory,omitempty"`
	Iterations  uint64 `cbor:"iterations"`
	Parallelism uint64 `cbor:"parallelism,omitempty"`
}

// NeedKDF is the error of a file whose key derivation exceeds the confirmed limits: the caller asks the user and
// parses again with the cost allowed.
type NeedKDF struct{ Cost KDF }

// Error implements the error interface.
func (n *NeedKDF) Error() string {
	return fmt.Sprintf("importer: the file asks for an expensive key derivation (%s)", n.Cost.Text())
}

// MaxKDFMemory is the hard limit of a cost's Argon2 memory in KiB (IE-7, core/crypto), for callers that size the
// worker's memory limit without importing core/crypto.
const MaxKDFMemory = crypto.MaxArgon2Memory

// kdfKinds are the kinds a cost can name.
var kdfKinds = []string{"argon2d", "argon2i", "argon2id", kdfAES, kdfPBKDF2}

// Text returns the kind for the user: a fixed string of kdfKinds, never the bytes of a worker's need record (a
// compromised parser could put terminal control sequences there, IE-5).
func (c KDF) Text() string {
	for _, k := range kdfKinds {
		if c.Kind == k {
			return k
		}
	}
	return "unknown key derivation"
}

// Valid reports whether c is a cost a parser can ask for (IE-5, IE-7): a known kind, only the fields of that kind
// and within the hard limits that no confirmation raises.
func (c KDF) Valid() bool {
	switch c.Kind {
	case kdfAES:
		return c.iterationsOnly() && c.Iterations <= crypto.MaxAESKDFRounds
	case kdfPBKDF2:
		return c.iterationsOnly() && c.Iterations <= crypto.MaxPBKDF2Iterations
	case "argon2d", "argon2i", "argon2id":
		return c.Memory <= crypto.MaxArgon2Memory && c.Iterations <= crypto.MaxArgon2Iterations &&
			c.Parallelism <= crypto.MaxArgon2Parallelism
	}
	return false
}

// iterationsOnly reports whether c sets no Argon2 field.
func (c KDF) iterationsOnly() bool { return c.Memory == 0 && c.Parallelism == 0 }

// KDFLimits are the key derivation costs that run without asking (IE-7).
type KDFLimits struct {
	ArgonMemory      uint64 // KiB
	ArgonIterations  uint64
	ArgonParallelism uint64
	AESRounds        uint64
	PBKDF2           uint64
}

// DefaultKDFLimits are the limits that need no confirmation (IE-7).
var DefaultKDFLimits = KDFLimits{ArgonMemory: 256 << 10, ArgonIterations: 64, ArgonParallelism: 16,
	AESRounds: 60_000_000, PBKDF2: 2_000_000}

// Allow returns the limits raised to admit c (used after the user confirmed it).
func (l KDFLimits) Allow(c KDF) KDFLimits {
	l.ArgonMemory = max(l.ArgonMemory, c.Memory)
	l.ArgonParallelism = max(l.ArgonParallelism, c.Parallelism)
	switch c.Kind {
	case kdfAES:
		l.AESRounds = max(l.AESRounds, c.Iterations)
	case kdfPBKDF2:
		l.PBKDF2 = max(l.PBKDF2, c.Iterations)
	default:
		l.ArgonIterations = max(l.ArgonIterations, c.Iterations)
	}
	return l
}

// Options are the inputs of a parse besides the file.
type Options struct {
	// Password is the file password; UsePassword says whether one was given (KeePass distinguishes an empty
	// password from none).
	Password    []byte
	UsePassword bool
	// KeyFile is the content of a KeePass key file (nil: none).
	KeyFile []byte
	// Map maps item properties (title, username, password, url, notes, totp, tags, type) to CSV column names.
	Map map[string]string
	// KDF are the key derivation costs allowed without asking.
	KDF KDFLimits
}

// Attachment is the content of an imported attachment.
type Attachment struct {
	Name      string
	MediaType string
	Data      []byte
}

// Item is an imported item: a plaintext within the item schema (without attachment references, which the writer
// creates) and the attachments to upload with it.
type Item struct {
	Plain       *items.Plain
	Attachments []Attachment
}

// Note codes of skips and hints (IE-10…IE-19). They are shown to the user next to the item's title.
const (
	SkipTrash         = "in the trash, recycle bin or deleted"
	SkipArchived      = "archived"
	SkipLimits        = "a value exceeds an item limit"
	SkipEmpty         = "no content"
	SkipType          = "unsupported item type"
	SkipPasskeyNoKey  = "passkey without private key"
	SkipPasskey       = "passkey with an unsupported key"
	SkipSSHKey        = "SSH key that does not load"
	SkipAttachment    = "attachment over the limits"
	SkipFile          = "file without content (CXF files travel only with CXP)"
	SkipReference     = "item reference"
	SkipCredential    = "unsupported credential type"
	SkipTOTP          = "TOTP with unsupported parameters (kept as a hidden field)"
	HintLoad          = "KeeAgent added this key at database open; load it here with: symbolon ssh-key load"
	HintLifetime      = "KeeAgent used a lifetime constraint; set one with: symbolon ssh-agent --timeout"
	HintKeyFile       = "KeeAgent used a key file outside the database; it was not imported"
	HintDestination   = "KeeAgent destination constraints were not imported"
	HintKeeAgentNoKey = "KeeAgent settings name no attachment of the entry"
)

// Note is a skipped item or part of one, or a hint, with the item's title (no secret).
type Note struct {
	Title string
	Code  string
	// Partial is true when the item itself was imported and only a part of it is concerned.
	Partial bool
}

// Result is what Parse found in a file.
type Result struct {
	Items []Item
	Skips []Note
	Hints []Note
	// attBytes is the attachment data so far (bounded by MaxAttachmentTotal).
	attBytes int
	// overflow is set when a record did not fit (MaxItems); Parse then fails with ErrTooLarge.
	overflow bool
}

func (r *Result) skip(title, code string) { r.note(&r.Skips, Note{Title: title, Code: code}) }

func (r *Result) partial(title, code string) {
	r.note(&r.Skips, Note{Title: title, Code: code, Partial: true})
}

func (r *Result) hint(title, code string) { r.note(&r.Hints, Note{Title: title, Code: code}) }

func (r *Result) note(list *[]Note, n Note) {
	if r.room() {
		*list = append(*list, n)
	}
}

// count is the number of items, skips and hints so far (bounded by MaxItems).
func (r *Result) count() int { return len(r.Items) + len(r.Skips) + len(r.Hints) }

// room reports whether another record fits; when it does not, the result is marked as too large (IE-8).
func (r *Result) room() bool {
	if r.count() < MaxItems {
		return true
	}
	r.overflow = true
	return false
}

// Parse reads a file of the given format (FormatAuto detects it).
func Parse(format string, data []byte, o *Options) (*Result, error) {
	if len(data) > MaxInput {
		return nil, ErrTooLarge
	}
	if format == FormatAuto {
		format = Detect(data)
	}
	parse, ok := parsers[format]
	if !ok {
		return nil, ErrUnsupported
	}
	r := &Result{}
	if err := parse(data, o, r); err != nil {
		return nil, err
	}
	if r.overflow {
		return nil, ErrTooLarge
	}
	return r, nil
}

var parsers = map[string]func([]byte, *Options, *Result) error{
	FormatKDBX:      parseKDBX,
	Format1PUX:      parse1PUX,
	FormatBitwarden: parseBitwarden,
	FormatCSV:       parseCSV,
	FormatCXF:       parseCXF,
	FormatPPK:       parsePPK,
	FormatSymbolon:  parseSymbolon,
}

// Detect guesses the format from the first DetectSize bytes of a file (IE-2): KDBX by its signature, PPK by its
// first line, zip as 1pux, the encrypted Symbolon export by its header frame, JSON by its keys (Symbolon export:
// "format": "symbolon-export" first, CXF: "exporterRpId", anything else Bitwarden), anything else as CSV.
func Detect(data []byte) string {
	head := data[:min(len(data), DetectSize)]
	if bytes.HasPrefix(head, kdbxSignature) {
		return FormatKDBX
	}
	if bytes.HasPrefix(head, []byte("PuTTY-User-Key-File-")) {
		return FormatPPK
	}
	if bytes.HasPrefix(head, []byte("PK\x03\x04")) {
		return Format1PUX
	}
	if isContainer(head) {
		return FormatSymbolon
	}
	trimmed := trimJSON(head)
	if !bytes.HasPrefix(trimmed, []byte("{")) {
		return FormatCSV
	}
	if symJSONStart.Match(trimmed) {
		return FormatSymbolon
	}
	if bytes.Contains(head, []byte(`"exporterRpId"`)) {
		return FormatCXF
	}
	return FormatBitwarden
}

// WithoutDuplicates returns the items of list to write into a vault with the live items there, and the titles of the
// others (IE-19): those with the title, first username and first URL of an item there or of an earlier one of list. With
// allow every item is written.
func WithoutDuplicates(there []*items.Plain, list []Item, allow bool) (write []Item, dups []string) {
	dups = []string{}
	seen := map[string]bool{}
	for _, p := range there {
		seen[dupKey(p)] = true
	}
	for _, it := range list {
		k := dupKey(it.Plain)
		if seen[k] && !allow {
			dups = append(dups, it.Plain.Title)
			continue
		}
		seen[k] = true
		write = append(write, it)
	}
	return write, dups
}

func dupKey(p *items.Plain) string {
	user, url := "", ""
	if i := slices.IndexFunc(p.Fields, func(f items.Field) bool { return f.Kind == items.KindUsername }); i >= 0 {
		user = p.Fields[i].Value
	}
	if len(p.URLs) > 0 {
		url = p.URLs[0]
	}
	return p.Title + "\x00" + user + "\x00" + url
}
