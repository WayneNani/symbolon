package tlog

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits of checkpoints and verifier keys (spec 20 §9.2, §9.9).
const (
	// MaxNote bounds a checkpoint with its signature lines (CP-3).
	MaxNote = 64 << 10
	// MaxNoteLines is the most signature lines of a note (CP-3).
	MaxNoteLines = 24
	// MaxVerifierKey is the length of the longest verifier key (CO-1): the longest name, the key ID and an ML-DSA-44
	// key behind its type byte.
	MaxVerifierKey = crypto.MaxNoteName + 1 + 2*keyIDSize + 1 + (1+crypto.NoteMLDSAPublicKeySize+2)/3*4
)

const (
	keyIDSize  = 4
	linePrefix = "— " // U+2014 and a space
)

// Checkpoint is a tree head in the C2SP format (CP-1…CP-3): origin, size and root.
type Checkpoint = crypto.Checkpoint

// hostName is a DNS name in its ASCII form or an IPv4 address: labels of letters, digits and inner hyphens.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// Origin computes the origin <host>/symbolon-tlog/<n> of generation n ≥ 1 of a server's tree (CP-1) from the server URL
// the holder is configured with ("https://host[:port]", optionally with a trailing slash; http for tests): the host in
// lower case, an IPv6 literal in brackets and its canonical form, the port only if it is not the scheme's default.
// ErrMalformed for anything else, also for an internationalised name that is not in its ASCII form ("xn--…").
func Origin(server string, generation uint64) (string, error) {
	u, err := url.Parse(server)
	if err != nil || generation == 0 {
		return "", ErrMalformed
	}
	defaultPort, ok := map[string]string{"https": "443", "http": "80"}[u.Scheme]
	if !ok {
		return "", ErrMalformed
	}
	host, err := originHost(u.Hostname())
	if err != nil {
		return "", err
	}
	// Whatever else the URL holds (user info, path, query, fragment, an empty port) makes it differ from its origin.
	if rest := strings.TrimSuffix(server[len(u.Scheme):], "/"); rest != "://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return "", ErrMalformed
	}
	if p := u.Port(); p != "" {
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			return "", ErrMalformed
		}
		if canonical := strconv.FormatUint(port, 10); canonical != defaultPort {
			host += ":" + canonical
		}
	}
	origin := host + "/symbolon-tlog/" + strconv.FormatUint(generation, 10)
	if !crypto.ValidNoteName(origin) { // at most 255 bytes
		return "", ErrMalformed
	}
	return origin, nil
}

// originHost returns the host of an origin (CP-1) for the host of a URL without its brackets.
func originHost(host string) (string, error) {
	if hostName.MatchString(host) {
		return strings.ToLower(host), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", ErrMalformed
	}
	return "[" + ip.String() + "]", nil // an IPv4 address matches hostName, a zone is refused as a percent-encoding
}

// KeyID identifies a key together with its name (signed-note): SHA-256(name ‖ 0x0A ‖ type ‖ public key)[:4]. It is no
// commitment: everything here verifies with the full key.
type KeyID [keyIDSize]byte

// VerifierKey is a public key of the log or of a co-signer with its name and key ID.
type VerifierKey struct {
	key *crypto.NoteKey
	id  KeyID
}

// NewVerifierKey returns the verifier key of a validated public key.
func NewVerifierKey(k *crypto.NoteKey) VerifierKey {
	h := crypto.Hash([]byte(k.Name()), []byte{'\n', byte(k.Type())}, k.Bytes())
	return VerifierKey{key: k, id: KeyID(h[:keyIDSize])}
}

// ParseVerifierKey parses name+hex(keyID)+base64(type ‖ public key) strictly (CO-1): a type of crypto.NoteKeyType, a
// valid name and key (crypto.NewNoteKey), the key ID of this key, lowercase hex and canonical base64. ErrMalformed
// otherwise.
func ParseVerifierKey(s string) (VerifierKey, error) {
	if len(s) > MaxVerifierKey {
		return VerifierKey{}, ErrMalformed
	}
	name, rest, _ := strings.Cut(s, "+")
	_, b64, _ := strings.Cut(rest, "+")
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 {
		return VerifierKey{}, ErrMalformed
	}
	key, err := crypto.NewNoteKey(name, crypto.NoteKeyType(raw[0]), raw[1:])
	if err != nil {
		return VerifierKey{}, ErrMalformed
	}
	k := NewVerifierKey(key)
	if k.String() != s { // the key ID, the hex digits and the base64
		return VerifierKey{}, ErrMalformed
	}
	return k, nil
}

// String returns the text form of the key.
func (k VerifierKey) String() string {
	return k.key.Name() + "+" + hex.EncodeToString(k.id[:]) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{byte(k.key.Type())}, k.key.Bytes()...))
}

// Line is a signature line of a note: "— <Name> base64(KeyID ‖ Sig)". Sig is the signature for the log key and
// u64be(time) ‖ signature for a co-signer (crypto.NoteKey.Verify).
type Line struct {
	Name  string
	KeyID KeyID
	Sig   []byte
}

// Sign returns the signature line of s over a checkpoint: a co-signature states time, for the log key time is 0
// (crypto.NoteSigner.Sign). ErrMalformed for a checkpoint or time the key does not sign.
func Sign(s *crypto.NoteSigner, c Checkpoint, time uint64) (Line, error) {
	sig, err := s.Sign(c, time)
	if err != nil {
		return Line{}, ErrMalformed
	}
	return Line{Name: s.Key().Name(), KeyID: NewVerifierKey(s.Key()).id, Sig: sig}, nil
}

// Note is a checkpoint with its signature lines. Parsing verifies no signature: CheckLog and Cosigned do.
type Note struct {
	Checkpoint
	Lines []Line
}

// Encode returns the text of the note. ParseNote accepts it if the note keeps CP-1…CP-3.
func (n Note) Encode() []byte {
	b := append(n.Text(), '\n')
	for _, l := range n.Lines {
		b = append(b, linePrefix+l.Name+" "+base64.StdEncoding.EncodeToString(append(l.KeyID[:], l.Sig...))+"\n"...)
	}
	return b
}

// ParseNote parses a signed checkpoint of the expected origin strictly (CP-1…CP-3). Any violation is ErrMalformed for
// the whole note: more than MaxNote bytes or MaxNoteLines lines, no line, another origin, a size or root that does not
// encode to the same text, a size of 2^63 or more, an empty tree with another root than the empty one, an extension
// line, a name that is none (crypto.ValidNoteName), base64 that is not canonical, a line without a signature, and two
// lines with the same name and key ID. A note it accepts encodes to the same bytes again.
func ParseNote(b []byte, origin string) (Note, error) {
	if len(b) > MaxNote {
		return Note{}, ErrMalformed
	}
	text, sigs, _ := strings.Cut(string(b), "\n\n")
	c, err := parseCheckpoint(text+"\n", origin)
	if err != nil {
		return Note{}, err
	}
	sigs, ok := strings.CutSuffix(sigs, "\n")
	if !ok || strings.Count(sigs, "\n") >= MaxNoteLines {
		return Note{}, ErrMalformed
	}
	n := Note{Checkpoint: c}
	for s := range strings.SplitSeq(sigs, "\n") {
		l, err := parseLine(s)
		if err != nil {
			return Note{}, err
		}
		if _, ok := n.line(l.Name, l.KeyID); ok {
			return Note{}, ErrMalformed
		}
		n.Lines = append(n.Lines, l)
	}
	return n, nil
}

// parseCheckpoint parses the text of a checkpoint (three lines, each with its newline) of the expected origin.
func parseCheckpoint(text, origin string) (Checkpoint, error) {
	_, rest, _ := strings.Cut(text, "\n")
	num, b64, _ := strings.Cut(rest, "\n")
	size, err := strconv.ParseUint(num, 10, 64)
	if err != nil {
		return Checkpoint{}, ErrMalformed
	}
	root, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(root) != crypto.HashSize {
		return Checkpoint{}, ErrMalformed
	}
	c := Checkpoint{Origin: origin, Size: size, Root: Hash(root)}
	if c.Check() != nil || string(c.Text()) != text { // the origin, the number of lines and the only encoding of each
		return Checkpoint{}, ErrMalformed
	}
	return c, nil
}

// parseLine parses a signature line without its newline.
func parseLine(s string) (Line, error) {
	s, ok := strings.CutPrefix(s, linePrefix)
	if !ok {
		return Line{}, ErrMalformed
	}
	name, b64, _ := strings.Cut(s, " ")
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) <= keyIDSize {
		return Line{}, ErrMalformed
	}
	if !crypto.ValidNoteName(name) || base64.StdEncoding.EncodeToString(raw) != b64 {
		return Line{}, ErrMalformed
	}
	return Line{Name: name, KeyID: KeyID(raw[:keyIDSize]), Sig: raw[keyIDSize:]}, nil
}

// line returns the signature line of a name and key ID; ParseNote admits at most one.
func (n Note) line(name string, id KeyID) (Line, bool) {
	i := slices.IndexFunc(n.Lines, func(l Line) bool { return l.Name == name && l.KeyID == id })
	if i < 0 {
		return Line{}, false
	}
	return n.Lines[i], true
}

// CheckLog checks the log key's line (CO-4, LK-4): signed reports whether the note has one. A line of the key that does
// not verify makes the whole note ErrMalformed, and so does a key that is no log key of the origin (LK-1: type 0x01,
// named like the origin).
func (n Note) CheckLog(key VerifierKey) (signed bool, err error) {
	if key.key.Type() != crypto.NoteEd25519 || key.key.Name() != n.Origin {
		return false, ErrMalformed
	}
	l, ok := n.line(key.key.Name(), key.id)
	if !ok {
		return false, nil
	}
	if _, err := key.key.Verify(n.Checkpoint, l.Sig); err != nil {
		return false, ErrMalformed
	}
	return true, nil
}
