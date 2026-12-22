package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// NoteKeyType is a signature type of C2SP signed-note (spec/20 §9.2): the byte that enters the key ID and stands in
// front of the public key in a verifier key.
type NoteKeyType byte

// The signature types of the transparency log's checkpoints (spec/20 LK-1, CO-1).
const (
	// NoteEd25519 is the log key's signature over the checkpoint text (signed-note, LK-1).
	NoteEd25519 NoteKeyType = 0x01
	// NoteCosignEd25519 is a co-signer's timestamped Ed25519 signature (tlog-cosignature, "cosignature/v1").
	NoteCosignEd25519 NoteKeyType = 0x04
	// NoteCosignMLDSA44 is a co-signer's timestamped ML-DSA-44 signature (tlog-cosignature, CosignedSubtree).
	NoteCosignMLDSA44 NoteKeyType = 0x06
)

// Sizes and limits of the checkpoint signatures (spec/20 §9.2, §9.4).
const (
	// NoteSeedSize is the size of the seed of a NoteSigner of every type (Ed25519 seed or ML-DSA ξ).
	NoteSeedSize = 32
	// NoteMLDSAPublicKeySize is the size of the largest public key of a NoteKey (ML-DSA-44).
	NoteMLDSAPublicKeySize = mldsa.MLDSA44PublicKeySize
	// MaxNoteName bounds a key name and an origin: tlog-cosignature signs both behind a one-byte length.
	MaxNoteName = 255
	// maxNoteInt bounds a tree size and a co-signature time (CP-3): both are below 2^63.
	maxNoteInt = 1<<63 - 1
	// noteTimeSize is the size of the time in front of a co-signature.
	noteTimeSize = 8
)

// Checkpoint is a tree head of the transparency log (spec/20 §9.2): the origin of the log, its size and its root. It
// is the only thing a NoteSigner signs and a NoteKey verifies.
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   [HashSize]byte
}

// Text returns the note text of a checkpoint: origin, decimal size and base64 root, one line each (CP-2: no extension
// lines).
func (c Checkpoint) Text() []byte {
	return fmt.Appendf(nil, "%s\n%d\n%s\n", c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root[:]))
}

// Check returns ErrMalformed unless the origin is a valid name (ValidNoteName), the size is below 2^63 and an empty
// tree has the empty root (CP-3).
func (c Checkpoint) Check() error {
	if !ValidNoteName(c.Origin) || c.Size > maxNoteInt {
		return ErrMalformed
	}
	if c.Size == 0 && c.Root != Hash() {
		return ErrMalformed
	}
	return nil
}

// ValidNoteName reports whether name can be a key name or an origin (signed-note, tlog-cosignature): 1 to MaxNoteName
// bytes of valid UTF-8 without control characters (below U+0020), Unicode spaces and "+".
func ValidNoteName(name string) bool {
	if name == "" || len(name) > MaxNoteName {
		return false
	}
	return utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return r < 0x20 || r == '+' || unicode.IsSpace(r)
	})
}

// NoteKey is a validated public key that verifies checkpoint signatures of one name and type.
type NoteKey struct {
	name   string
	typ    NoteKeyType
	pub    []byte
	verify func(m, sig []byte) bool
}

// NewNoteKey validates a public key: ErrMalformed for an invalid name; ErrPublicKey for an unknown type, an Ed25519 key
// that is not a canonical point or of small order (BV-2) or an ML-DSA-44 key that does not decode.
func NewNoteKey(name string, typ NoteKeyType, pub []byte) (*NoteKey, error) {
	if !ValidNoteName(name) {
		return nil, ErrMalformed
	}
	k := &NoteKey{name: name, typ: typ, pub: bytes.Clone(pub)}
	switch typ {
	case NoteEd25519, NoteCosignEd25519:
		pk, err := parseEd25519(k.pub)
		if err != nil {
			return nil, err
		}
		k.verify = func(m, sig []byte) bool { return verifyEd25519(pk, m, sig) }
	case NoteCosignMLDSA44:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), k.pub)
		if err != nil {
			return nil, ErrPublicKey
		}
		k.verify = func(m, sig []byte) bool { return verifyMLDSA(pk, m, sig, "") } // CO-3: the empty context
	default:
		return nil, ErrPublicKey
	}
	return k, nil
}

// Name returns the key name.
func (k *NoteKey) Name() string { return k.name }

// Type returns the signature type.
func (k *NoteKey) Type() NoteKeyType { return k.typ }

// Bytes returns a copy of the public key (without the type byte).
func (k *NoteKey) Bytes() []byte { return bytes.Clone(k.pub) }

// Verify checks a signature over c (CO-3) and returns its time, 0 for NoteEd25519. sig is what follows the key ID in a
// signature line: the bare signature for NoteEd25519, u64be(time) ‖ signature for the co-signature types. Every
// failure is ErrSignature, also a time of 2^63 or more, an invalid checkpoint, and a log key of another origin.
func (k *NoteKey) Verify(c Checkpoint, sig []byte) (uint64, error) {
	var time uint64
	if k.typ != NoteEd25519 {
		if len(sig) < noteTimeSize {
			return 0, ErrSignature
		}
		time, sig = binary.BigEndian.Uint64(sig), sig[noteTimeSize:]
	}
	m, err := k.message(c, time)
	if err != nil {
		return 0, ErrSignature
	}
	if !k.verify(m, sig) {
		return 0, ErrSignature
	}
	return time, nil
}

// message returns the signed bytes of c at time for the key's type (LK-2, CO-3): the checkpoint text;
// "cosignature/v1\ntime <t>\n" and the text; or CosignedSubtree with start 0 and end = size. ErrMalformed for an
// invalid checkpoint, a time of 2^63 or more, and for a log key whose name is not the origin (LK-1) or that is given a
// time (its signature has none).
func (k *NoteKey) message(c Checkpoint, time uint64) ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	if time > maxNoteInt {
		return nil, ErrMalformed
	}
	switch k.typ {
	case NoteEd25519:
		if k.name != c.Origin || time != 0 {
			return nil, ErrMalformed
		}
		return c.Text(), nil
	case NoteCosignEd25519:
		return append(fmt.Appendf(nil, "cosignature/v1\ntime %d\n", time), c.Text()...), nil
	default: // NoteCosignMLDSA44, NewNoteKey admits no other type
		m := appendLen8([]byte("subtree/v1\n\x00"), k.name)
		m = binary.BigEndian.AppendUint64(m, time)
		m = appendLen8(m, c.Origin)
		m = binary.BigEndian.AppendUint64(m, 0) // start
		m = binary.BigEndian.AppendUint64(m, c.Size)
		return append(m, c.Root[:]...), nil
	}
}

// appendLen8 appends a valid name (at most MaxNoteName bytes) behind its length as one byte.
func appendLen8(b []byte, name string) []byte {
	return append(append(b, byte(len(name))), name...) //nolint:gosec // G115: at most 255 (ValidNoteName)
}

// NoteSigner signs checkpoints with the private key of a NoteKey, and nothing else (LK-2): Sign takes a Checkpoint, not
// bytes. It is never printed: String, GoString and Format return Redacted.
type NoteSigner struct {
	key *NoteKey
	ed  ed25519.PrivateKey // NoteEd25519, NoteCosignEd25519
	ml  *mldsa.PrivateKey  // NoteCosignMLDSA44
}

// NewNoteSigner builds the signer of a name and type from a seed of NoteSeedSize bytes (ErrKeySize otherwise), which
// must serve no other type or purpose. Errors otherwise as NewNoteKey.
func NewNoteSigner(name string, typ NoteKeyType, seed Secret) (*NoteSigner, error) {
	if len(seed) != NoteSeedSize {
		return nil, ErrKeySize
	}
	s := &NoteSigner{}
	var pub []byte
	Erase(func() { // MH-1: the private key is expanded inside; NewNoteKey copies the public key outside
		if typ == NoteCosignMLDSA44 {
			s.ml = must(mldsa.NewPrivateKey(mldsa.MLDSA44(), seed))
			pub = s.ml.PublicKey().Bytes()
			return
		}
		s.ed = ed25519.NewKeyFromSeed(seed)
		pub = s.ed.Public().(ed25519.PublicKey)
	})
	k, err := NewNoteKey(name, typ, pub)
	if err != nil {
		return nil, err
	}
	s.key = k
	return s, nil
}

// Key returns the public key.
func (s *NoteSigner) Key() *NoteKey { return s.key }

// Sign signs c and returns what follows the key ID in a signature line (see NoteKey.Verify). A co-signature states time
// (seconds since 1970, below 2^63); a log signature has none, its time must be 0. ErrMalformed for an invalid checkpoint
// or time and for a log key whose name is not the origin (LK-1). ML-DSA signing is hedged (randomised).
func (s *NoteSigner) Sign(c Checkpoint, time uint64) ([]byte, error) {
	m, err := s.key.message(c, time)
	if err != nil {
		return nil, err
	}
	sig := s.sign(m)
	if s.key.typ == NoteEd25519 {
		return sig, nil
	}
	return append(binary.BigEndian.AppendUint64(nil, time), sig...), nil
}

// sign returns the bare signature of m. Signing runs inside Erase (MH-1), the signature is allocated outside (MH-2).
func (s *NoteSigner) sign(m []byte) []byte {
	if s.ml != nil {
		sig := make([]byte, mldsa.MLDSA44SignatureSize)
		Erase(func() { copy(sig, must(s.ml.Sign(nil, m, &mldsa.Options{}))) }) // CO-3: the empty context
		return sig
	}
	sig := make([]byte, ed25519.SignatureSize)
	Erase(func() { copy(sig, ed25519.Sign(s.ed, m)) })
	return sig
}

// String returns Redacted.
func (NoteSigner) String() string { return Redacted }

// GoString returns Redacted.
func (NoteSigner) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (NoteSigner) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }
