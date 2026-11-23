package importer

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"io"

	"github.com/WayneNani/symbolon/core/crypto"
)

// KeePass KDBX 3.1 and 4.x containers (IE-17): header, key derivation, payload decryption and decompression, the
// inner header of KDBX 4. The XML document is read in kdbxxml.go.

var kdbxSignature = []byte{0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5}

// Limits of a KDBX file (IE-8).
const (
	MaxKDBXHeader   = 1 << 20
	MaxKDBXFields   = 256
	MaxKDBXXML      = 128 << 20
	MaxKDBXBinaries = 10_000
)

// KDBX header field identifiers.
const (
	kdbxEnd         = 0
	kdbxComment3    = 1 // KDBX 3: Comment (ignored)
	kdbxCipher      = 2
	kdbxCompression = 3
	kdbxMasterSeed  = 4
	kdbxSeed3       = 5 // KDBX 3: TransformSeed
	kdbxRounds3     = 6 // KDBX 3: TransformRounds
	kdbxIV          = 7
	kdbxStreamKey3  = 8  // KDBX 3: ProtectedStreamKey
	kdbxStartBytes3 = 9  // KDBX 3: StreamStartBytes
	kdbxStreamID3   = 10 // KDBX 3: InnerRandomStreamID
	kdbxKDF         = 11 // KDBX 4: KdfParameters
	kdbxCustom      = 12 // KDBX 4: PublicCustomData (ignored)
	innerStreamID   = 1
	innerStreamKey  = 2
	innerBinary     = 3
)

// KDF identifiers of KDBX 4.
var (
	kdbxAESKDF   = [16]byte{0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea}
	kdbxArgon2d  = [16]byte{0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c}
	kdbxArgon2id = [16]byte{0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6}
)

// kdbxReader reads little-endian values; a read past the end marks it as failed.
type kdbxReader struct {
	b   []byte
	pos int
	bad bool
}

func (r *kdbxReader) take(n int) []byte {
	if n > len(r.b)-r.pos {
		r.bad = true
		return nil
	}
	v := r.b[r.pos : r.pos+n : r.pos+n]
	r.pos += n
	return v
}

func (r *kdbxReader) u8() byte { return append(r.take(1), 0)[0] }

func (r *kdbxReader) u16() uint16 { return binary.LittleEndian.Uint16(append(r.take(2), 0, 0)) }

func (r *kdbxReader) u32() uint32 { return binary.LittleEndian.Uint32(append(r.take(4), 0, 0, 0, 0)) }

// i32 reads a signed 32-bit length; a negative length fails the reader.
func (r *kdbxReader) i32() int {
	n := int32(r.u32()) //nolint:gosec // G115: KDBX lengths are signed 32-bit values
	if n < 0 {
		r.bad = true
		return 0
	}
	return int(n)
}

// kdbxHeader is the outer header of KDBX 3.1 and 4.
type kdbxHeader struct {
	wide       bool // KDBX 4: 32-bit field sizes, HMAC block stream, inner header
	raw        []byte
	fields     map[byte][]byte
	cipher     [16]byte
	compressed bool
	seed       []byte
	iv         []byte
}

func parseKDBX(data []byte, o *Options, r *Result) error {
	if !bytes.HasPrefix(data, kdbxSignature) {
		return ErrFormat
	}
	if !o.UsePassword {
		if o.KeyFile == nil {
			return ErrNeedPassword
		}
	}
	rd := &kdbxReader{b: data, pos: 8}
	minor := rd.u16()
	major := rd.u16()
	if rd.bad {
		return ErrFormat
	}
	h := &kdbxHeader{fields: map[byte][]byte{}}
	switch major {
	case 3:
		if minor < 1 {
			return ErrUnsupported
		}
	case 4:
		h.wide = true
	default:
		return ErrUnsupported
	}
	if err := h.read(rd); err != nil {
		return err
	}
	composite, err := compositeKey(o)
	if err != nil {
		return err
	}
	var doc *kdbxDoc
	if h.wide {
		doc, err = h.open4(rd, composite, o)
	} else {
		doc, err = h.open3(rd.b[rd.pos:], composite, o)
	}
	if err != nil {
		return err
	}
	return doc.items(r, o)
}

// read reads the header fields up to the end field (sizes are 32-bit in KDBX 4, 16-bit in KDBX 3). Field ids are
// bytes and may not repeat, so a header has at most 256 fields.
func (h *kdbxHeader) read(rd *kdbxReader) error {
	for {
		id := rd.u8()
		var n int
		if h.wide {
			n = rd.i32()
		} else {
			n = int(rd.u16())
		}
		if n > MaxKDBXHeader {
			return ErrTooLarge
		}
		v := rd.take(n)
		if rd.bad {
			return ErrFormat
		}
		if id == kdbxEnd {
			h.raw = rd.b[:rd.pos]
			return h.common()
		}
		if _, dup := h.fields[id]; dup {
			return ErrFormat
		}
		h.fields[id] = v
	}
}

// common checks the fields both versions share.
func (h *kdbxHeader) common() error {
	if len(h.fields[kdbxCipher]) != 16 {
		return ErrFormat
	}
	copy(h.cipher[:], h.fields[kdbxCipher])
	switch h.cipher {
	case crypto.KDBXCipherAES256, crypto.KDBXCipherChaCha20:
	default:
		return ErrUnsupported // Twofish and unknown ciphers
	}
	c := h.fields[kdbxCompression]
	if len(c) != 4 {
		return ErrFormat
	}
	switch binary.LittleEndian.Uint32(c) {
	case 0:
	case 1:
		h.compressed = true
	default:
		return ErrUnsupported
	}
	h.seed = h.fields[kdbxMasterSeed] // its size is checked by crypto.KDBXKeys
	h.iv = h.fields[kdbxIV]
	return nil
}

// compositeKey builds the composite key from the password and the key file (IE-17).
func compositeKey(o *Options) (crypto.Secret, error) {
	var kf crypto.Secret
	if o.KeyFile != nil {
		if len(o.KeyFile) > MaxKeyFile {
			return nil, ErrTooLarge
		}
		k, err := keyFileKey(o.KeyFile)
		if err != nil {
			return nil, err
		}
		kf = k
	}
	return crypto.KDBXCompositeKey(o.Password, o.UsePassword, kf), nil
}

// open4 derives the keys of a KDBX 4 file, checks the header hash and HMAC, reads the HMAC block stream, decrypts,
// decompresses and reads the inner header.
func (h *kdbxHeader) open4(rd *kdbxReader, composite crypto.Secret, o *Options) (*kdbxDoc, error) {
	sum := rd.take(32)
	mac := rd.take(32)
	if rd.bad {
		return nil, ErrFormat
	}
	want := crypto.Hash(h.raw)
	if crypto.EqualMAC(sum, want[:]) != nil {
		return nil, ErrFormat
	}
	for id := range h.fields {
		if !kdbx4Field(id) {
			return nil, ErrFormat
		}
	}
	transformed, err := kdf4(h.fields[kdbxKDF], composite, o)
	if err != nil {
		return nil, err
	}
	cipherKey, hmacBase, err := crypto.KDBXKeys(h.seed, transformed)
	if err != nil {
		return nil, ErrFormat // a master seed that is not 32 bytes
	}
	if crypto.EqualMAC(crypto.KDBXHeaderMAC(hmacBase, h.raw), mac) != nil {
		return nil, ErrPassword
	}
	ct, err := hmacBlocks(rd, hmacBase)
	if err != nil {
		return nil, err
	}
	pt, err := crypto.KDBXDecrypt(h.cipher, cipherKey, h.iv, ct)
	if err != nil {
		return nil, ErrFormat
	}
	pt, err = h.decompress(pt)
	if err != nil {
		return nil, err
	}
	return inner4(pt)
}

// kdbx4Field reports whether id is a field of the KDBX 4 outer header.
func kdbx4Field(id byte) bool {
	switch id {
	case kdbxCipher, kdbxCompression, kdbxMasterSeed, kdbxIV, kdbxKDF, kdbxCustom:
		return true
	}
	return false
}

// hmacBlocks reads the HMAC block stream of KDBX 4; every block's MAC is checked before its data is used.
func hmacBlocks(rd *kdbxReader, hmacBase crypto.Secret) ([]byte, error) {
	var out bytes.Buffer
	for index := uint64(0); ; index++ {
		mac := rd.take(32)
		data := rd.take(rd.i32()) // a truncated block leaves mac or data short: its MAC check fails
		if crypto.EqualMAC(crypto.KDBXBlockMAC(hmacBase, index, data), mac) != nil {
			return nil, ErrFormat
		}
		if len(data) == 0 {
			return out.Bytes(), nil
		}
		out.Write(data)
	}
}

// decompress gunzips the payload if the header says so, reading at most MaxKDBXXML bytes (IE-8).
func (h *kdbxHeader) decompress(pt []byte) ([]byte, error) {
	if !h.compressed {
		return pt, nil
	}
	return gunzip(pt, MaxKDBXXML)
}

// gunzip decompresses at most limit bytes; more is ErrTooLarge (a gzip bomb ends at the limit).
func gunzip(b []byte, limit int64) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, ErrFormat
	}
	out, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err != nil {
		return nil, ErrFormat
	}
	if int64(len(out)) > limit {
		return nil, ErrTooLarge
	}
	return out, nil
}

// kdf4 reads the KDF parameters (a variant dictionary) and derives the transformed key.
func kdf4(raw []byte, composite crypto.Secret, o *Options) (crypto.Secret, error) {
	vd, err := variantDict(raw)
	if err != nil {
		return nil, err
	}
	var id [16]byte
	if len(vd.bytes("$UUID")) != 16 {
		return nil, ErrFormat
	}
	copy(id[:], vd.bytes("$UUID"))
	switch id {
	case kdbxAESKDF:
		return aesKDF(composite, vd.bytes("S"), vd.u64("R"), o)
	case kdbxArgon2d:
		return argonKDBX(crypto.Argon2d, vd, composite, o)
	case kdbxArgon2id:
		return argonKDBX(crypto.Argon2id, vd, composite, o)
	}
	return nil, ErrUnsupported
}

// aesKDF checks the rounds against the hard and the confirmed limits and runs the AES-KDF.
func aesKDF(composite crypto.Secret, seed []byte, rounds uint64, o *Options) (crypto.Secret, error) {
	if rounds > crypto.MaxAESKDFRounds {
		return nil, ErrKDFLimit
	}
	if rounds > o.KDF.AESRounds {
		return nil, &NeedKDF{Cost: KDF{Kind: kdfAES, Iterations: rounds}}
	}
	k, err := crypto.KDBXAESKDF(composite, seed, rounds)
	if err != nil {
		return nil, ErrFormat
	}
	return k, nil
}

// argonKDBX runs Argon2 with the parameters of a KDBX 4 dictionary (memory in bytes, a multiple of 1 KiB).
func argonKDBX(v crypto.Argon2Variant, vd *vdict, composite crypto.Secret, o *Options) (crypto.Secret, error) {
	if vd.u32("V") != crypto.Argon2Version {
		return nil, ErrUnsupported
	}
	mem := vd.u64("M")
	if mem%1024 != 0 {
		return nil, ErrFormat
	}
	p, err := argonParams(v, vd.bytes("S"), mem/1024, vd.u64("I"), uint64(vd.u32("P")))
	if err != nil {
		return nil, err
	}
	p.Secret, p.AD = vd.bytes("K"), vd.bytes("A")
	if err := argonAllowed(p, o); err != nil {
		return nil, err
	}
	k, err := crypto.Argon2(*p, composite, crypto.KeySize) // checks the secret and data sizes too
	return k, kdfError(err)
}

// vdict is a KeePass variant dictionary: typed values by name.
type vdict struct {
	types  map[string]byte
	values map[string][]byte
}

// Variant dictionary value types.
const (
	vdUInt32 = 0x04
	vdUInt64 = 0x05
	vdBytes  = 0x42
)

// variantDict parses a variant dictionary (version 1.x; unknown names are kept and ignored).
func variantDict(b []byte) (*vdict, error) {
	rd := &kdbxReader{b: b}
	if rd.u16()>>8 != 1 {
		return nil, ErrUnsupported
	}
	vd := &vdict{types: map[string]byte{}, values: map[string][]byte{}}
	for range MaxKDBXFields {
		t := rd.u8()
		if t == 0 {
			return vd, vd.end(rd)
		}
		name := string(rd.take(rd.i32()))
		value := rd.take(rd.i32()) // a short entry fails the reader, which end reports
		if _, dup := vd.types[name]; dup {
			return nil, ErrFormat
		}
		vd.types[name], vd.values[name] = t, value
	}
	return nil, ErrTooLarge
}

// end checks that the dictionary ended inside its bytes.
func (vd *vdict) end(rd *kdbxReader) error {
	if rd.bad {
		return ErrFormat
	}
	return nil
}

// typed returns a value of the given type (nil if absent or of another type).
func (vd *vdict) typed(name string, t byte) []byte {
	if vd.types[name] != t {
		return nil
	}
	return vd.values[name]
}

func (vd *vdict) bytes(name string) []byte { return vd.typed(name, vdBytes) }

// u32 returns a UInt32 value (0 if absent, of another type or not 4 bytes long).
func (vd *vdict) u32(name string) uint32 {
	v := vd.typed(name, vdUInt32)
	if len(v) != 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(v)
}

// u64 returns a UInt64 value (0 if absent, of another type or not 8 bytes long).
func (vd *vdict) u64(name string) uint64 {
	v := vd.typed(name, vdUInt64)
	if len(v) != 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(v)
}

// inner4 reads the inner header of a KDBX 4 payload: the inner random stream and the binary pool.
func inner4(pt []byte) (*kdbxDoc, error) {
	rd := &kdbxReader{b: pt}
	doc := &kdbxDoc{}
	var streamID uint32
	var streamKey []byte
	for range MaxKDBXBinaries + 3 {
		id := rd.u8()
		v := rd.take(rd.i32())
		if rd.bad {
			return nil, ErrFormat
		}
		switch id {
		case kdbxEnd:
			return doc.start(rd.b[rd.pos:], streamID, streamKey)
		case innerStreamID:
			streamID = binary.LittleEndian.Uint32(append(v, 0, 0, 0, 0))
		case innerStreamKey:
			streamKey = v
		case innerBinary:
			if len(v) < 1 {
				return nil, ErrFormat
			}
			doc.binaries = append(doc.binaries, v[1:]) // the flag byte says "protected in memory" only
		default:
			return nil, ErrFormat
		}
	}
	return nil, ErrTooLarge
}

// open3 derives the key of a KDBX 3.1 file, decrypts, checks the stream start bytes (a wrong key fails here),
// reads the hashed block stream and decompresses.
func (h *kdbxHeader) open3(payload []byte, composite crypto.Secret, o *Options) (*kdbxDoc, error) {
	for id := range h.fields {
		if !kdbx3Field(id) {
			return nil, ErrFormat
		}
	}
	rounds := h.fields[kdbxRounds3]
	if len(rounds) != 8 {
		return nil, ErrFormat
	}
	transformed, err := aesKDF(composite, h.fields[kdbxSeed3], binary.LittleEndian.Uint64(rounds), o)
	if err != nil {
		return nil, err
	}
	cipherKey, _, err := crypto.KDBXKeys(h.seed, transformed)
	if err != nil {
		return nil, ErrFormat // a master seed that is not 32 bytes
	}
	pt, err := crypto.KDBXDecrypt(h.cipher, cipherKey, h.iv, payload)
	if err == crypto.ErrAuth {
		return nil, ErrPassword // bad padding: wrong key
	}
	if err != nil {
		return nil, ErrFormat
	}
	start := h.fields[kdbxStartBytes3]
	if len(start) != 32 {
		return nil, ErrFormat
	}
	if len(pt) < 32 {
		return nil, ErrPassword
	}
	if crypto.EqualMAC(pt[:32], start) != nil {
		return nil, ErrPassword
	}
	body, err := hashedBlocks(pt[32:])
	if err != nil {
		return nil, err
	}
	body, err = h.decompress(body)
	if err != nil {
		return nil, err
	}
	sid := h.fields[kdbxStreamID3]
	if len(sid) != 4 {
		return nil, ErrFormat
	}
	doc := &kdbxDoc{headerHash: crypto.Hash(h.raw), v3: true}
	return doc.start(body, binary.LittleEndian.Uint32(sid), h.fields[kdbxStreamKey3])
}

// kdbx3Field reports whether id is a field of the KDBX 3.1 header.
func kdbx3Field(id byte) bool {
	switch id {
	case kdbxComment3, kdbxCipher, kdbxCompression, kdbxMasterSeed, kdbxSeed3, kdbxRounds3, kdbxIV, kdbxStreamKey3,
		kdbxStartBytes3, kdbxStreamID3:
		return true
	}
	return false
}

// hashedBlocks reads the hashed block stream of KDBX 3.1: (index, SHA-256, size, data) until a block of size 0.
func hashedBlocks(b []byte) ([]byte, error) {
	rd := &kdbxReader{b: b}
	var out bytes.Buffer
	for index := uint32(0); ; index++ {
		got := rd.u32()
		sum := rd.take(32)
		data := rd.take(rd.i32())
		if rd.bad {
			return nil, ErrFormat
		}
		if got != index {
			return nil, ErrFormat
		}
		if len(data) == 0 {
			return out.Bytes(), nil
		}
		want := crypto.Hash(data)
		if crypto.EqualMAC(sum, want[:]) != nil {
			return nil, ErrFormat
		}
		out.Write(data)
	}
}

// keyFileKey returns the 32-byte key of a KeePass key file: an XML key file (version 1.0 base64, version 2.0 hex
// with a hash check), 32 raw bytes, 64 hex digits, or the SHA-256 of any other file.
func keyFileKey(file []byte) (crypto.Secret, error) {
	if k, ok, err := xmlKeyFile(file); ok {
		return k, err
	}
	var hexKey []byte
	if len(file) == 64 {
		hexKey, _ = hex.DecodeString(string(file))
	}
	return crypto.KDBXKeyFileKey(file, hexKey), nil
}
