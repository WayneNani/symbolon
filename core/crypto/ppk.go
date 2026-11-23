package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: PuTTY PPK 2 derives its keys and MAC with SHA-1 (spec/11 IE-14)
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"math/big"
	"strconv"
	"strings"
)

// PuTTY private key files, versions 2 and 3 (spec/11 IE-14). A PPK file is parsed in two steps so that the caller
// can check the Argon2 parameters of a version 3 file against its own limits before deriving anything: ParsePPK
// reads the structure, Open checks the MAC, decrypts and checks the private key against the public key.

// MaxPPKFile bounds a PPK file (an 8192-bit RSA key takes about 7 KiB).
const MaxPPKFile = 64 << 10

const (
	ppkEncNone   = "none"
	ppkEncAES    = "aes256-cbc"
	ppkMACKeyV2  = "putty-private-key-file-mac-key"
	ppkV3KeySize = 80 // cipher key 32, IV 16, MAC key 32
)

// ErrPPK reports a PPK file that is malformed, of an unsupported version, algorithm or encryption, or whose MAC does
// not verify without a passphrase.
const ErrPPK Error = "crypto: unsupported or malformed PuTTY key file"

// PPKFile is a parsed, not yet opened PPK file.
type PPKFile struct {
	version    int
	algorithm  string
	encryption string
	comment    string
	public     []byte
	private    []byte
	kdf        *Argon2Params
	mac        []byte
}

// ParsePPK reads the structure of a PPK file of version 2 or 3 (lines separated by LF or CRLF).
func ParsePPK(data []byte) (*PPKFile, error) {
	if len(data) > MaxPPKFile {
		return nil, ErrSSHKeyLimit
	}
	r := &ppkLines{lines: strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")}
	f := &PPKFile{}
	first := r.header()
	switch first.name {
	case "PuTTY-User-Key-File-2":
		f.version = 2
	case "PuTTY-User-Key-File-3":
		f.version = 3
	default:
		return nil, ErrPPK
	}
	f.algorithm = first.value
	f.encryption = r.field("Encryption")
	f.comment = r.field("Comment")
	f.public = r.blob("Public-Lines")
	if f.version == 3 {
		f.kdf = r.kdf(f.encryption)
	}
	f.private = r.blob("Private-Lines")
	f.mac = r.hexField("Private-MAC")
	if !r.end() {
		return nil, ErrPPK
	}
	if !ppkEncryptionOK(f.encryption) {
		return nil, ErrPPK
	}
	return f, nil
}

func ppkEncryptionOK(e string) bool {
	switch e {
	case ppkEncNone, ppkEncAES:
		return true
	}
	return false
}

// Encrypted reports whether the file needs a passphrase.
func (f *PPKFile) Encrypted() bool { return f.encryption == ppkEncAES }

// KDF returns the Argon2 parameters of an encrypted version 3 file (nil otherwise).
func (f *PPKFile) KDF() *Argon2Params { return f.kdf }

// Comment returns the key comment.
func (f *PPKFile) Comment() string { return f.comment }

// Open checks the MAC, decrypts the private part with passphrase (ignored for an unencrypted file) and returns the
// key, after checking that the private key belongs to the public key and is of an allowed type (SA-2, SA-3).
// A wrong passphrase is ErrSSHPassphrase, a missing one ErrSSHPassphraseNeeded.
func (f *PPKFile) Open(passphrase []byte) (*SSHKey, error) {
	if !f.Encrypted() {
		passphrase = nil
	}
	if f.Encrypted() {
		if len(passphrase) == 0 {
			return nil, ErrSSHPassphraseNeeded
		}
	}
	cipherKey, iv, macKey, err := f.keys(passphrase)
	if err != nil {
		return nil, err
	}
	private := f.private
	if f.Encrypted() {
		private, err = AESCBCDecrypt(cipherKey, iv, f.private, false)
		if err != nil {
			return nil, ErrPPK
		}
	}
	if EqualMAC(f.macOf(macKey, private), f.mac) != nil {
		return nil, f.macError()
	}
	if err := ppkAlgorithm(f.algorithm, f.public); err != nil {
		return nil, err
	}
	return newSSHKey(ppkPrivate(f.algorithm, f.public, private, f.Encrypted()), false) // nil: ErrSSHKey
}

// macError is the error of a MAC mismatch: a wrong passphrase for an encrypted file, a damaged file otherwise.
func (f *PPKFile) macError() error {
	if f.Encrypted() {
		return ErrSSHPassphrase
	}
	return ErrPPK
}

// keys derives the cipher key, IV and MAC key.
func (f *PPKFile) keys(passphrase []byte) (cipherKey, iv, macKey []byte, err error) {
	if f.version == 2 {
		ck := append(ppkSHA1(0, passphrase), ppkSHA1(1, passphrase)...)
		m := sha1.Sum(append([]byte(ppkMACKeyV2), passphrase...)) //nolint:gosec // G401: PPK 2 format
		return ck[:KeySize], make([]byte, aesBlock), m[:], nil
	}
	if !f.Encrypted() {
		return nil, nil, nil, nil // version 3 without encryption: empty MAC key
	}
	k, err := Argon2(*f.kdf, passphrase, ppkV3KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	return k[:32], k[32:48], k[48:], nil
}

// ppkSHA1 is SHA-1(u32be(n) ‖ passphrase) (PPK 2 key derivation).
func ppkSHA1(n byte, passphrase []byte) []byte {
	s := sha1.Sum(append([]byte{0, 0, 0, n}, passphrase...)) //nolint:gosec // G401: PPK 2 format
	return s[:]
}

// macOf is the MAC over the algorithm, encryption, comment, public blob and (decrypted, padded) private blob:
// HMAC-SHA-1 for version 2, HMAC-SHA-256 for version 3.
func (f *PPKFile) macOf(key, private []byte) []byte {
	h := sha256.New
	if f.version == 2 {
		h = func() hash.Hash { return sha1.New() } //nolint:gosec // G401: PPK 2 format
	}
	m := hmac.New(h, key)
	m.Write(ppkMACData(f.algorithm, f.encryption, f.comment, f.public, private))
	return m.Sum(nil)
}

func ppkMACData(alg, enc, comment string, public, private []byte) []byte {
	var b []byte
	for _, v := range [][]byte{[]byte(alg), []byte(enc), []byte(comment), public, private} {
		b = sshString(b, v)
	}
	return b
}

// ppkAlgorithm checks that the public blob names the algorithm of the header line.
func ppkAlgorithm(alg string, public []byte) error {
	if string(newSSHReader(public).str()) != alg {
		return ErrPPK
	}
	return nil
}

// ppkPrivate builds the private key from the public and private blobs (nil if they do not form a key of an allowed
// type). An encrypted private blob may carry up to 15 bytes of padding.
func ppkPrivate(alg string, public, private []byte, padded bool) any {
	pub := newSSHReader(public)
	_ = pub.str() // the algorithm, checked by ppkAlgorithm
	priv := newSSHReader(private)
	var raw any
	switch alg {
	case SSHTypeEd25519:
		raw = ppkEd25519(pub, priv)
	case SSHTypeECDSA256, SSHTypeECDSA384, SSHTypeECDSA521:
		raw = ppkECDSA(alg, pub, priv)
	case SSHTypeRSA:
		raw = ppkRSA(pub, priv)
	}
	if !pub.done() {
		return nil
	}
	if !ppkRestOK(priv, padded) {
		return nil
	}
	return raw
}

// ppkRestOK accepts an exactly consumed private blob, or fewer than 16 bytes of padding of an encrypted one.
func ppkRestOK(r *sshReader, padded bool) bool {
	if !r.ok {
		return false
	}
	if padded {
		return len(r.b) < aesBlock
	}
	return len(r.b) == 0
}

// ppkMPInt reads an SSH mpint (RFC 4251 §5) as its magnitude: a negative number becomes another positive one,
// which no longer matches the public key and is refused there.
func ppkMPInt(r *sshReader) *big.Int { return new(big.Int).SetBytes(r.str()) }

func ppkEd25519(pub, priv *sshReader) any {
	pk := pub.str()
	le := priv.str() // the private scalar as an unsigned little-endian integer (PuTTY put_mp_le_unsigned)
	if len(le) > ed25519.SeedSize {
		return nil
	}
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, le)
	k := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(k.Public().(ed25519.PublicKey), pk) {
		return nil
	}
	return k
}

func ppkECDSA(alg string, pub, priv *sshReader) any {
	curves := map[string]elliptic.Curve{SSHTypeECDSA256: elliptic.P256(), SSHTypeECDSA384: elliptic.P384(),
		SSHTypeECDSA521: elliptic.P521()}
	c := curves[alg]
	_ = pub.str() // curve name, implied by the algorithm
	q := pub.str()
	d := ppkMPInt(priv)
	size := (c.Params().BitSize + 7) / 8
	if d.BitLen() > 8*size {
		return nil
	}
	k, err := ecdsa.ParseRawPrivateKey(c, d.FillBytes(make([]byte, size)))
	if err != nil {
		return nil
	}
	if !bytes.Equal(must(k.PublicKey.Bytes()), q) {
		return nil
	}
	return k
}

func ppkRSA(pub, priv *sshReader) any {
	e := ppkMPInt(pub)
	n := ppkMPInt(pub)
	d := ppkMPInt(priv)
	p := ppkMPInt(priv)
	q := ppkMPInt(priv)
	_ = ppkMPInt(priv) // iqmp, recomputed by Precompute
	if !e.IsInt64() {
		return nil // a value whose low bits would pass as a small exponent
	}
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}}
	if k.Validate() != nil {
		return nil
	}
	k.Precompute() // MarshalOpenSSH needs the CRT values
	return k       // the modulus size is checked by newSSHKey (SA-3)
}

// ppkLines reads the lines of a PPK file; a missing or malformed line marks it as failed.
type ppkLines struct {
	lines []string
	pos   int
	bad   bool
}

type ppkHeader struct{ name, value string }

func (r *ppkLines) header() ppkHeader {
	if r.pos >= len(r.lines) {
		return ppkHeader{} // an empty name matches no field
	}
	name, value, _ := strings.Cut(r.lines[r.pos], ": ") // without ": " the name is the whole line: no field
	r.pos++
	return ppkHeader{name, value}
}

func (r *ppkLines) field(name string) string {
	h := r.header()
	if h.name != name {
		r.bad = true
	}
	return h.value
}

// number reads a decimal field; anything else is 0, which no blob and no Argon2 parameter accepts.
func (r *ppkLines) number(name string) uint32 {
	n, _ := strconv.ParseUint(r.field(name), 10, 32)
	return uint32(n)
}

func (r *ppkLines) hexField(name string) []byte {
	b, err := hex.DecodeString(r.field(name))
	if err != nil {
		r.bad = true
	}
	return b
}

func (r *ppkLines) blob(name string) []byte {
	n := int(r.number(name))
	if r.pos+n > len(r.lines) {
		r.bad = true
		return nil
	}
	s := strings.Join(r.lines[r.pos:r.pos+n], "")
	r.pos += n
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		r.bad = true
	}
	return b
}

// kdf reads the Argon2 lines of an encrypted version 3 file.
func (r *ppkLines) kdf(encryption string) *Argon2Params {
	if encryption != ppkEncAES {
		return nil
	}
	p := &Argon2Params{}
	switch r.field("Key-Derivation") {
	case "Argon2d": // the zero value
	case "Argon2i":
		p.Variant = Argon2i
	case "Argon2id":
		p.Variant = Argon2id
	default:
		r.bad = true
	}
	p.Memory = r.number("Argon2-Memory")
	p.Iterations = r.number("Argon2-Passes")
	p.Parallelism = r.number("Argon2-Parallelism")
	p.Salt = r.hexField("Argon2-Salt")
	return p
}

// end reports whether every line was read without error; a trailing empty line is allowed.
func (r *ppkLines) end() bool {
	if r.bad {
		return false
	}
	rest := strings.Join(r.lines[r.pos:], "")
	return rest == ""
}

// MarshalPPK writes key as a PPK file of version 2 or 3, encrypted with passphrase if it is not empty (version 3
// with the Argon2 parameters kdf). It exists for tests and interoperability checks.
func MarshalPPK(key *SSHKey, comment string, passphrase []byte, version int, kdf *Argon2Params) (string, error) {
	alg := key.Type()
	public := key.PublicBlob()
	private := ppkPrivateBlob(key.priv)
	f := &PPKFile{version: version, algorithm: alg, encryption: ppkEncNone, comment: comment, public: public}
	if len(passphrase) > 0 {
		f.encryption = ppkEncAES
		f.kdf = ppkKDFOf(version, kdf)
		pad := (aesBlock - len(private)%aesBlock) % aesBlock // PuTTY pads to the block size with random bytes
		private = append(private, make([]byte, pad)...)
		_, _ = rand.Read(private[len(private)-pad:])
	}
	cipherKey, iv, macKey, err := f.keys(passphrase)
	if err != nil {
		return "", err
	}
	f.mac = f.macOf(macKey, private)
	f.private = private
	if f.Encrypted() {
		f.private = must(AESCBCEncrypt(cipherKey, iv, private, false))
	}
	return f.text(), nil
}

// ppkKDFOf returns the Argon2 parameters a file of the version carries (version 3 only).
func ppkKDFOf(version int, kdf *Argon2Params) *Argon2Params {
	if version == 3 {
		return kdf
	}
	return nil
}

func (f *PPKFile) text() string {
	var b strings.Builder
	b.WriteString("PuTTY-User-Key-File-" + strconv.Itoa(f.version) + ": " + f.algorithm + "\n")
	b.WriteString("Encryption: " + f.encryption + "\nComment: " + f.comment + "\n")
	ppkWriteBlob(&b, "Public-Lines", f.public)
	if f.kdf != nil {
		names := map[Argon2Variant]string{Argon2d: "Argon2d", Argon2i: "Argon2i", Argon2id: "Argon2id"}
		b.WriteString("Key-Derivation: " + names[f.kdf.Variant] + "\n")
		b.WriteString("Argon2-Memory: " + strconv.FormatUint(uint64(f.kdf.Memory), 10) + "\n")
		b.WriteString("Argon2-Passes: " + strconv.FormatUint(uint64(f.kdf.Iterations), 10) + "\n")
		b.WriteString("Argon2-Parallelism: " + strconv.FormatUint(uint64(f.kdf.Parallelism), 10) + "\n")
		b.WriteString("Argon2-Salt: " + hex.EncodeToString(f.kdf.Salt) + "\n")
	}
	ppkWriteBlob(&b, "Private-Lines", f.private)
	b.WriteString("Private-MAC: " + hex.EncodeToString(f.mac) + "\n")
	return b.String()
}

func ppkWriteBlob(b *strings.Builder, name string, blob []byte) {
	s := base64.StdEncoding.EncodeToString(blob)
	var lines []string
	for len(s) > 64 {
		lines = append(lines, s[:64])
		s = s[64:]
	}
	lines = append(lines, s)
	b.WriteString(name + ": " + strconv.Itoa(len(lines)) + "\n" + strings.Join(lines, "\n") + "\n")
}

// ppkPrivateBlob encodes the private part of a key as PuTTY does.
func ppkPrivateBlob(priv any) []byte {
	var b []byte
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		seed := bytes.TrimRight(k.Seed(), "\x00") // little-endian unsigned: no high zero bytes
		b = sshString(b, seed)
	case *ecdsa.PrivateKey:
		b = sshString(b, ppkMPIntBytes(must(k.Bytes())))
	default: // RSA: the only other type an SSHKey holds
		r, _ := priv.(*rsa.PrivateKey)
		for _, v := range []*big.Int{r.D, r.Primes[0], r.Primes[1], r.Precomputed.Qinv} {
			b = sshString(b, ppkMPIntBytes(v.Bytes()))
		}
	}
	return b
}

// ppkMPIntBytes returns the mpint encoding of a non-negative big-endian number.
func ppkMPIntBytes(b []byte) []byte {
	b = bytes.TrimLeft(b, "\x00")
	if len(b) > 0 {
		if b[0]&0x80 != 0 {
			return append([]byte{0}, b...)
		}
	}
	return b
}
