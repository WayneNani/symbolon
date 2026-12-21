package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH keys (spec/09-ssh-agent.md). This file and sshsig.go (SSHSIG of the updates, spec/16) are the only places that
// use golang.org/x/crypto/ssh (depguard): parsing and generating private keys, the limits for hostile key data
// (SA-3), signing, the verification of session-bind signatures (SA-12) and the classification of sign requests (SA-14).

// Limits for key data from the vault (SA-3). A writer of the vault can put any bytes into an ssh-key item; these
// bounds keep parsing one key below a few seconds of CPU and a few kilobytes of memory.
const (
	// MaxSSHKeyData bounds the private key text (OpenSSH or PEM) before it is decoded.
	MaxSSHKeyData = 16 << 10
	// MaxSSHBcryptRounds bounds the bcrypt KDF rounds of a passphrase-protected OpenSSH key (OpenSSH uses 16).
	MaxSSHBcryptRounds = 1024
	// MinSSHRSABits and MaxSSHRSABits bound the RSA modulus.
	MinSSHRSABits = 2048
	MaxSSHRSABits = 8192
	// MaxSSHSessionID bounds an SSH session identifier (a hash output, at most SHA-512).
	MaxSSHSessionID = 64
	// MaxSSHUser bounds the user name of a userauth request.
	MaxSSHUser = 256
	// MaxSSHNamespace bounds an SSHSIG namespace.
	MaxSSHNamespace = 64
	// MaxSSHPublicKey bounds an encoded public key, host key or host certificate.
	MaxSSHPublicKey = 8 << 10
	// MaxSSHSignData bounds the data of one sign request.
	MaxSSHSignData = 16 << 10
)

// Key kinds of GenerateSSHKey (SA-2).
const (
	SSHKindEd25519 = "ed25519"
	SSHKindECDSA   = "ecdsa"
	SSHKindRSA     = "rsa"
)

// Key types and signature algorithms (RFC 4253, RFC 5656, RFC 8332, RFC 8709).
const (
	SSHTypeEd25519   = "ssh-ed25519"
	SSHTypeECDSA256  = "ecdsa-sha2-nistp256"
	SSHTypeECDSA384  = "ecdsa-sha2-nistp384"
	SSHTypeECDSA521  = "ecdsa-sha2-nistp521"
	SSHTypeRSA       = "ssh-rsa" // also the name of the RSA signature algorithm with SHA-1
	SSHAlgRSASHA256  = "rsa-sha2-256"
	SSHAlgRSASHA512  = "rsa-sha2-512"
	sshRSAGenBits    = 4096
	sshMagicOpenSSH  = "openssh-key-v1\x00"
	sshPEMOpenSSH    = "OPENSSH PRIVATE KEY"
	sshKDFNone       = "none"
	sshKDFBcrypt     = "bcrypt"
	sshMsgUserauth   = 50
	sshServiceConn   = "ssh-connection"
	sshMethodPK      = "publickey"
	sshMethodHostPK  = "publickey-hostbound-v00@openssh.com"
	sshSigMagic      = "SSHSIG"
	sshSigHashSHA256 = "sha256"
	sshSigHashSHA512 = "sha512"
)

// SSH errors. Messages never contain key material.
const (
	// ErrSSHKey reports key data that is malformed, of an unsupported type or inconsistent (a public half that does
	// not belong to the private key).
	ErrSSHKey Error = "crypto: unsupported or malformed SSH key"
	// ErrSSHKeyLimit reports key data beyond the limits of SA-3 (size, bcrypt rounds, RSA modulus).
	ErrSSHKeyLimit Error = "crypto: SSH key exceeds a limit"
	// ErrSSHPassphraseNeeded reports a passphrase-protected key opened without a passphrase.
	ErrSSHPassphraseNeeded Error = "crypto: SSH key needs a passphrase" //nolint:gosec // G101: an error message
	// ErrSSHPassphrase reports a wrong passphrase.
	ErrSSHPassphrase Error = "crypto: wrong SSH key passphrase" //nolint:gosec // G101: an error message
	// ErrSSHAlgorithm reports a signature algorithm that does not fit the key.
	ErrSSHAlgorithm Error = "crypto: SSH signature algorithm not allowed for this key"
	// ErrSSHBind reports a session-bind whose host key, session identifier or signature is not acceptable.
	ErrSSHBind Error = "crypto: invalid SSH session binding"
	// ErrSSHSignData reports sign data that is neither a userauth request nor an SSHSIG blob (SA-14).
	ErrSSHSignData Error = "crypto: SSH sign data not recognised"
)

// SSHKey is a parsed SSH private key of an allowed type. It prints as Redacted.
type SSHKey struct {
	priv      any // ed25519.PrivateKey, *ecdsa.PrivateKey or *rsa.PrivateKey
	signer    ssh.AlgorithmSigner
	encrypted bool
}

// String returns Redacted.
func (*SSHKey) String() string { return Redacted }

// GoString returns Redacted.
func (*SSHKey) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (*SSHKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// GenerateSSHKey creates a key of a kind: Ed25519, ECDSA P-256 or RSA 4096 (SA-2).
func GenerateSSHKey(kind string) (*SSHKey, error) {
	switch kind {
	case SSHKindEd25519:
		_, k, _ := ed25519.GenerateKey(rand.Reader) // crypto/rand never fails (Go >= 1.24)
		return newSSHKey(k, false)
	case SSHKindECDSA:
		return newSSHKey(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), false)
	case SSHKindRSA:
		return newSSHKey(must(rsa.GenerateKey(rand.Reader, sshRSAGenBits)), false)
	}
	return nil, ErrSSHKey
}

// ParseSSHPrivateKey parses an OpenSSH private key (unencrypted or bcrypt-protected) or an unencrypted PEM key
// (PKCS#1, PKCS#8, SEC1) within the limits of SA-3. The size is checked before decoding, the bcrypt rounds and the
// size of an embedded RSA public key before decryption. The public key is always derived from the private key.
func ParseSSHPrivateKey(data, passphrase []byte) (*SSHKey, error) {
	if len(data) > MaxSSHKeyData {
		return nil, ErrSSHKeyLimit
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, ErrSSHKey
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrSSHKey
	}
	if block.Type == sshPEMOpenSSH {
		return parseOpenSSHKey(data, block.Bytes, passphrase)
	}
	return parsePEMKey(data, block)
}

// parsePEMKey parses an unencrypted PKCS#1, PKCS#8 or SEC1 key (x/crypto accepts no other PEM type). Legacy PEM
// encryption (Proc-Type, DEK-Info headers) is not supported (SA-4).
func parsePEMKey(data []byte, block *pem.Block) (*SSHKey, error) {
	if len(block.Headers) != 0 {
		return nil, ErrSSHKey
	}
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, ErrSSHKey
	}
	return newSSHKey(raw, false)
}

// parseOpenSSHKey checks the clear header of an OpenSSH key, then decrypts and parses it.
func parseOpenSSHKey(data, body, passphrase []byte) (*SSHKey, error) {
	kdf, err := openSSHHeader(body)
	if err != nil {
		return nil, err
	}
	if kdf == sshKDFNone {
		raw, err := ssh.ParseRawPrivateKey(data)
		if err != nil {
			return nil, ErrSSHKey
		}
		return newSSHKey(raw, false)
	}
	if len(passphrase) == 0 {
		return nil, ErrSSHPassphraseNeeded
	}
	raw, err := ssh.ParseRawPrivateKeyWithPassphrase(data, passphrase)
	if errors.Is(err, x509.IncorrectPasswordError) {
		return nil, ErrSSHPassphrase
	}
	if err != nil {
		return nil, ErrSSHKey
	}
	return newSSHKey(raw, true)
}

// openSSHHeader reads the clear part of an openssh-key-v1 container (PROTOCOL.key) and returns its KDF name. It
// checks the embedded public key (type, RSA size) and the bcrypt rounds, so that a hostile key costs no bcrypt run
// beyond the limits.
func openSSHHeader(body []byte) (string, error) {
	if !bytes.HasPrefix(body, []byte(sshMagicOpenSSH)) {
		return "", ErrSSHKey
	}
	r := newSSHReader(body[len(sshMagicOpenSSH):])
	_ = r.str() // cipher name (checked by the decryption)
	kdf := string(r.str())
	opts := r.str()
	_ = r.u32() // number of keys (exactly one, checked by the parser)
	pub := r.str()
	_ = r.str() // private section
	if !r.done() {
		return "", ErrSSHKey
	}
	if _, err := parseSSHPublic(pub); err != nil {
		return "", err
	}
	switch kdf {
	case sshKDFNone:
		return kdf, nil
	case sshKDFBcrypt:
		return kdf, checkBcryptOptions(opts)
	}
	return "", ErrSSHKey
}

// checkBcryptOptions bounds the rounds of the bcrypt KDF options {string salt, uint32 rounds}.
func checkBcryptOptions(opts []byte) error {
	r := newSSHReader(opts)
	_ = r.str() // salt
	rounds := r.u32()
	if !r.done() {
		return ErrSSHKey
	}
	if rounds > MaxSSHBcryptRounds {
		return ErrSSHKeyLimit
	}
	return nil
}

// newSSHKey checks a parsed private key and wraps it.
func newSSHKey(raw any, encrypted bool) (*SSHKey, error) {
	priv, err := checkPrivate(raw)
	if err != nil {
		return nil, err
	}
	signer, _ := must(ssh.NewSignerFromKey(priv)).(ssh.AlgorithmSigner) // every x/crypto signer is one
	return &SSHKey{priv: priv, signer: signer, encrypted: encrypted}, nil
}

// checkPrivate accepts Ed25519, ECDSA on P-256, P-384, P-521 and RSA of 2048 to 8192 bits. An Ed25519 key is
// rebuilt from its seed: the OpenSSH format stores the public half next to the seed, and a key whose stored half
// differs would present one identity and sign with another.
func checkPrivate(raw any) (any, error) {
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		return checkEd25519(*k)
	case ed25519.PrivateKey:
		return checkEd25519(k)
	case *ecdsa.PrivateKey:
		return k, checkCurve(k.Curve)
	case *rsa.PrivateKey:
		return k, rsaBitsOK(k.N.BitLen())
	}
	return nil, ErrSSHKey
}

func checkEd25519(k ed25519.PrivateKey) (any, error) {
	d := ed25519.NewKeyFromSeed(k.Seed())
	if !bytes.Equal(d, k) {
		return nil, ErrSSHKey
	}
	return d, nil
}

func checkCurve(c elliptic.Curve) error {
	switch c {
	case elliptic.P256(), elliptic.P384(), elliptic.P521():
		return nil
	}
	return ErrSSHKey
}

func rsaBitsOK(bits int) error {
	if bits < MinSSHRSABits {
		return ErrSSHKeyLimit
	}
	if bits > MaxSSHRSABits {
		return ErrSSHKeyLimit
	}
	return nil
}

// parseSSHPublic parses a public key blob of an allowed type (no certificates).
func parseSSHPublic(blob []byte) (ssh.PublicKey, error) {
	if len(blob) > MaxSSHPublicKey {
		return nil, ErrSSHKeyLimit
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, ErrSSHKey
	}
	return pub, checkSSHPublic(pub)
}

// checkSSHPublic accepts the key types of SA-2; an RSA key must have 2048 to 8192 bits.
func checkSSHPublic(pub ssh.PublicKey) error {
	switch pub.Type() {
	case SSHTypeEd25519, SSHTypeECDSA256, SSHTypeECDSA384, SSHTypeECDSA521:
		return nil
	case SSHTypeRSA:
		k, _ := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey) // the type says so
		return rsaBitsOK(k.N.BitLen())
	}
	return ErrSSHKey
}

// CheckSSHPublicKey reports whether blob is the wire encoding of an allowed public key (no certificate).
func CheckSSHPublicKey(blob []byte) error {
	_, err := parseSSHPublic(blob)
	return err
}

// SSHPublicKeyType returns the type of an allowed public key blob (ssh-ed25519, ecdsa-sha2-nistp256/384/521, ssh-rsa;
// no certificate).
func SSHPublicKeyType(blob []byte) (string, error) {
	pub, err := parseSSHPublic(blob)
	if err != nil {
		return "", err
	}
	return pub.Type(), nil
}

// SSHFingerprint returns the SHA256 fingerprint ("SHA256:…", as ssh-keygen -l) of an allowed public key blob.
func SSHFingerprint(blob []byte) (string, error) {
	pub, err := parseSSHPublic(blob)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(pub), nil
}

// ParseSSHAuthorizedKey parses one authorized_keys line without options ("type base64 [comment]") of an allowed
// key type and returns the key blob and the comment.
func ParseSSHAuthorizedKey(line string) ([]byte, string, error) {
	if len(line) > MaxSSHKeyData {
		return nil, "", ErrSSHKeyLimit
	}
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, "", ErrSSHKey
	}
	if len(options) != 0 {
		return nil, "", ErrSSHKey
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", ErrSSHKey
	}
	if err := checkSSHPublic(pub); err != nil {
		return nil, "", err
	}
	return pub.Marshal(), comment, nil
}

func (k *SSHKey) public() ssh.PublicKey { return k.signer.PublicKey() }

// PublicBlob returns the wire encoding of the public key (derived from the private key).
func (k *SSHKey) PublicBlob() []byte { return k.public().Marshal() }

// Type returns the key type (ssh-ed25519, ecdsa-sha2-nistp256/384/521, ssh-rsa).
func (k *SSHKey) Type() string { return k.public().Type() }

// Fingerprint returns the SHA256 fingerprint of the public key.
func (k *SSHKey) Fingerprint() string { return ssh.FingerprintSHA256(k.public()) }

// Encrypted reports whether the key was stored passphrase-protected.
func (k *SSHKey) Encrypted() bool { return k.encrypted }

// RSABits returns the modulus size of an RSA key and 0 for other types.
func (k *SSHKey) RSABits() int {
	r, ok := k.priv.(*rsa.PrivateKey)
	if !ok {
		return 0
	}
	return r.N.BitLen()
}

// AuthorizedKey returns the authorized_keys line of the public key, with the comment if it is not empty.
func (k *SSHKey) AuthorizedKey(comment string) string {
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k.public())), "\n")
	if comment == "" {
		return line
	}
	return line + " " + comment
}

// MarshalOpenSSH returns the key in the OpenSSH format, bcrypt-protected if passphrase is not empty.
func (k *SSHKey) MarshalOpenSSH(comment string, passphrase []byte) string {
	if len(passphrase) == 0 {
		return string(pem.EncodeToMemory(must(ssh.MarshalPrivateKey(k.priv, comment))))
	}
	return string(pem.EncodeToMemory(must(ssh.MarshalPrivateKeyWithPassphrase(k.priv, comment, passphrase))))
}

// SSHSignatureAlgorithms returns the signature algorithms of a key type: the type itself, for RSA rsa-sha2-256,
// rsa-sha2-512 and ssh-rsa (SHA-1; whether it may be used is the agent's decision, SA-15).
func SSHSignatureAlgorithms(keyType string) []string {
	if keyType == SSHTypeRSA {
		return []string{SSHAlgRSASHA256, SSHAlgRSASHA512, SSHTypeRSA}
	}
	return []string{keyType}
}

// Sign signs data with an algorithm of the key and returns the wire encoding of the signature
// (string format, string blob).
func (k *SSHKey) Sign(data []byte, alg string) ([]byte, error) {
	if !slices.Contains(SSHSignatureAlgorithms(k.Type()), alg) {
		return nil, ErrSSHAlgorithm
	}
	var sig *ssh.Signature
	Erase(func() { sig = must(k.signer.SignWithAlgorithm(rand.Reader, data, alg)) }) // MH-1
	return ssh.Marshal(sig), nil
}

// SSHHost is a server host key whose session-bind signature verified (SA-12).
type SSHHost struct {
	// Blob is the host key as sent: a plain key or a host certificate.
	Blob []byte
	// Key is the host key itself (for a certificate: the certified key).
	Key []byte
	// CA is the certificate authority of a valid host certificate; nil for a plain key.
	CA []byte
}

// VerifySSHSessionBind checks a session-bind@openssh.com request: the host key is a key of an allowed type or a
// valid host certificate (type host, at least one principal, valid at now, CA of an allowed type, CA signature not
// ssh-rsa), the session identifier has 1 to 64 bytes, and the signature over it verifies with an algorithm other
// than ssh-rsa (SHA-1). Every failure is ErrSSHBind.
func VerifySSHSessionBind(hostKey, sessionID, sig []byte, now uint64) (SSHHost, error) {
	if len(sessionID) == 0 {
		return SSHHost{}, ErrSSHBind
	}
	if len(sessionID) > MaxSSHSessionID {
		return SSHHost{}, ErrSSHBind
	}
	h, pub, err := parseSSHHost(hostKey, now)
	if err != nil {
		return SSHHost{}, ErrSSHBind
	}
	s, err := parseSSHSignature(sig)
	if err != nil {
		return SSHHost{}, ErrSSHBind
	}
	if s.Format == SSHTypeRSA {
		return SSHHost{}, ErrSSHBind
	}
	if pub.Verify(sessionID, s) != nil {
		return SSHHost{}, ErrSSHBind
	}
	return h, nil
}

// parseSSHSignature decodes the wire form of a signature {string format, string blob}.
func parseSSHSignature(b []byte) (*ssh.Signature, error) {
	r := newSSHReader(b)
	format := string(r.str())
	blob := r.str()
	if !r.done() {
		return nil, ErrSSHBind
	}
	return &ssh.Signature{Format: format, Blob: blob}, nil
}

// parseSSHHost parses a host key or host certificate.
func parseSSHHost(blob []byte, now uint64) (SSHHost, ssh.PublicKey, error) {
	if len(blob) > MaxSSHPublicKey {
		return SSHHost{}, nil, ErrSSHBind
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return SSHHost{}, nil, ErrSSHBind
	}
	cert, isCert := pub.(*ssh.Certificate)
	if !isCert {
		return SSHHost{Blob: blob, Key: blob}, pub, checkSSHPublic(pub)
	}
	if err := checkHostCert(cert, now); err != nil {
		return SSHHost{}, nil, err
	}
	return SSHHost{Blob: blob, Key: cert.Key.Marshal(), CA: cert.SignatureKey.Marshal()}, pub, nil
}

// checkHostCert accepts a host certificate valid at now whose key and CA are of allowed types. Principals are not
// matched (the agent does not know the host name); destination rules name the CA (SA-13).
func checkHostCert(c *ssh.Certificate, now uint64) error {
	if c.CertType != ssh.HostCert {
		return ErrSSHBind
	}
	if len(c.ValidPrincipals) == 0 {
		return ErrSSHBind
	}
	if checkSSHPublic(c.Key) != nil {
		return ErrSSHBind
	}
	if checkSSHPublic(c.SignatureKey) != nil {
		return ErrSSHBind
	}
	if c.Signature.Format == SSHTypeRSA {
		return ErrSSHBind
	}
	at := time.Unix(int64(now), 0) //nolint:gosec // G115: clock seconds
	checker := ssh.CertChecker{Clock: func() time.Time { return at }}
	if checker.CheckCert(c.ValidPrincipals[0], c) != nil {
		return ErrSSHBind
	}
	return nil
}

// SSHSignKind is the kind of data a sign request asks to sign (SA-14).
type SSHSignKind uint8

const (
	// SSHSignUserauth is an SSH_MSG_USERAUTH_REQUEST (publickey or publickey-hostbound-v00@openssh.com).
	SSHSignUserauth SSHSignKind = 1
	// SSHSignSSHSIG is an SSHSIG blob (ssh-keygen -Y sign, Git).
	SSHSignSSHSIG SSHSignKind = 2
)

// SSHSignData is the evaluated content of a sign request.
type SSHSignData struct {
	Kind SSHSignKind
	// Userauth: session identifier, user, the public key algorithm and blob, whether the method is
	// publickey-hostbound-v00@openssh.com and then the server host key.
	SessionID []byte
	User      string
	KeyAlg    string
	KeyBlob   []byte
	Hostbound bool
	HostKey   []byte
	// SSHSIG: the namespace.
	Namespace string
}

// ClassifySSHSignData evaluates the data of a sign request strictly (SA-14): either a complete userauth request
// (session identifier of 1 to 64 bytes, message 50, user of at most 256 bytes, service ssh-connection, method
// publickey or publickey-hostbound-v00@openssh.com, signature flag 1, algorithm, key blob, for hostbound the host
// key, nothing after it) or an SSHSIG blob (magic, namespace of the allowed characters, empty reserved field, hash
// sha256 or sha512 of the right length, nothing after it). Everything else is ErrSSHSignData.
func ClassifySSHSignData(data []byte) (SSHSignData, error) {
	if len(data) > MaxSSHSignData {
		return SSHSignData{}, ErrSSHSignData
	}
	if bytes.HasPrefix(data, []byte(sshSigMagic)) {
		return classifySSHSIG(data[len(sshSigMagic):])
	}
	return classifyUserauth(data)
}

func classifySSHSIG(b []byte) (SSHSignData, error) {
	r := newSSHReader(b)
	ns := string(r.str())
	reserved := r.str()
	hashAlg := string(r.str())
	hash := r.str()
	if !r.done() {
		return SSHSignData{}, ErrSSHSignData
	}
	if len(reserved) != 0 {
		return SSHSignData{}, ErrSSHSignData
	}
	if !SSHNamespaceOK(ns) {
		return SSHSignData{}, ErrSSHSignData
	}
	if sshSigHashLen(hashAlg) != len(hash) {
		return SSHSignData{}, ErrSSHSignData
	}
	return SSHSignData{Kind: SSHSignSSHSIG, Namespace: ns}, nil
}

// sshSigHashLen returns the digest length of an SSHSIG hash algorithm, -1 for any other (sha1 included).
func sshSigHashLen(alg string) int {
	switch alg {
	case sshSigHashSHA256:
		return 32
	case sshSigHashSHA512:
		return 64
	}
	return -1
}

// SSHNamespaceOK reports whether ns is a valid SSHSIG namespace: 1 to 64 bytes of a-z, A-Z, 0-9 and "@._-".
func SSHNamespaceOK(ns string) bool {
	if ns == "" {
		return false
	}
	if len(ns) > MaxSSHNamespace {
		return false
	}
	for i := range len(ns) {
		if !namespaceChar(ns[i]) {
			return false
		}
	}
	return true
}

const sshNamespaceAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-"

func namespaceChar(c byte) bool { return strings.IndexByte(sshNamespaceAlphabet, c) >= 0 }

func classifyUserauth(b []byte) (SSHSignData, error) {
	r := newSSHReader(b)
	d := SSHSignData{Kind: SSHSignUserauth, SessionID: r.str()}
	msg := r.byte1()
	d.User = string(r.str())
	service := string(r.str())
	method := string(r.str())
	hasSig := r.byte1()
	d.KeyAlg = string(r.str())
	d.KeyBlob = r.str()
	if method == sshMethodHostPK {
		d.Hostbound, d.HostKey = true, r.str()
	}
	if !r.done() {
		return SSHSignData{}, ErrSSHSignData
	}
	if len(d.SessionID) == 0 {
		return SSHSignData{}, ErrSSHSignData
	}
	if len(d.SessionID) > MaxSSHSessionID {
		return SSHSignData{}, ErrSSHSignData
	}
	if msg != sshMsgUserauth {
		return SSHSignData{}, ErrSSHSignData
	}
	if len(d.User) > MaxSSHUser {
		return SSHSignData{}, ErrSSHSignData
	}
	if service != sshServiceConn {
		return SSHSignData{}, ErrSSHSignData
	}
	if !userauthMethod(method) {
		return SSHSignData{}, ErrSSHSignData
	}
	if hasSig != 1 {
		return SSHSignData{}, ErrSSHSignData
	}
	return d, nil
}

func userauthMethod(m string) bool {
	switch m {
	case sshMethodPK, sshMethodHostPK:
		return true
	}
	return false
}
