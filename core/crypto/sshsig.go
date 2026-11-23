package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSHSIG signatures (OpenSSH PROTOCOL.sshsig, ssh-keygen -Y sign) of the update repository and of release files
// (spec/16 UP-4, UP-12): verification for Ed25519 keys and FIDO2 Ed25519 keys, the armor, and signing with a
// software Ed25519 key (the online key, tests). With ssh.go the only user of golang.org/x/crypto/ssh.

// SSHTypeSKEd25519 is the key type of an Ed25519 key on a FIDO2 security key.
const SSHTypeSKEd25519 = "sk-ssh-ed25519@openssh.com"

// ErrSSHSIG reports an SSHSIG signature that does not decode or does not verify.
const ErrSSHSIG Error = "crypto: invalid SSHSIG signature"

// Limits of SSHSIG data (UP-2): the binary signature and its armor.
const (
	MaxSSHSIG      = 1 << 10
	MaxSSHSIGArmor = 4 << 10
)

const (
	sshsigVersion = 1
	sshsigBegin   = "-----BEGIN SSH SIGNATURE-----"
	sshsigEnd     = "-----END SSH SIGNATURE-----"
	// FIDO2 flags: user presence and user verification (PIN), both required (UP-4).
	skUserPresence     = 0x01
	skUserVerification = 0x04
	skFlagsRequired    = skUserPresence | skUserVerification
)

type sshsigBlob struct {
	Version   uint32
	PublicKey []byte
	Namespace string
	Reserved  []byte
	HashAlg   string
	Signature []byte
}

type sshsigSigned struct {
	Namespace string
	Reserved  []byte
	HashAlg   string
	Hash      []byte
}

// SSHSIGKeyType returns the type of a public key blob of an SSHSIG signing key: ssh-ed25519 or
// sk-ssh-ed25519@openssh.com. Other types are ErrSSHKey.
func SSHSIGKeyType(blob []byte) (string, error) {
	pub, err := parseSSHSIGKey(blob)
	if err != nil {
		return "", err
	}
	return pub.Type(), nil
}

func parseSSHSIGKey(blob []byte) (ssh.PublicKey, error) {
	if len(blob) > MaxSSHPublicKey {
		return nil, ErrSSHKeyLimit
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, ErrSSHKey
	}
	switch pub.Type() {
	case SSHTypeEd25519, SSHTypeSKEd25519:
		return pub, nil
	}
	return nil, ErrSSHKey
}

// ParseSSHSIGKey parses an authorized_keys line ("type base64 [comment]", no options) of an SSHSIG signing key
// and returns the key blob.
func ParseSSHSIGKey(line string) ([]byte, error) {
	if len(line) > MaxSSHKeyData {
		return nil, ErrSSHKeyLimit
	}
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, ErrSSHKey
	}
	if len(options) != 0 {
		return nil, ErrSSHKey
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrSSHKey
	}
	blob := pub.Marshal()
	if _, err := parseSSHSIGKey(blob); err != nil {
		return nil, err
	}
	return blob, nil
}

// DecodeSSHSIGArmor returns the binary SSHSIG of an armored signature as ssh-keygen -Y sign writes it. The blob is
// checked to be a well-formed SSHSIG of version 1 (SSHSIGPublicKey succeeds on it).
func DecodeSSHSIGArmor(armored []byte) ([]byte, error) {
	if len(armored) > MaxSSHSIGArmor {
		return nil, ErrTooLarge
	}
	body, ok := strings.CutPrefix(strings.TrimSpace(string(armored)), sshsigBegin)
	if !ok {
		return nil, ErrSSHSIG
	}
	body, ok = strings.CutSuffix(body, sshsigEnd)
	if !ok {
		return nil, ErrSSHSIG
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, ErrSSHSIG
	}
	if _, err := decodeSSHSIG(blob); err != nil {
		return nil, err
	}
	return blob, nil
}

// ArmorSSHSIG returns the armored form of a binary SSHSIG (lines of 70 characters, as ssh-keygen writes it).
func ArmorSSHSIG(blob []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(blob)
	var out strings.Builder
	out.WriteString(sshsigBegin + "\n")
	for len(b64) > 70 {
		out.WriteString(b64[:70] + "\n")
		b64 = b64[70:]
	}
	out.WriteString(b64 + "\n" + sshsigEnd + "\n")
	return []byte(out.String())
}

// SSHSIGPublicKey returns the public key blob that a binary SSHSIG names.
func SSHSIGPublicKey(sig []byte) ([]byte, error) {
	s, err := decodeSSHSIG(sig)
	if err != nil {
		return nil, err
	}
	return s.PublicKey, nil
}

func decodeSSHSIG(blob []byte) (sshsigBlob, error) {
	var s sshsigBlob
	if len(blob) > MaxSSHSIG {
		return s, ErrTooLarge
	}
	rest, ok := bytes.CutPrefix(blob, []byte(sshSigMagic))
	if !ok {
		return s, ErrSSHSIG
	}
	if ssh.Unmarshal(rest, &s) != nil {
		return sshsigBlob{}, ErrSSHSIG
	}
	if s.Version != sshsigVersion {
		return s, ErrSSHSIG
	}
	return s, nil
}

// VerifySSHSIG checks a binary SSHSIG over msg in namespace ns by the key pubBlob (ssh-ed25519 or
// sk-ssh-ed25519@openssh.com): the signature names this key, the namespace and hash algorithm sha512, an empty
// reserved field, and for a FIDO2 key user presence and user verification. The signed data is built from the
// signature's own fields, as OpenSSH does. Every failure is ErrSSHSIG (or the key's parse error).
func VerifySSHSIG(pubBlob []byte, ns string, msg, sig []byte) error {
	pub, err := parseSSHSIGKey(pubBlob)
	if err != nil {
		return err
	}
	s, err := decodeSSHSIG(sig)
	if err != nil {
		return ErrSSHSIG
	}
	if !bytes.Equal(s.PublicKey, pubBlob) {
		return ErrSSHSIG
	}
	if s.Namespace != ns {
		return ErrSSHSIG
	}
	if len(s.Reserved) != 0 {
		return ErrSSHSIG
	}
	if s.HashAlg != sshSigHashSHA512 {
		return ErrSSHSIG
	}
	// A signature that does not decode leaves w incomplete, which pub.Verify refuses (it checks the format too).
	var w ssh.Signature
	_ = ssh.Unmarshal(s.Signature, &w)
	if !skFlagsOK(w) {
		return ErrSSHSIG
	}
	if pub.Verify(sshsigSignedData(s.Namespace, s.Reserved, s.HashAlg, msg), &w) != nil {
		return ErrSSHSIG
	}
	return nil
}

// sshsigData is the data an SSHSIG signs: MAGIC || string(namespace) || string(reserved) || string(hash_alg) ||
// string(SHA-512(msg)).
func sshsigSignedData(ns string, reserved []byte, hashAlg string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	return append([]byte(sshSigMagic), ssh.Marshal(sshsigSigned{ns, reserved, hashAlg, h[:]})...)
}

// skFlagsOK requires user presence and user verification in a FIDO2 signature (the flags byte and the counter
// follow the signature blob; pub.Verify parses both); other signatures have nothing after the blob.
func skFlagsOK(sig ssh.Signature) bool {
	if sig.Format != SSHTypeSKEd25519 {
		return len(sig.Rest) == 0
	}
	flags := append(sig.Rest[:len(sig.Rest):len(sig.Rest)], 0)[0]
	return flags&skFlagsRequired == skFlagsRequired
}

// SignSSHSIG returns the binary SSHSIG of msg in namespace ns by an Ed25519 key (ErrSSHKey for other keys), the
// same bytes as ssh-keygen -Y sign before the armor.
func (k *SSHKey) SignSSHSIG(ns string, msg []byte) ([]byte, error) {
	if k.Type() != SSHTypeEd25519 {
		return nil, ErrSSHKey
	}
	sig := must(k.signer.SignWithAlgorithm(rand.Reader, sshsigSignedData(ns, nil, sshSigHashSHA512, msg), SSHTypeEd25519))
	blob := ssh.Marshal(sshsigBlob{sshsigVersion, k.PublicBlob(), ns, nil, sshSigHashSHA512, ssh.Marshal(sig)})
	return append([]byte(sshSigMagic), blob...), nil
}
