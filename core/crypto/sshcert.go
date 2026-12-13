package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// OpenSSH certificates (PROTOCOL.certkeys) signed by a CA key of the broker (spec/22-broker.md BR-28), and their
// parsing for checks and tests.

// Certificate types.
const (
	SSHCertUser = "user"
	SSHCertHost = "host"
	// SSHTypeEd25519Cert is the format of an OpenSSH certificate of an Ed25519 key, the only certificate an SSH agent
	// identity may be (spec/09 SA-26, the agent role ssh of spec/22 BR-38).
	SSHTypeEd25519Cert = "ssh-ed25519-cert-v01@openssh.com"
)

// Bounds of certificates.
const (
	// MaxSSHCertPrincipals bounds the principals of a certificate.
	MaxSSHCertPrincipals = 256
	// MaxSSHCertLine bounds an authorized_keys line of a certificate.
	MaxSSHCertLine = 16 << 10
)

// sshCertOptions are the critical options a certificate may carry (BR-28).
var sshCertOptions = []string{"source-address", "force-command"}

// ErrSSHCert reports a certificate request or a certificate that is malformed, inconsistent or not signed by its CA.
const ErrSSHCert Error = "crypto: invalid SSH certificate"

// SSHCertSpec is the content of a certificate to sign.
type SSHCertSpec struct {
	Type            string // SSHCertUser or SSHCertHost
	KeyID           string
	Serial          uint64
	Principals      []string
	ValidAfter      uint64 // Unix seconds
	ValidBefore     uint64 // Unix seconds, after ValidAfter
	CriticalOptions map[string]string
	Extensions      map[string]string
}

// SSHCertInfo is a parsed certificate whose CA signature verified.
type SSHCertInfo struct {
	SSHCertSpec
	// Key is the certified public key, CA the signing key (wire encodings).
	Key []byte
	CA  []byte
	// Format is the certificate's key format (for example SSHTypeEd25519Cert), Blob its wire encoding.
	Format string
	Blob   []byte
}

// Line returns the authorized_keys line of the certificate without a comment (as ssh-keygen writes *-cert.pub).
func (i *SSHCertInfo) Line() string {
	return i.Format + " " + base64.StdEncoding.EncodeToString(i.Blob)
}

// SignSSHCertificate signs a certificate for the public key pubBlob (wire encoding of an allowed key type, no
// certificate) with this key as CA and returns its authorized_keys line. RSA CAs sign with rsa-sha2-512.
func (k *SSHKey) SignSSHCertificate(pubBlob []byte, spec SSHCertSpec) (string, error) {
	pub, err := parseSSHPublic(pubBlob)
	if err != nil {
		return "", err
	}
	kind, err := sshCertType(spec.Type)
	if err != nil {
		return "", err
	}
	if err := checkCertSpec(spec); err != nil {
		return "", err
	}
	c := &ssh.Certificate{Key: pub, Serial: spec.Serial, CertType: kind, KeyId: spec.KeyID,
		ValidPrincipals: spec.Principals, ValidAfter: spec.ValidAfter, ValidBefore: spec.ValidBefore,
		Permissions: ssh.Permissions{CriticalOptions: maps.Clone(spec.CriticalOptions),
			Extensions: maps.Clone(spec.Extensions)}}
	alg := k.Type()
	if alg == SSHTypeRSA {
		alg = SSHAlgRSASHA512
	}
	signer := must(ssh.NewSignerWithAlgorithms(k.signer, []string{alg}))
	must(struct{}{}, c.SignCert(rand.Reader, signer)) // principals and the CA type were checked
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(c)), "\n"), nil
}

// certTypeName maps the wire certificate types to SSHCertUser and SSHCertHost (other values map to "").
var certTypeName = map[uint32]string{ssh.UserCert: SSHCertUser, ssh.HostCert: SSHCertHost}

func sshCertType(t string) (uint32, error) {
	switch t {
	case SSHCertUser:
		return ssh.UserCert, nil
	case SSHCertHost:
		return ssh.HostCert, nil
	}
	return 0, ErrSSHCert
}

func checkCertSpec(spec SSHCertSpec) error {
	if len(spec.Principals) == 0 {
		return ErrSSHCert
	}
	if len(spec.Principals) > MaxSSHCertPrincipals {
		return ErrSSHCert
	}
	for _, p := range spec.Principals {
		if p == "" {
			return ErrSSHCert
		}
	}
	if spec.ValidAfter >= spec.ValidBefore {
		return ErrSSHCert
	}
	for o := range spec.CriticalOptions {
		if !slices.Contains(sshCertOptions, o) {
			return ErrSSHCert
		}
	}
	return nil
}

// ParseSSHCertificate parses the authorized_keys line of a certificate and verifies it: certified key and CA of
// allowed types, a signature algorithm other than ssh-rsa (SHA-1) that verifies with the CA key, at least one
// principal, ValidAfter before ValidBefore and only the critical options of BR-28. Every failure is ErrSSHCert.
func ParseSSHCertificate(line string) (*SSHCertInfo, error) {
	if len(line) > MaxSSHCertLine {
		return nil, ErrSSHCert
	}
	pub, _, _, rest, _ := ssh.ParseAuthorizedKey([]byte(line)) // on an error pub is nil: not a certificate below
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrSSHCert
	}
	c, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, ErrSSHCert
	}
	return checkCert(c)
}

// ParseSSHCertBlob parses the wire encoding of a certificate with the checks of ParseSSHCertificate. The blob must be
// the certificate's canonical encoding (re-encoding it gives the same bytes), so that one certificate has exactly one
// accepted blob. Every failure is ErrSSHCert.
func ParseSSHCertBlob(blob []byte) (*SSHCertInfo, error) {
	if len(blob) > MaxSSHCertLine {
		return nil, ErrSSHCert
	}
	pub, _ := ssh.ParsePublicKey(blob) // a blob that does not parse gives no key and fails the assertion
	c, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, ErrSSHCert
	}
	if !bytes.Equal(c.Marshal(), blob) {
		return nil, ErrSSHCert
	}
	return checkCert(c)
}

func checkCert(c *ssh.Certificate) (*SSHCertInfo, error) {
	if checkSSHPublic(c.Key) != nil {
		return nil, ErrSSHCert
	}
	if checkSSHPublic(c.SignatureKey) != nil {
		return nil, ErrSSHCert
	}
	if c.Signature.Format == SSHTypeRSA {
		return nil, ErrSSHCert
	}
	spec := SSHCertSpec{Type: certTypeName[c.CertType], KeyID: c.KeyId, Serial: c.Serial,
		Principals: c.ValidPrincipals, ValidAfter: c.ValidAfter, ValidBefore: c.ValidBefore,
		CriticalOptions: c.CriticalOptions, Extensions: c.Extensions}
	if _, err := sshCertType(spec.Type); err != nil {
		return nil, err
	}
	if err := checkCertSpec(spec); err != nil {
		return nil, err
	}
	at := time.Unix(int64(c.ValidAfter), 0) //nolint:gosec // G115: certificate seconds
	checker := ssh.CertChecker{Clock: func() time.Time { return at }, SupportedCriticalOptions: sshCertOptions}
	if checker.CheckCert(c.ValidPrincipals[0], c) != nil {
		return nil, ErrSSHCert
	}
	return &SSHCertInfo{SSHCertSpec: spec, Key: c.Key.Marshal(), CA: c.SignatureKey.Marshal(), Format: c.Type(),
		Blob: c.Marshal()}, nil
}
