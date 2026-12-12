package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func certSpec() SSHCertSpec {
	return SSHCertSpec{Type: SSHCertUser, KeyID: "symbolon-broker:0011:deploy", Serial: 42,
		Principals: []string{"deploy", "web"}, ValidAfter: 1_000_000, ValidBefore: 1_000_600,
		CriticalOptions: map[string]string{"source-address": "192.0.2.0/24", "force-command": "/usr/bin/true"},
		Extensions:      map[string]string{"permit-pty": ""}}
}

func TestSSHCertificate(t *testing.T) {
	sub := must(GenerateSSHKey(SSHKindEd25519))
	for _, kind := range []string{SSHKindEd25519, SSHKindECDSA, SSHKindRSA} {
		ca := must(GenerateSSHKey(kind))
		line, err := ca.SignSSHCertificate(sub.PublicBlob(), certSpec())
		if err != nil {
			t.Fatal(kind, err)
		}
		info, err := ParseSSHCertificate(line)
		if err != nil {
			t.Fatal(kind, err)
		}
		want := certSpec()
		if info.Type != want.Type || info.KeyID != want.KeyID || info.Serial != want.Serial ||
			!slices.Equal(info.Principals, want.Principals) || info.ValidAfter != want.ValidAfter ||
			info.ValidBefore != want.ValidBefore || info.CriticalOptions["source-address"] != "192.0.2.0/24" ||
			info.CriticalOptions["force-command"] != "/usr/bin/true" || len(info.Extensions) != 1 {
			t.Fatalf("%s: %+v", kind, info)
		}
		if string(info.Key) != string(sub.PublicBlob()) || string(info.CA) != string(ca.PublicBlob()) {
			t.Fatal(kind, "keys")
		}
		pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line))
		c := pub.(*ssh.Certificate)
		if kind == SSHKindRSA && c.Signature.Format != SSHAlgRSASHA512 {
			t.Fatal(c.Signature.Format)
		}
	}
	ca := must(GenerateSSHKey(SSHKindEd25519))
	host := certSpec()
	host.Type, host.CriticalOptions, host.Extensions = SSHCertHost, nil, nil
	line := must(ca.SignSSHCertificate(sub.PublicBlob(), host))
	if info := must(ParseSSHCertificate(line)); info.Type != SSHCertHost {
		t.Fatal(info.Type)
	}
}

func TestSSHCertificateRejects(t *testing.T) {
	ca := must(GenerateSSHKey(SSHKindEd25519))
	sub := must(GenerateSSHKey(SSHKindEd25519))
	for _, c := range []struct {
		name string
		pub  []byte
		mod  func(*SSHCertSpec)
		want error
	}{
		{"bad key", []byte("x"), func(*SSHCertSpec) {}, ErrSSHKey},
		{"type", sub.PublicBlob(), func(s *SSHCertSpec) { s.Type = "both" }, ErrSSHCert},
		{"no principals", sub.PublicBlob(), func(s *SSHCertSpec) { s.Principals = nil }, ErrSSHCert},
		{"many principals", sub.PublicBlob(), func(s *SSHCertSpec) {
			s.Principals = slices.Repeat([]string{"p"}, MaxSSHCertPrincipals+1)
		}, ErrSSHCert},
		{"empty principal", sub.PublicBlob(), func(s *SSHCertSpec) { s.Principals = []string{"a", ""} }, ErrSSHCert},
		{"empty validity", sub.PublicBlob(), func(s *SSHCertSpec) { s.ValidBefore = s.ValidAfter }, ErrSSHCert},
		{"reversed validity", sub.PublicBlob(), func(s *SSHCertSpec) { s.ValidBefore = s.ValidAfter - 1 }, ErrSSHCert},
		{"unknown option", sub.PublicBlob(), func(s *SSHCertSpec) { s.CriticalOptions["verify-required"] = "" }, ErrSSHCert},
	} {
		s := certSpec()
		c.mod(&s)
		if _, err := ca.SignSSHCertificate(c.pub, s); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	s := certSpec()
	s.Principals = slices.Repeat([]string{"p"}, MaxSSHCertPrincipals)
	s.ValidBefore = s.ValidAfter + 1
	if _, err := ca.SignSSHCertificate(sub.PublicBlob(), s); err != nil {
		t.Fatal(err)
	}
}

// rawCert signs a certificate with x/crypto directly, bypassing the checks of SignSSHCertificate.
func rawCert(t *testing.T, key ssh.PublicKey, signer ssh.Signer, mod func(*ssh.Certificate)) string {
	t.Helper()
	c := &ssh.Certificate{Key: key, Serial: 1, CertType: ssh.UserCert, KeyId: "k", ValidPrincipals: []string{"p"},
		ValidAfter: 10, ValidBefore: 20}
	mod(c)
	if err := c.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c)))
}

func TestParseSSHCertificateRejects(t *testing.T) {
	ca := must(GenerateSSHKey(SSHKindEd25519))
	sub := must(GenerateSSHKey(SSHKindEd25519))
	good := rawCert(t, sub.public(), ca.signer, func(*ssh.Certificate) {})
	if _, err := ParseSSHCertificate(good); err != nil {
		t.Fatal(err)
	}
	weak := must(rsa.GenerateKey(rand.Reader, 1024))
	weakPub := must(ssh.NewPublicKey(&weak.PublicKey))
	weakSigner := must(ssh.NewSignerFromKey(weak))
	rk := must(GenerateSSHKey(SSHKindRSA))
	sha1Signer := must(ssh.NewSignerWithAlgorithms(rk.signer, []string{ssh.KeyAlgoRSA}))
	p384 := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	p384Signer := must(ssh.NewSignerFromKey(p384))
	parts := strings.Fields(good)
	for _, c := range []struct{ name, line string }{
		{"too long", strings.Repeat("a", MaxSSHCertLine+1)},
		{"garbage", "ssh-ed25519-cert-v01@openssh.com AAAA"},
		{"trailing line", good + "\nssh-ed25519 AAAA"},
		{"plain key", sub.AuthorizedKey("")},
		{"weak certified key", rawCert(t, weakPub, ca.signer, func(*ssh.Certificate) {})},
		{"weak CA", rawCert(t, sub.public(), weakSigner, func(*ssh.Certificate) {})},
		{"SHA-1 signature", rawCert(t, sub.public(), sha1Signer, func(*ssh.Certificate) {})},
		{"no principals", noPrincipals(t, sub, ca)},
		{"unknown type", rawCert(t, sub.public(), ca.signer, func(c *ssh.Certificate) { c.CertType = 3 })},
		{"unknown option", rawCert(t, sub.public(), ca.signer, func(c *ssh.Certificate) {
			c.CriticalOptions = map[string]string{"verify-required": ""}
		})},
		{"forged signature", parts[0] + " " + tamper(t, parts[1])},
		{"empty validity", rawCert(t, sub.public(), p384Signer, func(c *ssh.Certificate) { c.ValidBefore = 10 })},
	} {
		if _, err := ParseSSHCertificate(c.line); !errors.Is(err, ErrSSHCert) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// The line limit: a comment that makes the line exactly MaxSSHCertLine long is fine, one byte more is not.
	pad := good + " " + strings.Repeat("c", MaxSSHCertLine-len(good)-1)
	if _, err := ParseSSHCertificate(pad); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSSHCertificate(pad + "c"); !errors.Is(err, ErrSSHCert) {
		t.Fatal(err)
	}
	// A P-384 CA is allowed.
	if _, err := ParseSSHCertificate(rawCert(t, sub.public(), p384Signer, func(*ssh.Certificate) {})); err != nil {
		t.Fatal(err)
	}
}

// noPrincipals returns a certificate without principals (x/crypto refuses to sign one, so the principals are
// removed after signing; the spec check fails before the signature check).
func noPrincipals(t *testing.T, sub, ca *SSHKey) string {
	t.Helper()
	c := &ssh.Certificate{Key: sub.public(), CertType: ssh.UserCert, ValidPrincipals: []string{"p"}, ValidAfter: 1,
		ValidBefore: 2}
	if err := c.SignCert(rand.Reader, ca.signer); err != nil {
		t.Fatal(err)
	}
	c.ValidPrincipals = nil
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c)))
}

// tamper changes the serial inside a base64 certificate blob (the signature no longer verifies).
func tamper(t *testing.T, b64 string) string {
	t.Helper()
	pub, err := ssh.ParsePublicKey(must(base64Std(b64)))
	if err != nil {
		t.Fatal(err)
	}
	c := pub.(*ssh.Certificate)
	c.Serial++
	return strings.Fields(string(ssh.MarshalAuthorizedKey(c)))[1]
}

func base64Std(s string) ([]byte, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte("ssh-ed25519-cert-v01@openssh.com " + s))
	if err != nil {
		return nil, err
	}
	return pub.Marshal(), nil
}

// TestSSHCertificateInteropSSHKeygen: ssh-keygen -L reads a certificate of SignSSHCertificate with its fields
// (skipped without ssh-keygen).
func TestSSHCertificateInteropSSHKeygen(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	ca := must(GenerateSSHKey(SSHKindEd25519))
	sub := must(GenerateSSHKey(SSHKindECDSA))
	line := must(ca.SignSSHCertificate(sub.PublicBlob(), certSpec()))
	f := filepath.Join(t.TempDir(), "id-cert.pub")
	if err := os.WriteFile(f, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-L", "-f", f).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, want := range []string{"user certificate", "Key ID: \"symbolon-broker:0011:deploy\"", "Serial: 42",
		"deploy", "web", "source-address 192.0.2.0/24", "force-command /usr/bin/true", "permit-pty",
		ca.Fingerprint()} {
		if !strings.Contains(string(out), want) {
			t.Errorf("ssh-keygen -L lacks %q:\n%s", want, out)
		}
	}
}

func FuzzParseSSHCertificate(f *testing.F) {
	ca := must(GenerateSSHKey(SSHKindEd25519))
	sub := must(GenerateSSHKey(SSHKindEd25519))
	f.Add(must(ca.SignSSHCertificate(sub.PublicBlob(), certSpec())))
	f.Add("ssh-ed25519 AAAA")
	f.Fuzz(func(t *testing.T, line string) {
		info, err := ParseSSHCertificate(line)
		if err == nil && len(info.Principals) == 0 {
			t.Fatal("certificate without principals")
		}
	})
}

func TestParseSSHCertBlob(t *testing.T) { // SA-26
	ca := must(GenerateSSHKey(SSHKindEd25519))
	sub := must(GenerateSSHKey(SSHKindEd25519))
	line := must(ca.SignSSHCertificate(sub.PublicBlob(), certSpec()))
	byLine := must(ParseSSHCertificate(line))
	if byLine.Format != SSHTypeEd25519Cert || byLine.Line() != line {
		t.Fatalf("%s %q", byLine.Format, byLine.Line())
	}
	info, err := ParseSSHCertBlob(byLine.Blob)
	if err != nil {
		t.Fatal(err)
	}
	if string(info.Key) != string(sub.PublicBlob()) || info.Serial != 42 || info.Line() != line {
		t.Fatalf("%+v", info)
	}
	// Not canonical: the same certificate with trailing bytes inside the last string, a plain key, garbage, too long,
	// a certificate that does not verify.
	pub := must(ssh.ParsePublicKey(byLine.Blob)).(*ssh.Certificate)
	pub.Serial++
	for name, b := range map[string][]byte{
		"plain":    sub.PublicBlob(),
		"garbage":  []byte("x"),
		"long":     make([]byte, MaxSSHCertLine+1),
		"trailing": append(slices.Clone(byLine.Blob), 0),
		"forged":   pub.Marshal(),
	} {
		if _, err := ParseSSHCertBlob(b); !errors.Is(err, ErrSSHCert) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The size limit: a certificate blob of exactly MaxSSHCertLine bytes (padded with the key ID) parses, one byte
	// more does not.
	sized := func(n int) []byte {
		spec := certSpec()
		spec.KeyID = strings.Repeat("i", n-len(byLine.Blob)+len(certSpec().KeyID))
		f := strings.Fields(must(ca.SignSSHCertificate(sub.PublicBlob(), spec)))
		b := must(base64.StdEncoding.DecodeString(f[1]))
		if len(b) != n {
			t.Fatalf("fixture: %d bytes", len(b))
		}
		return b
	}
	if _, err := ParseSSHCertBlob(sized(MaxSSHCertLine)); err != nil {
		t.Fatalf("blob at the limit: %v", err)
	}
	if _, err := ParseSSHCertBlob(sized(MaxSSHCertLine + 1)); !errors.Is(err, ErrSSHCert) {
		t.Fatalf("blob over the limit: %v", err)
	}
	// An extension whose empty data field is encoded as an empty string inside it: x/crypto reads it as the same
	// certificate (the signature verifies over the re-encoding), but it is not the canonical blob.
	canon := []byte("\x00\x00\x00\x12\x00\x00\x00\x0apermit-pty\x00\x00\x00\x00")
	long := []byte("\x00\x00\x00\x16\x00\x00\x00\x0apermit-pty\x00\x00\x00\x04\x00\x00\x00\x00")
	if bytes.Count(byLine.Blob, canon) != 1 {
		t.Fatal("fixture: extension encoding")
	}
	alt := bytes.Replace(byLine.Blob, canon, long, 1)
	if c, err := ssh.ParsePublicKey(alt); err != nil || c.(*ssh.Certificate).Extensions["permit-pty"] != "" {
		t.Fatalf("fixture: x/crypto reads the other encoding: %v", err)
	}
	if _, err := ParseSSHCertBlob(alt); !errors.Is(err, ErrSSHCert) {
		t.Fatalf("non-canonical extension: %v", err)
	}
}
