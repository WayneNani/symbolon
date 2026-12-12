package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Fixture keys in testdata/ssh were generated with ssh-keygen (OpenSSH 10.0) for these tests only. Each has the
// .pub file ssh-keygen wrote and the fingerprint ssh-keygen -l printed (.fp).
const fixturePassphrase = "test-only-passphrase"

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ssh", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSSHFixturesMatchSSHKeygen parses every fixture and compares the derived public key and fingerprint with what
// ssh-keygen wrote (SA-2, SA-4).
func TestSSHFixturesMatchSSHKeygen(t *testing.T) {
	cases := []struct {
		name, typ string
		enc       bool
	}{
		{"ed25519", SSHTypeEd25519, false},
		{"ed25519-enc", SSHTypeEd25519, true},
		{"ecdsa384", SSHTypeECDSA384, false},
		{"ecdsa256-sec1.pem", SSHTypeECDSA256, false},
		{"rsa3072-pkcs8.pem", SSHTypeRSA, false},
		{"rsa2048.pem", SSHTypeRSA, false},
		{"rsa3072-enc", SSHTypeRSA, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var pass []byte
			if c.enc {
				pass = []byte(fixturePassphrase)
			}
			k, err := ParseSSHPrivateKey(fixture(t, c.name), pass)
			if err != nil {
				t.Fatal(err)
			}
			pubLine := strings.TrimSpace(string(fixture(t, c.name+".pub")))
			blob, comment, err := ParseSSHAuthorizedKey(pubLine)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(blob, k.PublicBlob()) {
				t.Fatal("derived public key differs from ssh-keygen's")
			}
			if k.AuthorizedKey(comment) != pubLine {
				t.Fatalf("authorized line %q, want %q", k.AuthorizedKey(comment), pubLine)
			}
			if fp := strings.TrimSpace(string(fixture(t, c.name+".fp"))); k.Fingerprint() != fp {
				t.Fatalf("fingerprint %s, want %s", k.Fingerprint(), fp)
			}
			if fp, _ := SSHFingerprint(blob); fp != k.Fingerprint() {
				t.Fatal("SSHFingerprint differs")
			}
			if k.Type() != c.typ {
				t.Fatalf("type %s", k.Type())
			}
			if k.Encrypted() != c.enc {
				t.Fatal("encrypted flag")
			}
		})
	}
}

var (
	genOnce sync.Once
	genKeys map[string]*SSHKey
)

// generated returns one generated key per kind (RSA 4096 generation is slow, so it happens once).
func generated(t testing.TB) map[string]*SSHKey {
	t.Helper()
	genOnce.Do(func() {
		genKeys = map[string]*SSHKey{}
		for _, kind := range []string{SSHKindEd25519, SSHKindECDSA, SSHKindRSA} {
			k, err := GenerateSSHKey(kind)
			if err != nil {
				panic(err)
			}
			genKeys[kind] = k
		}
	})
	return genKeys
}

func TestGenerateSSHKey(t *testing.T) {
	want := map[string]string{SSHKindEd25519: SSHTypeEd25519, SSHKindECDSA: SSHTypeECDSA256, SSHKindRSA: SSHTypeRSA}
	for kind, k := range generated(t) {
		if k.Type() != want[kind] {
			t.Fatalf("%s: type %s", kind, k.Type())
		}
		for _, pass := range []string{"", "pw"} {
			text := k.MarshalOpenSSH("c", []byte(pass))
			back, err := ParseSSHPrivateKey([]byte(text), []byte(pass))
			if err != nil {
				t.Fatalf("%s %q: %v", kind, pass, err)
			}
			if !bytes.Equal(back.PublicBlob(), k.PublicBlob()) {
				t.Fatal("round trip changed the key")
			}
			if back.Encrypted() != (pass != "") {
				t.Fatal("encrypted flag")
			}
		}
	}
	if bits := generated(t)[SSHKindRSA].RSABits(); bits != 4096 {
		t.Fatalf("RSA bits %d", bits)
	}
	if bits := generated(t)[SSHKindEd25519].RSABits(); bits != 0 {
		t.Fatalf("Ed25519 RSA bits %d", bits)
	}
	if _, err := GenerateSSHKey("dsa"); !errors.Is(err, ErrSSHKey) {
		t.Fatalf("dsa: %v", err)
	}
}

func TestSSHKeyRedacted(t *testing.T) {
	k := generated(t)[SSHKindEd25519]
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%#v", k), fmt.Sprintf("%x", k), k.String(), k.GoString()} {
		if s != Redacted {
			t.Fatalf("printed %q", s)
		}
	}
}

func TestSSHSign(t *testing.T) {
	data := []byte("data to sign")
	cases := []struct {
		kind, alg string
	}{
		{SSHKindEd25519, SSHTypeEd25519},
		{SSHKindECDSA, SSHTypeECDSA256},
		{SSHKindRSA, SSHAlgRSASHA256},
		{SSHKindRSA, SSHAlgRSASHA512},
		{SSHKindRSA, SSHTypeRSA},
	}
	for _, c := range cases {
		k := generated(t)[c.kind]
		b, err := k.Sign(data, c.alg)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := parseSSHSignature(b)
		if err != nil {
			t.Fatal(err)
		}
		if sig.Format != c.alg {
			t.Fatalf("format %s, want %s", sig.Format, c.alg)
		}
		pub, _ := ssh.ParsePublicKey(k.PublicBlob())
		if err := pub.Verify(data, sig); err != nil {
			t.Fatalf("%s: %v", c.alg, err)
		}
	}
	_, err := generated(t)[SSHKindEd25519].Sign(data, SSHAlgRSASHA256)
	wantErr(t, err, ErrSSHAlgorithm)
	_, err = generated(t)[SSHKindECDSA].Sign(data, SSHTypeECDSA384)
	wantErr(t, err, ErrSSHAlgorithm)
}

// opensshContainer builds an openssh-key-v1 PEM block from its parts (PROTOCOL.key).
func opensshContainer(cipher, kdf string, opts []byte, pub, priv []byte) []byte {
	b := []byte(sshMagicOpenSSH)
	b = sshString(b, []byte(cipher))
	b = sshString(b, []byte(kdf))
	b = sshString(b, opts)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = sshString(b, pub)
	b = sshString(b, priv)
	return pem.EncodeToMemory(&pem.Block{Type: sshPEMOpenSSH, Bytes: b})
}

func bcryptOpts(rounds uint32) []byte {
	b := sshString(nil, []byte("0123456789abcdef"))
	return binary.BigEndian.AppendUint32(b, rounds)
}

// edPrivSection builds the unencrypted private section of an Ed25519 key with the given 64-byte private value.
func edPrivSection(pub, priv []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, 7)
	b = binary.BigEndian.AppendUint32(b, 7)
	b = sshString(b, []byte(SSHTypeEd25519))
	b = sshString(b, pub)
	b = sshString(b, priv)
	b = sshString(b, []byte("comment"))
	for i := byte(1); len(b)%8 != 0; i++ {
		b = append(b, i)
	}
	return b
}

// rsaPublicBlob returns the wire form of an RSA public key with a modulus of exactly bits bits (not a real key).
func rsaPublicBlob(bits int) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		panic(err)
	}
	return pub.Marshal()
}

func pemOf(typ string, der []byte, headers map[string]string) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Headers: headers, Bytes: der})
}

// TestParseSSHPrivateKeyRejects has one row per check of the parser; in every row only that check rejects the
// input (SA-3, SA-4): the same input without the property is accepted, or another check would answer differently.
func TestParseSSHPrivateKeyRejects(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	edKey := ed25519.NewKeyFromSeed(seed)
	edPub, _ := ssh.NewPublicKey(edKey.Public())
	wrongHalf := append(append([]byte{}, seed...), bytes.Repeat([]byte{9}, 32)...)
	goodEd := opensshContainer("none", "none", nil, edPub.Marshal(), edPrivSection(edKey[32:], edKey))
	rsaSmall, _ := rsa.GenerateKey(rand.Reader, 2040)
	rsaOK, _ := rsa.GenerateKey(rand.Reader, 2048)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	p224der, _ := x509.MarshalPKCS8PrivateKey(p224)
	x25519, _ := ecdh.X25519().GenerateKey(rand.Reader)
	x25519der, _ := x509.MarshalPKCS8PrivateKey(x25519)
	ed8, _ := x509.MarshalPKCS8PrivateKey(edKey)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	p521der, _ := x509.MarshalECPrivateKey(p521)

	// The accepted counterparts first.
	for name, data := range map[string][]byte{
		"openssh ed25519":    goodEd,
		"pkcs8 ed25519":      pemOf("PRIVATE KEY", ed8, nil),
		"sec1 p521":          pemOf("EC PRIVATE KEY", p521der, nil),
		"rsa 2048":           pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaOK), nil),
		"exactly max length": padTo(goodEd, MaxSSHKeyData),
	} {
		k, err := ParseSSHPrivateKey(data, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := CheckSSHPublicKey(k.PublicBlob()); err != nil {
			t.Fatalf("%s: public %v", name, err)
		}
	}
	enc := fixture(t, "ed25519-enc")
	body := pemBody(t, enc)
	cases := []struct {
		name string
		data []byte
		pass string
		want error
	}{
		{"over max length", padTo(goodEd, MaxSSHKeyData+1), "", ErrSSHKeyLimit},
		{"no pem", []byte("ssh-ed25519 AAAA"), "", ErrSSHKey},
		{"only whitespace", []byte(" \n"), "", ErrSSHKey},
		// An encrypted key with another magic: the parser behind would ask for the passphrase.
		{"bad magic, encrypted", pem.EncodeToMemory(&pem.Block{Type: sshPEMOpenSSH, Bytes: append([]byte("openssh-key-v2\x00"), body[len(sshMagicOpenSSH):]...)}), "", ErrSSHKey},
		{"trailing data", append(append([]byte{}, goodEd...), "x"...), "", ErrSSHKey},
		{"unknown pem type", pemOf("DSA PRIVATE KEY", []byte{1}, nil), "", ErrSSHKey},
		{"pem headers", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaOK), map[string]string{"X": "1"}), "", ErrSSHKey},
		{"bad der", pemOf("EC PRIVATE KEY", []byte{1, 2, 3}, nil), "", ErrSSHKey},
		{"rsa below 2048", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaSmall), nil), "", ErrSSHKeyLimit},
		{"rsa above 8192", fixture(t, "rsa8320-pkcs1.pem"), "", ErrSSHKeyLimit},
		{"p224", pemOf("PRIVATE KEY", p224der, nil), "", ErrSSHKey},
		{"x25519", pemOf("PRIVATE KEY", x25519der, nil), "", ErrSSHKey},
		{"bad magic", pem.EncodeToMemory(&pem.Block{Type: sshPEMOpenSSH, Bytes: []byte("openssh-key-v2\x00")}), "", ErrSSHKey},
		{"truncated header", pem.EncodeToMemory(&pem.Block{Type: sshPEMOpenSSH, Bytes: body[:40]}), "", ErrSSHKey},
		{"header trailing", pem.EncodeToMemory(&pem.Block{Type: sshPEMOpenSSH, Bytes: append(append([]byte{}, body...), 0)}), "", ErrSSHKey},
		{"header pub invalid", opensshContainer("none", "none", nil, []byte{0, 0, 0, 1, 'x'}, edPrivSection(edKey[32:], edKey)), "", ErrSSHKey},
		{"header pub over max", opensshContainer("none", "none", nil, make([]byte, MaxSSHPublicKey+1), nil), "", ErrSSHKeyLimit},
		// Without the header check the wrong passphrase would be reported after a bcrypt run.
		{"header rsa above 8192", opensshContainer("aes256-ctr", "bcrypt", bcryptOpts(16), rsaPublicBlob(8193), make([]byte, 64)), "wrong", ErrSSHKeyLimit},
		{"unknown kdf", opensshContainer("aes256-ctr", "scrypt", nil, edPub.Marshal(), make([]byte, 64)), "", ErrSSHKey},
		{"bcrypt rounds above max", opensshContainer("aes256-ctr", "bcrypt", bcryptOpts(MaxSSHBcryptRounds+1), edPub.Marshal(), make([]byte, 64)), "wrong", ErrSSHKeyLimit},
		{"bcrypt opts trailing", opensshContainer("aes256-ctr", "bcrypt", append(bcryptOpts(16), 0), edPub.Marshal(), make([]byte, 64)), "wrong", ErrSSHKey},
		{"no passphrase", enc, "", ErrSSHPassphraseNeeded},
		{"wrong passphrase", enc, "wrong", ErrSSHPassphrase},
		{"unknown cipher", opensshContainer("aes128-gcm@openssh.com", "bcrypt", bcryptOpts(16), edPub.Marshal(), make([]byte, 64)), "pw", ErrSSHKey},
		{"broken private section", opensshContainer("none", "none", nil, edPub.Marshal(), []byte{1, 2, 3}), "", ErrSSHKey},
		{"ed25519 stored half differs", opensshContainer("none", "none", nil, edPub.Marshal(), edPrivSection(edKey[32:], wrongHalf)), "", ErrSSHKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseSSHPrivateKey(c.data, []byte(c.pass))
			wantErr(t, err, c.want)
		})
	}
}

// TestBcryptRoundsLimit checks the boundary of the rounds limit without running bcrypt (1024 rounds take seconds).
func TestBcryptRoundsLimit(t *testing.T) {
	if err := checkBcryptOptions(bcryptOpts(MaxSSHBcryptRounds)); err != nil {
		t.Fatal(err)
	}
	wantErr(t, checkBcryptOptions(bcryptOpts(MaxSSHBcryptRounds+1)), ErrSSHKeyLimit)
	wantErr(t, checkBcryptOptions(bcryptOpts(16)[:3]), ErrSSHKey)
}

// padTo appends newlines to a PEM text up to n bytes.
func padTo(b []byte, n int) []byte {
	return append(append([]byte{}, b...), bytes.Repeat([]byte("\n"), n-len(b))...)
}

func pemBody(t *testing.T, b []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(b)
	return block.Bytes
}

func TestSSHPublicKeys(t *testing.T) {
	for _, c := range []struct {
		bits int
		want error
	}{{2047, ErrSSHKeyLimit}, {2048, nil}, {8192, nil}, {8193, ErrSSHKeyLimit}} {
		if err := CheckSSHPublicKey(rsaPublicBlob(c.bits)); !errors.Is(err, c.want) {
			t.Fatalf("rsa %d: %v", c.bits, err)
		}
	}
	sk := sshString(sshString(sshString(nil, []byte("sk-ssh-ed25519@openssh.com")), make([]byte, 32)), []byte("ssh:"))
	wantErr(t, CheckSSHPublicKey(sk), ErrSSHKey)
	wantErr(t, CheckSSHPublicKey([]byte{1}), ErrSSHKey)
	wantErr(t, CheckSSHPublicKey(make([]byte, MaxSSHPublicKey+1)), ErrSSHKeyLimit)
	wantErr(t, CheckSSHPublicKey(make([]byte, MaxSSHPublicKey)), ErrSSHKey)
	if _, err := SSHFingerprint([]byte{1}); !errors.Is(err, ErrSSHKey) {
		t.Fatal(err)
	}
	if _, err := SSHPublicKeyType([]byte{1}); !errors.Is(err, ErrSSHKey) {
		t.Fatal(err)
	}
	for kind, want := range map[string]string{SSHKindEd25519: SSHTypeEd25519, SSHKindECDSA: SSHTypeECDSA256} {
		if typ, err := SSHPublicKeyType(generated(t)[kind].PublicBlob()); err != nil || typ != want {
			t.Fatalf("%s: %q %v", kind, typ, err)
		}
	}

	line := generated(t)[SSHKindEd25519].AuthorizedKey("")
	if strings.Count(line, " ") != 1 {
		t.Fatalf("line without comment: %q", line)
	}
	if _, c, err := ParseSSHAuthorizedKey(line + " a comment"); err != nil || c != "a comment" {
		t.Fatalf("comment %q, %v", c, err)
	}
	_, _, err := ParseSSHAuthorizedKey("no-pty " + line)
	wantErr(t, err, ErrSSHKey)
	_, _, err = ParseSSHAuthorizedKey(line + "\n" + line)
	wantErr(t, err, ErrSSHKey)
	_, _, err = ParseSSHAuthorizedKey("ssh-ed25519 !!!")
	wantErr(t, err, ErrSSHKey)
	_, _, err = ParseSSHAuthorizedKey(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(mustPub(t, rsaPublicBlob(1024))))))
	wantErr(t, err, ErrSSHKeyLimit)
	_, _, err = ParseSSHAuthorizedKey(line + " " + strings.Repeat("c", MaxSSHKeyData))
	wantErr(t, err, ErrSSHKeyLimit)
	if _, _, err := ParseSSHAuthorizedKey(line + " " + strings.Repeat("c", MaxSSHKeyData-len(line)-1)); err != nil {
		t.Fatalf("line of exactly the limit: %v", err)
	}
	if _, _, err := ParseSSHAuthorizedKey(line + "\n\n"); err != nil {
		t.Fatalf("trailing blank lines: %v", err)
	}
}

func mustPub(t *testing.T, blob []byte) ssh.PublicKey {
	t.Helper()
	p, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// hostSigner returns an x/crypto signer of a generated key.
func hostSigner(t *testing.T, kind string) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(generated(t)[kind].priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sigBytes(t *testing.T, s ssh.Signer, alg string, data []byte) []byte {
	t.Helper()
	sig, err := s.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, alg)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(sig)
}

// hostCert certifies the Ed25519 test key as a host key with the CA, after edit.
func hostCert(t *testing.T, ca ssh.Signer, edit func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{Key: hostSigner(t, SSHKindEd25519).PublicKey(), CertType: ssh.HostCert,
		ValidPrincipals: []string{"web-01.example.org"}, ValidAfter: 1000, ValidBefore: 3000}
	if edit != nil {
		edit(c)
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerifySSHSessionBind(t *testing.T) {
	sid := bytes.Repeat([]byte{1}, 32)
	host := hostSigner(t, SSHKindEd25519)
	rsaHost := hostSigner(t, SSHKindRSA)
	ca := hostSigner(t, SSHKindECDSA)
	hostBlob := host.PublicKey().Marshal()
	good := sigBytes(t, host, SSHTypeEd25519, sid)

	h, err := VerifySSHSessionBind(hostBlob, sid, good, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Blob, hostBlob) || !bytes.Equal(h.Key, hostBlob) || h.CA != nil {
		t.Fatalf("plain host %+v", h)
	}
	sid64 := bytes.Repeat([]byte{2}, MaxSSHSessionID)
	if _, err := VerifySSHSessionBind(hostBlob, sid64, sigBytes(t, host, SSHTypeEd25519, sid64), 0); err != nil {
		t.Fatalf("64-byte session id: %v", err)
	}
	rb := rsaHost.PublicKey().Marshal()
	if _, err := VerifySSHSessionBind(rb, sid, sigBytes(t, rsaHost, SSHAlgRSASHA512, sid), 0); err != nil {
		t.Fatalf("rsa-sha2-512: %v", err)
	}

	cert := hostCert(t, ca, nil)
	h, err = VerifySSHSessionBind(cert.Marshal(), sid, good, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Key, hostBlob) || !bytes.Equal(h.CA, ca.PublicKey().Marshal()) || !bytes.Equal(h.Blob, cert.Marshal()) {
		t.Fatalf("certificate host %+v", h)
	}

	sid65 := bytes.Repeat([]byte{2}, MaxSSHSessionID+1)
	rsaCA, _ := ssh.NewSignerWithAlgorithms(rsaHost.(ssh.AlgorithmSigner), []string{SSHTypeRSA})
	smallRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallSigner, _ := ssh.NewSignerFromKey(smallRSA)
	smallCA, _ := ssh.NewSignerWithAlgorithms(smallSigner.(ssh.AlgorithmSigner), []string{SSHAlgRSASHA256})
	manyPrincipals := func(c *ssh.Certificate) {
		for i := range 600 {
			c.ValidPrincipals = append(c.ValidPrincipals, fmt.Sprintf("host-%04d.example.org", i))
		}
	}
	tampered := hostCert(t, ca, nil)
	tampered.ValidBefore = 4000 // after signing
	cases := []struct {
		name           string
		host, sid, sig []byte
		now            uint64
	}{
		{"empty session id", hostBlob, nil, sigBytes(t, host, SSHTypeEd25519, nil), 0},
		{"session id over 64", hostBlob, sid65, sigBytes(t, host, SSHTypeEd25519, sid65), 0},
		{"host key garbage", []byte{1, 2}, sid, good, 0},
		{"host key unsupported", smallSigner.PublicKey().Marshal(), sid, sigBytes(t, smallSigner, SSHAlgRSASHA256, sid), 0},
		{"signature trailing", hostBlob, sid, append(append([]byte{}, good...), 0), 0},
		{"signature ssh-rsa", rb, sid, sigBytes(t, rsaHost, SSHTypeRSA, sid), 0},
		{"signature wrong", hostBlob, sid, sigBytes(t, host, SSHTypeEd25519, []byte("other")), 0},
		{"user certificate", hostCert(t, ca, func(c *ssh.Certificate) { c.CertType = ssh.UserCert }).Marshal(), sid, good, 2000},
		{"certificate without principals", hostCert(t, ca, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"x"} }).Marshal(), sid, good, 2000},
		{"certificate key unsupported", hostCert(t, ca, func(c *ssh.Certificate) { c.Key = smallSigner.PublicKey() }).Marshal(), sid, sigBytes(t, smallSigner, SSHAlgRSASHA256, sid), 2000},
		{"certificate CA unsupported", hostCert(t, smallCA, nil).Marshal(), sid, good, 2000},
		{"certificate CA signature ssh-rsa", hostCert(t, rsaCA, nil).Marshal(), sid, good, 2000},
		{"certificate expired", cert.Marshal(), sid, good, 3000},
		{"certificate not yet valid", cert.Marshal(), sid, good, 999},
		{"certificate signature broken", tampered.Marshal(), sid, good, 2000},
		{"certificate over max size", hostCert(t, ca, manyPrincipals).Marshal(), sid, good, 2000},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "certificate without principals" {
				// SignCert refuses an empty list; clear it after signing (the signature no longer matters: the
				// principal check comes first).
				cc := hostCert(t, ca, nil)
				cc.ValidPrincipals = nil
				c.host = cc.Marshal()
			}
			_, err := VerifySSHSessionBind(c.host, c.sid, c.sig, c.now)
			wantErr(t, err, ErrSSHBind)
		})
	}
	// The oversized certificate is valid apart from its size.
	big := hostCert(t, ca, manyPrincipals)
	if len(big.Marshal()) <= MaxSSHPublicKey {
		t.Fatalf("certificate of %d bytes is not over the limit", len(big.Marshal()))
	}
	if _, err := ssh.ParsePublicKey(big.Marshal()); err != nil {
		t.Fatal(err)
	}
	// A certificate of exactly the limit is accepted (Ed25519 CA: fixed signature size).
	edCA := hostSigner(t, SSHKindEd25519)
	filler := 1
	exact := func() *ssh.Certificate {
		return hostCert(t, edCA, func(c *ssh.Certificate) {
			for i := range 300 {
				c.ValidPrincipals = append(c.ValidPrincipals, fmt.Sprintf("host-%04d.example.org", i))
			}
			c.ValidPrincipals = append(c.ValidPrincipals, strings.Repeat("p", filler))
		})
	}
	filler += MaxSSHPublicKey - len(exact().Marshal())
	at := exact()
	if len(at.Marshal()) != MaxSSHPublicKey {
		t.Fatalf("certificate of %d bytes", len(at.Marshal()))
	}
	if _, err := VerifySSHSessionBind(at.Marshal(), sid, good, 2000); err != nil {
		t.Fatalf("certificate of exactly the limit: %v", err)
	}
}

// TestSSHReader checks the reader at the edges: a last byte is readable, and a failed read leaves nothing to read.
func TestSSHReader(t *testing.T) {
	r := newSSHReader([]byte{5})
	if r.byte1() != 5 || !r.done() {
		t.Fatal("last byte")
	}
	r = newSSHReader(nil)
	if r.byte1() != 0 || r.ok || r.done() {
		t.Fatal("byte past the end")
	}
	r = newSSHReader([]byte{0, 0, 0, 9, 1, 2})
	if r.str() != nil || r.ok {
		t.Fatal("short string")
	}
	if r.byte1() != 0 {
		t.Fatal("a failed reader returned data")
	}
}

// userauthData builds the data of a userauth sign request.
type userauthData struct {
	sid                        []byte
	msg                        byte
	user, service, method, alg string
	hasSig                     byte
	key, host, trailing        []byte
	withHost                   bool
}

func (u userauthData) bytes() []byte {
	b := sshString(nil, u.sid)
	b = append(b, u.msg)
	b = sshString(b, []byte(u.user))
	b = sshString(b, []byte(u.service))
	b = sshString(b, []byte(u.method))
	b = append(b, u.hasSig)
	b = sshString(b, []byte(u.alg))
	b = sshString(b, u.key)
	if u.withHost {
		b = sshString(b, u.host)
	}
	return append(b, u.trailing...)
}

func goodUserauth() userauthData {
	return userauthData{sid: bytes.Repeat([]byte{1}, 32), msg: 50, user: "git", service: "ssh-connection",
		method: "publickey", hasSig: 1, alg: SSHTypeEd25519, key: []byte("key")}
}

func sshsigData(ns string, reserved []byte, alg string, hash []byte) []byte {
	b := []byte(sshSigMagic)
	b = sshString(b, []byte(ns))
	b = sshString(b, reserved)
	b = sshString(b, []byte(alg))
	return sshString(b, hash)
}

func TestClassifySSHSignData(t *testing.T) {
	d, err := ClassifySSHSignData(goodUserauth().bytes())
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != SSHSignUserauth || d.User != "git" || d.KeyAlg != SSHTypeEd25519 || string(d.KeyBlob) != "key" ||
		d.HostKey != nil || d.Hostbound || len(d.SessionID) != 32 {
		t.Fatalf("%+v", d)
	}
	hb := goodUserauth()
	hb.method, hb.withHost, hb.host = sshMethodHostPK, true, []byte("host")
	if d, err := ClassifySSHSignData(hb.bytes()); err != nil || string(d.HostKey) != "host" || !d.Hostbound {
		t.Fatalf("hostbound: %+v %v", d, err)
	}
	for _, alg := range []struct {
		name string
		n    int
	}{{"sha256", 32}, {"sha512", 64}} {
		d, err := ClassifySSHSignData(sshsigData("git", nil, alg.name, make([]byte, alg.n)))
		if err != nil || d.Kind != SSHSignSSHSIG || d.Namespace != "git" {
			t.Fatalf("%s: %+v %v", alg.name, d, err)
		}
	}
	ns64 := strings.Repeat("a", MaxSSHNamespace)
	if _, err := ClassifySSHSignData(sshsigData(ns64, nil, "sha256", make([]byte, 32))); err != nil {
		t.Fatalf("64-byte namespace: %v", err)
	}
	if _, err := ClassifySSHSignData(sshsigData("file@example.org_A-9.", nil, "sha256", make([]byte, 32))); err != nil {
		t.Fatalf("namespace alphabet: %v", err)
	}
	// Exactly the size limit is accepted, one byte more is not (the key blob is not interpreted here).
	atMax := goodUserauth()
	atMax.key = make([]byte, MaxSSHSignData-len(atMax.bytes())+len(atMax.key))
	if _, err := ClassifySSHSignData(atMax.bytes()); err != nil {
		t.Fatalf("at max: %v", err)
	}
	overMax := atMax
	overMax.key = append(append([]byte{}, atMax.key...), 0)

	edit := func(f func(*userauthData)) []byte {
		u := goodUserauth()
		f(&u)
		return u.bytes()
	}
	cases := map[string][]byte{
		"over max size":           overMax.bytes(),
		"empty":                   nil,
		"truncated userauth":      goodUserauth().bytes()[:20],
		"userauth trailing":       edit(func(u *userauthData) { u.trailing = []byte{0} }),
		"publickey with host key": edit(func(u *userauthData) { u.withHost, u.host = true, []byte("h") }),
		"hostbound without host":  edit(func(u *userauthData) { u.method = sshMethodHostPK }),
		"empty session id":        edit(func(u *userauthData) { u.sid = nil }),
		"session id over 64":      edit(func(u *userauthData) { u.sid = make([]byte, MaxSSHSessionID+1) }),
		"message 51":              edit(func(u *userauthData) { u.msg = 51 }),
		"user over 256":           edit(func(u *userauthData) { u.user = strings.Repeat("u", MaxSSHUser+1) }),
		"service":                 edit(func(u *userauthData) { u.service = "ssh-userauth" }),
		"method password":         edit(func(u *userauthData) { u.method = "password" }),
		"no signature flag":       edit(func(u *userauthData) { u.hasSig = 0 }),
		"signature flag 2":        edit(func(u *userauthData) { u.hasSig = 2 }),
		"sshsig truncated":        sshsigData("git", nil, "sha256", make([]byte, 32))[:20],
		"sshsig trailing":         append(sshsigData("git", nil, "sha256", make([]byte, 32)), 0),
		"sshsig reserved":         sshsigData("git", []byte{1}, "sha256", make([]byte, 32)),
		"sshsig empty namespace":  sshsigData("", nil, "sha256", make([]byte, 32)),
		"sshsig long namespace":   sshsigData(ns64+"a", nil, "sha256", make([]byte, 32)),
		"sshsig namespace char":   sshsigData("git hub", nil, "sha256", make([]byte, 32)),
		"sshsig sha1":             sshsigData("git", nil, "sha1", make([]byte, 20)),
		"sshsig hash length":      sshsigData("git", nil, "sha512", make([]byte, 32)),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ClassifySSHSignData(data)
			wantErr(t, err, ErrSSHSignData)
		})
	}
	// 256-byte user and 64-byte session id are accepted.
	if _, err := ClassifySSHSignData(edit(func(u *userauthData) {
		u.user, u.sid = strings.Repeat("u", MaxSSHUser), make([]byte, MaxSSHSessionID)
	})); err != nil {
		t.Fatal(err)
	}
}
