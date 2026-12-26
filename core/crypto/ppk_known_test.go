package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

// An independent PPK writer, after the PuTTY documentation (puttygen, "PPK file format"), that shares no code with
// ppk.go: the key derivation, the MAC input and the line format are written out here.

func sshStr(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

type ppkSpec struct {
	version            int
	alg, comment, pass string
	public, private    []byte
	argon              string // Argon2id, Argon2i, Argon2d (version 3, encrypted)
	breakMAC           bool
	extra              []byte // appended to the private blob before the block padding (covered by the MAC)
}

func (s ppkSpec) text() string {
	enc := "none"
	if s.pass != "" {
		enc = "aes256-cbc"
	}
	private := append(append([]byte{}, s.private...), s.extra...)
	var cipherKey, iv, macKey []byte
	salt := []byte("salt-for-ppk-test")
	switch {
	case s.version == 2:
		h0 := sha1.Sum(append([]byte{0, 0, 0, 0}, s.pass...))
		h1 := sha1.Sum(append([]byte{0, 0, 0, 1}, s.pass...))
		cipherKey, iv = append(h0[:], h1[:]...)[:32], make([]byte, 16)
		m := sha1.Sum(append([]byte("putty-private-key-file-mac-key"), s.pass...))
		macKey = m[:]
	case s.pass != "":
		var k []byte
		switch s.argon {
		case "Argon2i":
			k = argon2.Key([]byte(s.pass), salt, 1, 64, 1, 80)
		default:
			k = argon2.IDKey([]byte(s.pass), salt, 1, 64, 1, 80)
		}
		cipherKey, iv, macKey = k[:32], k[32:48], k[48:]
	}
	if s.pass != "" {
		for len(private)%16 != 0 {
			private = append(private, 0x5a)
		}
	}
	h := sha256.New
	if s.version == 2 {
		h = sha1.New
	}
	mac := hmac.New(h, macKey)
	mac.Write(sshStr([]byte(s.alg), []byte(enc), []byte(s.comment), s.public, private))
	tag := mac.Sum(nil)
	if s.breakMAC {
		tag[0] ^= 1
	}
	out := private
	if s.pass != "" {
		b, _ := aes.NewCipher(cipherKey)
		out = make([]byte, len(private))
		cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, private)
	}
	lines := func(b []byte) string {
		s := base64.StdEncoding.EncodeToString(b)
		var ls []string
		for len(s) > 64 {
			ls = append(ls, s[:64])
			s = s[64:]
		}
		ls = append(ls, s)
		return itoa(len(ls)) + "\n" + strings.Join(ls, "\n") + "\n"
	}
	var t strings.Builder
	t.WriteString("PuTTY-User-Key-File-" + itoa(s.version) + ": " + s.alg + "\nEncryption: " + enc + "\nComment: " +
		s.comment + "\nPublic-Lines: " + lines(s.public))
	if s.version == 3 {
		if s.pass != "" {
			t.WriteString("Key-Derivation: " + s.argon + "\nArgon2-Memory: 64\nArgon2-Passes: 1\nArgon2-Parallelism: 1\n" +
				"Argon2-Salt: " + hex.EncodeToString(salt) + "\n")
		}
	}
	t.WriteString("Private-Lines: " + lines(out) + "Private-MAC: " + hex.EncodeToString(tag) + "\n")
	return t.String()
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 {
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
	}
	return b
}

func TestPPKIndependentWriter(t *testing.T) {
	ed, _ := GenerateSSHKey(SSHKindEd25519)
	seed := ed.priv.(interface{ Seed() []byte }).Seed()
	edPub := sshStr([]byte(SSHTypeEd25519), ed.PublicBlob()[19:])
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPoint, _ := ec.PublicKey.Bytes()
	ecD, _ := ec.Bytes()
	ecPub := sshStr([]byte(SSHTypeECDSA256), []byte("nistp256"), ecPoint)
	rk := rsaTestKey(t).priv.(*rsa.PrivateKey)
	rsaPub := sshStr([]byte(SSHTypeRSA), mpint(big.NewInt(int64(rk.E))), mpint(rk.N))
	rsaPriv := sshStr(mpint(rk.D), mpint(rk.Primes[0]), mpint(rk.Primes[1]), mpint(rk.Precomputed.Qinv))
	keys := []ppkSpec{
		{alg: SSHTypeEd25519, public: edPub, private: sshStr(seed)},
		{alg: SSHTypeECDSA256, public: ecPub, private: sshStr(mpint(new(big.Int).SetBytes(ecD)))},
		{alg: SSHTypeRSA, public: rsaPub, private: rsaPriv},
	}
	for _, k := range keys {
		for _, v := range []int{2, 3} {
			for _, pass := range []string{"", "pw"} {
				for _, argon := range []string{"Argon2id", "Argon2i"} {
					s := k
					s.version, s.pass, s.comment, s.argon = v, pass, "c", argon
					f, err := ParsePPK([]byte(s.text()))
					if err != nil {
						t.Fatal(k.alg, v, pass, err)
					}
					got, err := f.Open([]byte(pass + ""))
					if err != nil {
						t.Fatal(k.alg, v, pass, argon, err)
					}
					if got.Type() != k.alg {
						t.Fatal("type")
					}
					if !strings.Contains(got.MarshalOpenSSH("c", nil), "OPENSSH PRIVATE KEY") {
						t.Fatal("marshal")
					}
					if pass == "" {
						if _, err := f.Open([]byte("ignored")); err != nil {
							t.Fatal("a passphrase for an unencrypted file is ignored", err)
						}
					}
					s.breakMAC = true
					f, _ = ParsePPK([]byte(s.text()))
					if _, err := f.Open([]byte(pass)); err == nil {
						t.Fatal("broken MAC accepted")
					}
				}
			}
		}
	}
	// the public blob names another algorithm than the header (in both orders)
	for _, c := range []struct {
		alg    string
		public []byte
	}{{SSHTypeEd25519, ecPub}, {SSHTypeECDSA256, edPub}} {
		f, err := ParsePPK([]byte(ppkSpec{version: 3, alg: c.alg, public: c.public, private: sshStr(seed)}.text()))
		noErrT(t, err)
		_, err = f.Open(nil)
		wantErr(t, err, ErrPPK)
	}
	// a seed with a 33rd (zero) byte, and an exponent whose low bits are 65537
	f, _ := ParsePPK([]byte(ppkSpec{version: 3, alg: SSHTypeEd25519, public: edPub, private: sshStr(append(seed, 0))}.text()))
	_, err := f.Open(nil)
	wantErr(t, err, ErrSSHKey)
	bigE := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(int64(rk.E)))
	pubBigE := sshStr([]byte(SSHTypeRSA), mpint(bigE), mpint(rk.N))
	f, _ = ParsePPK([]byte(ppkSpec{version: 3, alg: SSHTypeRSA, public: pubBigE, private: rsaPriv}.text()))
	_, err = f.Open(nil)
	wantErr(t, err, ErrSSHKey)
	// a field name that sorts before the expected one, an unknown KDF name in an otherwise valid file, a number of
	// lines that is negative as a 32-bit int
	good := ppkSpec{version: 3, alg: SSHTypeEd25519, public: edPub, private: sshStr(seed), pass: "pw", argon: "Argon2id"}.text()
	for _, bad := range []string{strings.Replace(good, "Comment:", "Commen:", 1),
		strings.Replace(good, "Key-Derivation: Argon2id", "Key-Derivation: Argon2x", 1),
		strings.Replace(good, "Public-Lines: ", "Public-Lines: 429496729", 1)} {
		if _, err := ParsePPK([]byte(bad)); err == nil {
			t.Fatal("accepted")
		}
	}
	_, err = ParsePPK(make([]byte, MaxPPKFile))
	wantErr(t, err, ErrPPK)
	_ = x509.MarshalPKCS8PrivateKey
	// After the key an encrypted file carries less than one block of padding: with the 36-byte private blob of an
	// Ed25519 key, 0 or 12 extra bytes leave 12 bytes after the key, 13 or 28 extra bytes leave 28 (MAC-valid) and
	// are refused.
	for _, c := range []struct {
		extra int
		ok    bool
	}{{0, true}, {12, true}, {13, false}, {28, false}} {
		s := ppkSpec{version: 3, alg: SSHTypeEd25519, public: edPub, private: sshStr(seed), pass: "pw", argon: "Argon2id",
			extra: bytes.Repeat([]byte{0x5a}, c.extra)}
		f, err := ParsePPK([]byte(s.text()))
		noErrT(t, err)
		_, err = f.Open([]byte("pw"))
		if c.ok {
			noErrT(t, err)
		} else {
			wantErr(t, err, ErrSSHKey)
		}
	}
}

// TestPPKWriteBlob checks the line format of the test writer: base64 in lines of 64 characters, the last one
// shorter or full, never empty (puttygen).
func TestPPKWriteBlob(t *testing.T) {
	for _, c := range []struct {
		n    int
		want []int // line lengths
	}{{0, []int{0}}, {47, []int{64}}, {48, []int{64}}, {49, []int{64, 4}}, {96, []int{64, 64}}, {97, []int{64, 64, 4}}} {
		var b strings.Builder
		ppkWriteBlob(&b, "X", bytes.Repeat([]byte{7}, c.n))
		lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		if lines[0] != "X: "+itoa(len(c.want)) || len(lines) != len(c.want)+1 {
			t.Fatalf("%d bytes: %q", c.n, b.String())
		}
		for i, l := range lines[1:] {
			if len(l) != c.want[i] {
				t.Fatalf("%d bytes: line %d has %d characters, want %d", c.n, i, len(l), c.want[i])
			}
		}
		// Read back, the blob may end at the last line.
		r := &ppkLines{lines: lines}
		if got := r.blob("X"); r.bad || !bytes.Equal(got, bytes.Repeat([]byte{7}, c.n)) {
			t.Fatalf("%d bytes read back: %x", c.n, got)
		}
	}
}

func noErrT(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestImportPrimitiveBoundaries(t *testing.T) {
	if k, err := PBKDF2SHA256([]byte("p"), []byte("s"), 1, 1); err != nil || len(k) != 1 {
		t.Fatal("length 1", err)
	}
	if testing.Short() {
		t.Skip("PBKDF2 at the hard limit takes seconds")
	}
	if _, err := PBKDF2SHA256([]byte("p"), []byte("s"), MaxPBKDF2Iterations, 32); err != nil {
		t.Fatal("iterations at the limit", err)
	}
	prk := Secret(bytes.Repeat([]byte{1}, 33))
	got, err := HKDFExpand(prk, []byte("i"), 1)
	want, _ := hkdf.Expand(sha256.New, prk, "i", 1)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("33-byte prk, length 1", err)
	}
	// the encrypt-then-MAC tag covers the IV and the ciphertext
	enc, mac := Secret(bytes.Repeat([]byte{1}, 32)), Secret(bytes.Repeat([]byte{2}, 32))
	iv := bytes.Repeat([]byte{3}, 16)
	ct, tag, _ := EncThenMACSeal(enc, mac, iv, []byte("x"))
	m := hmac.New(sha256.New, mac)
	m.Write(iv)
	m.Write(ct)
	if !bytes.Equal(tag, m.Sum(nil)) {
		t.Fatal("tag")
	}
	_, err = ParseSSHPKCS8(make([]byte, MaxSSHKeyData))
	wantErr(t, err, ErrSSHKey)
}
