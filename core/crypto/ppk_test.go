package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"strings"
	"testing"
)

var ppkKDF = &Argon2Params{Variant: Argon2id, Memory: 64, Iterations: 1, Parallelism: 1, Salt: []byte("saltsaltsalt")}

func ppkKeys(t *testing.T) map[string]*SSHKey {
	t.Helper()
	out := map[string]*SSHKey{}
	for _, kind := range []string{SSHKindEd25519, SSHKindECDSA} {
		k, err := GenerateSSHKey(kind)
		if err != nil {
			t.Fatal(err)
		}
		out[k.Type()] = k
	}
	for _, c := range []elliptic.Curve{elliptic.P384(), elliptic.P521()} {
		e, _ := ecdsa.GenerateKey(c, rand.Reader)
		k, _ := newSSHKey(e, false)
		out[k.Type()] = k
	}
	out[SSHTypeRSA] = rsaTestKey(t)
	return out
}

// rsaTestKey is a cached 2048-bit key (generation is slow).
var rsaCached *SSHKey

func rsaTestKey(t *testing.T) *SSHKey {
	t.Helper()
	if rsaCached == nil {
		r, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rsaCached, _ = newSSHKey(r, false)
	}
	return rsaCached
}

func TestPPKRoundTrip(t *testing.T) {
	for typ, k := range ppkKeys(t) {
		for _, version := range []int{2, 3} {
			for _, pass := range []string{"", "secret"} {
				text, err := MarshalPPK(k, "my key", []byte(pass), version, ppkKDF)
				if err != nil {
					t.Fatal(err)
				}
				f, err := ParsePPK([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
				if err != nil {
					t.Fatal(typ, version, pass, err)
				}
				if f.Comment() != "my key" || f.Encrypted() != (pass != "") {
					t.Fatal("header")
				}
				if (f.KDF() != nil) != (version == 3 && pass != "") {
					t.Fatal("kdf")
				}
				got, err := f.Open([]byte(pass))
				if err != nil {
					t.Fatal(typ, version, pass, err)
				}
				if !bytes.Equal(got.PublicBlob(), k.PublicBlob()) {
					t.Fatal("key differs", typ)
				}
				if pass == "" {
					continue
				}
				_, err = f.Open(nil)
				wantErr(t, err, ErrSSHPassphraseNeeded)
				_, err = f.Open([]byte("wrong"))
				wantErr(t, err, ErrSSHPassphrase)
			}
		}
	}
}

func TestPPKKDFVariants(t *testing.T) {
	k, _ := GenerateSSHKey(SSHKindEd25519)
	for _, v := range []Argon2Variant{Argon2d, Argon2i, Argon2id} {
		p := *ppkKDF
		p.Variant = v
		text, err := MarshalPPK(k, "", []byte("pw"), 3, &p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := ParsePPK([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if f.KDF().Variant != v {
			t.Fatal("variant")
		}
		if _, err := f.Open([]byte("pw")); err != nil {
			t.Fatal(err)
		}
	}
	bad := *ppkKDF
	bad.Iterations = 0
	_, err := MarshalPPK(k, "", []byte("pw"), 3, &bad)
	wantErr(t, err, ErrKDFParams)
	text, _ := MarshalPPK(k, "", []byte("pw"), 3, ppkKDF)
	f, _ := ParsePPK([]byte(strings.Replace(text, "Argon2-Passes: 1", "Argon2-Passes: 0", 1)))
	_, err = f.Open([]byte("pw"))
	wantErr(t, err, ErrKDFParams)
}

// ppkFile builds a file with a correct MAC around raw blobs (unencrypted, version 3).
func ppkFile(alg string, public, private []byte) []byte {
	f := &PPKFile{version: 3, algorithm: alg, encryption: ppkEncNone, public: public, private: private}
	f.mac = f.macOf(nil, private)
	return []byte(f.text())
}

func mp(n *big.Int) []byte { return ppkMPIntBytes(n.Bytes()) }

func TestPPKMalformed(t *testing.T) {
	k, _ := GenerateSSHKey(SSHKindEd25519)
	good, _ := MarshalPPK(k, "c", nil, 3, nil)
	enc, _ := MarshalPPK(k, "c", []byte("pw"), 2, nil)
	cases := map[string]string{
		"version 1":       strings.Replace(good, "File-3", "File-1", 1),
		"no colon":        strings.Replace(good, "Encryption: none", "Encryption none", 1),
		"field name":      strings.Replace(good, "Comment:", "Kommentar:", 1),
		"encryption":      strings.Replace(good, "Encryption: none", "Encryption: aes128-cbc", 1),
		"bad number":      strings.Replace(good, "Public-Lines: ", "Public-Lines: x", 1),
		"too many lines":  strings.Replace(good, "Public-Lines: ", "Public-Lines: 1025", 1),
		"past the end":    strings.Replace(good, "Private-Lines: ", "Private-Lines: 9", 1),
		"base64":          afterLine(good, "Public-Lines: ", "!"),
		"hex":             strings.Replace(good, "Private-MAC: ", "Private-MAC: zz", 1),
		"trailing":        good + "junk\n",
		"empty":           "",
		"kdf name":        strings.Replace(strings.Replace(enc, "File-2", "File-3", 1), "Private-Lines", "Key-Derivation: scrypt\nPrivate-Lines", 1),
		"missing kdf":     strings.Replace(enc, "File-2", "File-3", 1),
		"truncated lines": strings.Join(strings.Split(good, "\n")[:3], "\n"),
		// a count past the end whose lines are missing: the MAC line that follows must not be read as the next field
		"count without lines": withoutBlob(good, "Private-Lines: ", "Private-Lines: 3"),
	}
	for name, text := range cases {
		if _, err := ParsePPK([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := ParsePPK(make([]byte, MaxPPKFile+1))
	wantErr(t, err, ErrSSHKeyLimit)
	if _, err := ParsePPK([]byte(good + "\n\n")); err != nil {
		t.Fatal("trailing empty lines", err)
	}
}

// withoutBlob replaces the count line of a blob (starting with prefix) and its lines by line.
func withoutBlob(text, prefix, line string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if n, ok := strings.CutPrefix(l, prefix); ok {
			count := int(n[0] - '0')
			return strings.Join(append(append(lines[:i:i], line), lines[i+1+count:]...), "\n")
		}
	}
	return text
}

func TestPPKBadKeys(t *testing.T) {
	ed, _ := GenerateSSHKey(SSHKindEd25519)
	edPub := ed.PublicBlob()
	seed := ed.priv.(interface{ Seed() []byte }).Seed()
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	eck, _ := newSSHKey(ec, false)
	ecPub := eck.PublicBlob()
	rk := rsaTestKey(t).priv.(*rsa.PrivateKey)
	rsaPub := rsaTestKey(t).PublicBlob()
	rsaPriv := func(d, p, q *big.Int) []byte {
		var b []byte
		for _, v := range []*big.Int{d, p, q, rk.Precomputed.Qinv} {
			b = sshString(b, mp(v))
		}
		return b
	}
	rsaPubWith := func(e, n []byte) []byte {
		return sshString(sshString(sshString(nil, []byte(SSHTypeRSA)), e), n)
	}
	huge := new(big.Int).Lsh(big.NewInt(1), MaxSSHRSABits+8)
	cases := []struct {
		name          string
		alg           string
		public, priv  []byte
		want          error
		wantSSHKeyErr bool
	}{
		{"ok ed25519", SSHTypeEd25519, edPub, sshString(nil, seed), nil, false},
		{"alg mismatch", SSHTypeEd25519, ecPub, sshString(nil, seed), ErrPPK, false},
		{"dsa", "ssh-dss", sshString(nil, []byte("ssh-dss")), nil, ErrSSHKey, false},
		{"long seed", SSHTypeEd25519, edPub, sshString(nil, make([]byte, 33)), ErrSSHKey, false},
		{"other public", SSHTypeEd25519, edPub, sshString(nil, make([]byte, 32)), ErrSSHKey, false},
		{"trailing public", SSHTypeEd25519, append(append([]byte{}, edPub...), 0), sshString(nil, seed), ErrSSHKey, false},
		{"trailing private", SSHTypeEd25519, edPub, append(sshString(nil, seed), 0), ErrSSHKey, false},
		{"truncated private", SSHTypeEd25519, edPub, []byte{0, 0, 0, 9}, ErrSSHKey, false},
		{"ok ecdsa", SSHTypeECDSA256, ecPub, sshString(nil, mp(new(big.Int).SetBytes(must(ec.Bytes())))), nil, false},
		{"negative mpint", SSHTypeECDSA256, ecPub, sshString(nil, []byte{0x80, 1}), ErrSSHKey, false},
		{"big scalar", SSHTypeECDSA256, ecPub, sshString(nil, mp(huge)), ErrSSHKey, false},
		{"zero scalar", SSHTypeECDSA256, ecPub, sshString(nil, nil), ErrSSHKey, false},
		{"other point", SSHTypeECDSA256, ecPub, sshString(nil, mp(big.NewInt(5))), ErrSSHKey, false},
		{"ok rsa", SSHTypeRSA, rsaPub, rsaPriv(rk.D, rk.Primes[0], rk.Primes[1]), nil, false},
		{"rsa invalid", SSHTypeRSA, rsaPub, rsaPriv(big.NewInt(3), rk.Primes[0], rk.Primes[1]), ErrSSHKey, false},
		{"rsa big e", SSHTypeRSA, rsaPubWith(mp(huge), mp(rk.N)), rsaPriv(rk.D, rk.Primes[0], rk.Primes[1]), ErrSSHKey, false},
		{"rsa huge n", SSHTypeRSA, rsaPubWith(mp(big.NewInt(65537)), mp(huge)), rsaPriv(rk.D, rk.Primes[0], rk.Primes[1]), ErrSSHKey, false},
	}
	for _, c := range cases {
		f, err := ParsePPK(ppkFile(c.alg, c.public, c.priv))
		if err != nil {
			t.Fatal(c.name, err)
		}
		_, err = f.Open(nil)
		if c.want == nil {
			if err != nil {
				t.Fatal(c.name, err)
			}
			continue
		}
		wantErr(t, err, c.want)
	}
	// an unencrypted file with a wrong MAC is damaged, not a wrong passphrase
	text := string(ppkFile(SSHTypeEd25519, edPub, sshString(nil, seed)))
	i := strings.Index(text, "Private-MAC: ") + len("Private-MAC: ")
	repl := "00" // must differ from the random MAC's first byte, else nothing is damaged (1 in 256 runs)
	if text[i:i+2] == repl {
		repl = "ff"
	}
	damaged := text[:i] + repl + text[i+2:]
	f, _ := ParsePPK([]byte(damaged))
	_, err := f.Open(nil)
	wantErr(t, err, ErrPPK)
	// an encrypted private blob that is not a multiple of the block size
	encText, _ := MarshalPPK(ed, "", []byte("pw"), 2, nil)
	f, _ = ParsePPK([]byte(encText))
	f.private = f.private[:len(f.private)-1]
	_, err = f.Open([]byte("pw"))
	wantErr(t, err, ErrPPK)
	// padding of an encrypted blob: up to 15 bytes are accepted, 16 are not
	if !ppkRestOK(&sshReader{b: make([]byte, 15), ok: true}, true) || ppkRestOK(&sshReader{b: make([]byte, 16), ok: true}, true) {
		t.Fatal("padding")
	}
}

func TestPPKSeedWithZeroHighBytes(t *testing.T) {
	// a seed whose last bytes are zero is written shorter (little-endian unsigned) and read back padded
	seed := append(bytes.Repeat([]byte{7}, 30), 0, 0)
	k, _ := newSSHKey(edFromSeed(seed), false)
	text, err := MarshalPPK(k, "", nil, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ParsePPK([]byte(text))
	got, err := f.Open(nil)
	if err != nil || !bytes.Equal(got.PublicBlob(), k.PublicBlob()) {
		t.Fatal(err)
	}
}

func edFromSeed(seed []byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed) }

// afterLine inserts s at the start of the line after the first line that starts with prefix.
func afterLine(text, prefix, s string) string {
	i := strings.Index(text, prefix)
	j := i + strings.Index(text[i:], "\n") + 1
	return text[:j] + s + text[j:]
}

func TestPPKMPIntBytes(t *testing.T) {
	cases := []struct{ in, want []byte }{
		{nil, []byte{}}, {[]byte{0, 0}, []byte{}}, {[]byte{0x7f}, []byte{0x7f}}, {[]byte{0, 0x80}, []byte{0, 0x80}},
	}
	for _, c := range cases {
		if got := ppkMPIntBytes(c.in); !bytes.Equal(got, c.want) {
			t.Fatalf("%x: got %x", c.in, got)
		}
	}
}

// FuzzParsePPK: the PPK reader never panics; an opened key is a valid key of an allowed type.
func FuzzParsePPK(f *testing.F) {
	k, _ := GenerateSSHKey(SSHKindEd25519)
	for _, v := range []int{2, 3} {
		text, _ := MarshalPPK(k, "c", nil, v, nil)
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePPK(data)
		if err != nil {
			return
		}
		if p.KDF() != nil {
			return // a fuzzed Argon2 cost is not run here
		}
		key, err := p.Open(nil)
		if err == nil {
			if CheckSSHPublicKey(key.PublicBlob()) != nil {
				t.Fatal("invalid key opened")
			}
		}
	})
}
