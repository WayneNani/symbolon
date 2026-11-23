package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// skKey emulates an Ed25519 key on a FIDO2 security key: its signatures carry flags and a counter after the
// Ed25519 signature, over SHA-256(application) || flags || counter || SHA-256(data).
type skKey struct {
	priv  ed25519.PrivateKey
	flags byte
	blob  []byte
}

const skApp = "ssh:symbolon-test"

func newSKKey(t *testing.T) *skKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := ssh.Marshal(struct {
		Type string
		Pub  []byte
		App  string
	}{SSHTypeSKEd25519, priv.Public().(ed25519.PublicKey), skApp})
	return &skKey{priv: priv, flags: skFlagsRequired, blob: blob}
}

func (k *skKey) rawSign(data []byte) ssh.Signature {
	app := sha256.Sum256([]byte(skApp))
	md := sha256.Sum256(data)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], 9)
	in := append(append(append(app[:], k.flags), counter[:]...), md[:]...)
	return ssh.Signature{Format: SSHTypeSKEd25519, Blob: ed25519.Sign(k.priv, in), Rest: append([]byte{k.flags}, counter[:]...)}
}

// forgeSSHSIG builds an SSHSIG with the given fields whose signature (by sign) is over exactly those fields.
func forgeSSHSIG(pub []byte, sign func([]byte) ssh.Signature, msg []byte, f func(*sshsigBlob)) []byte {
	b := sshsigBlob{sshsigVersion, pub, "symbolon-tuf", nil, sshSigHashSHA512, nil}
	f(&b)
	sig := sign(sshsigSignedData(b.Namespace, b.Reserved, b.HashAlg, msg))
	b.Signature = ssh.Marshal(sig)
	return append([]byte(sshSigMagic), ssh.Marshal(b)...)
}

func edSSHKey(t *testing.T) *SSHKey {
	t.Helper()
	k, err := GenerateSSHKey(SSHKindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ecdsaBlob(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub.Marshal()
}

func TestSSHSIGKeys(t *testing.T) {
	ed := edSSHKey(t)
	sk := newSKKey(t)
	for blob, want := range map[string]string{string(ed.PublicBlob()): SSHTypeEd25519, string(sk.blob): SSHTypeSKEd25519} {
		if got, err := SSHSIGKeyType([]byte(blob)); err != nil || got != want {
			t.Fatalf("%q %v", got, err)
		}
	}
	bad := map[string]error{string(ecdsaBlob(t)): ErrSSHKey, "x": ErrSSHKey, string(make([]byte, MaxSSHPublicKey+1)): ErrSSHKeyLimit,
		string(make([]byte, MaxSSHPublicKey)): ErrSSHKey}
	for blob, want := range bad {
		if _, err := SSHSIGKeyType([]byte(blob)); !errors.Is(err, want) {
			t.Fatalf("%v, want %v", err, want)
		}
	}
	line := func(blob []byte) string {
		p, err := ssh.ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
	}
	for _, blob := range [][]byte{ed.PublicBlob(), sk.blob} {
		got, err := ParseSSHSIGKey(line(blob) + " comment")
		if err != nil || !bytes.Equal(got, blob) {
			t.Fatal(err)
		}
	}
	badLines := map[string]error{
		"no-pty " + line(ed.PublicBlob()):                   ErrSSHKey,
		line(ed.PublicBlob()) + "\n" + line(sk.blob):        ErrSSHKey,
		line(ecdsaBlob(t)):                                  ErrSSHKey,
		"ssh-ed25519 !":                                     ErrSSHKey,
		"ssh-ed25519 " + strings.Repeat("A", MaxSSHKeyData): ErrSSHKeyLimit,
		// exactly the limit: parsed (and refused as a key)
		"ssh-ed25519 " + strings.Repeat("A", MaxSSHKeyData-12): ErrSSHKey,
	}
	for l, want := range badLines {
		if _, err := ParseSSHSIGKey(l); !errors.Is(err, want) {
			t.Fatalf("%.40q: %v, want %v", l, err, want)
		}
	}
}

func TestSSHSIGArmor(t *testing.T) {
	k := edSSHKey(t)
	blob, err := k.SignSSHSIG("symbolon-release", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	a := ArmorSSHSIG(blob)
	got, err := DecodeSSHSIGArmor(a)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatal(err)
	}
	if pub, err := SSHSIGPublicKey(got); err != nil || !bytes.Equal(pub, k.PublicBlob()) {
		t.Fatal(err)
	}
	if _, err := DecodeSSHSIGArmor(append(bytes.Repeat([]byte(" "), MaxSSHSIGArmor-len(a)), a...)); err != nil {
		t.Fatal(err)
	}
	// Lines of 70 characters like ssh-keygen: 105 bytes are exactly two full lines, 106 bytes a third short one.
	for n, lines := range map[int]int{105: 2, 106: 3, 3: 1} {
		body := strings.Split(strings.TrimSpace(string(ArmorSSHSIG(make([]byte, n)))), "\n")
		body = body[1 : len(body)-1]
		if len(body) != lines {
			t.Fatalf("%d bytes: %d lines", n, len(body))
		}
		for _, l := range body[:lines-1] {
			if len(l) != 70 {
				t.Fatalf("%d bytes: line of %d", n, len(l))
			}
		}
	}
	inner := string(a[len(sshsigBegin) : len(a)-len(sshsigEnd)-1])
	bad := map[string]struct {
		in   []byte
		want error
	}{
		"too long":       {append(bytes.Repeat([]byte(" "), MaxSSHSIGArmor), a...), ErrTooLarge},
		"no begin":       {a[len(sshsigBegin):], ErrSSHSIG},
		"no end":         {bytes.TrimSuffix(bytes.TrimSpace(a), []byte(sshsigEnd)), ErrSSHSIG},
		"not base64":     {[]byte(sshsigBegin + "\n!!!!\n" + sshsigEnd), ErrSSHSIG},
		"garbage after":  {[]byte(sshsigBegin + inner + "!!\n" + sshsigEnd), ErrSSHSIG},
		"wrong magic":    {ArmorSSHSIG([]byte("SSHSIX")), ErrSSHSIG},
		"no magic":       {ArmorSSHSIG(ssh.Marshal(sshsigBlob{Version: 1})), ErrSSHSIG},
		"truncated":      {ArmorSSHSIG(append([]byte(sshSigMagic), 0, 0, 0, 1)), ErrSSHSIG},
		"version 2":      {ArmorSSHSIG(append([]byte(sshSigMagic), ssh.Marshal(sshsigBlob{Version: 2})...)), ErrSSHSIG},
		"blob too large": {ArmorSSHSIG(append([]byte(sshSigMagic), ssh.Marshal(sshsigBlob{1, make([]byte, MaxSSHSIG), "", nil, "", nil})...)), ErrTooLarge},
	}
	for name, c := range bad {
		if _, err := DecodeSSHSIGArmor(c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := SSHSIGPublicKey([]byte("x")); !errors.Is(err, ErrSSHSIG) {
		t.Fatal(err)
	}
	exact := append([]byte(sshSigMagic), ssh.Marshal(sshsigBlob{Version: 1})...)
	exact = append([]byte(sshSigMagic), ssh.Marshal(sshsigBlob{1, make([]byte, MaxSSHSIG-len(exact)), "", nil, "", nil})...)
	if len(exact) != MaxSSHSIG {
		t.Fatalf("built %d bytes", len(exact))
	}
	if _, err := SSHSIGPublicKey(exact); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySSHSIG(t *testing.T) {
	const ns = "symbolon-tuf"
	msg := []byte("message")
	ed := edSSHKey(t)
	edBlob := ed.PublicBlob()
	edSign := func(data []byte) ssh.Signature {
		return *must(ed.signer.SignWithAlgorithm(rand.Reader, data, SSHTypeEd25519))
	}
	sk := newSKKey(t)
	good, err := ed.SignSSHSIG(ns, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySSHSIG(edBlob, ns, msg, good); err != nil {
		t.Fatal(err)
	}
	if err := VerifySSHSIG(sk.blob, ns, msg, forgeSSHSIG(sk.blob, sk.rawSign, msg, func(*sshsigBlob) {})); err != nil {
		t.Fatal(err)
	}
	if err := VerifySSHSIG(ecdsaBlob(t), ns, msg, good); !errors.Is(err, ErrSSHKey) {
		t.Fatal(err)
	}
	if _, err := must(GenerateSSHKey(SSHKindECDSA)).SignSSHSIG(ns, msg); !errors.Is(err, ErrSSHKey) {
		t.Fatal(err)
	}
	other := edSSHKey(t)
	withSig := func(blob []byte, f func(*ssh.Signature)) []byte {
		s, err := decodeSSHSIG(blob)
		if err != nil {
			t.Fatal(err)
		}
		var sig ssh.Signature
		if err := ssh.Unmarshal(s.Signature, &sig); err != nil {
			t.Fatal(err)
		}
		f(&sig)
		s.Signature = ssh.Marshal(sig)
		return append([]byte(sshSigMagic), ssh.Marshal(s)...)
	}
	skGood := forgeSSHSIG(sk.blob, sk.rawSign, msg, func(*sshsigBlob) {})
	noUV, noUP := newSKKey(t), newSKKey(t)
	noUV.flags, noUP.flags = skUserPresence, skUserVerification
	cases := []struct {
		name string
		pub  []byte
		sig  []byte
	}{
		{"not an SSHSIG", edBlob, []byte("SSHSIX")},
		{"version 2", edBlob, forgeSSHSIG(edBlob, edSign, msg, func(b *sshsigBlob) { b.Version = 2 })},
		{"names another key", edBlob, forgeSSHSIG(other.PublicBlob(), edSign, msg, func(*sshsigBlob) {})},
		{"signed by another key", other.PublicBlob(), good},
		{"other namespace", edBlob, forgeSSHSIG(edBlob, edSign, msg, func(b *sshsigBlob) { b.Namespace = "git" })},
		{"other namespace after", edBlob, forgeSSHSIG(edBlob, edSign, msg, func(b *sshsigBlob) { b.Namespace = "zzz" })},
		{"reserved", edBlob, forgeSSHSIG(edBlob, edSign, msg, func(b *sshsigBlob) { b.Reserved = []byte{1} })},
		{"hash label", edBlob, forgeSSHSIG(edBlob, edSign, msg, func(b *sshsigBlob) { b.HashAlg = "sha256" })},
		{"inner not a signature", edBlob, forgeSSHSIG(edBlob, func([]byte) ssh.Signature { return ssh.Signature{} }, msg,
			func(*sshsigBlob) {})},
		{"format differs", edBlob, withSig(good, func(s *ssh.Signature) { s.Format = SSHTypeSKEd25519 })},
		{"ed25519 with flags", edBlob, withSig(good, func(s *ssh.Signature) { s.Rest = []byte{5, 0, 0, 0, 1} })},
		{"sk without counter", sk.blob, withSig(skGood, func(s *ssh.Signature) { s.Rest = s.Rest[:1] })},
		{"sk without flags", sk.blob, withSig(skGood, func(s *ssh.Signature) { s.Rest = nil })},
		{"sk without user verification", noUV.blob, forgeSSHSIG(noUV.blob, noUV.rawSign, msg, func(*sshsigBlob) {})},
		{"sk without user presence", noUP.blob, forgeSSHSIG(noUP.blob, noUP.rawSign, msg, func(*sshsigBlob) {})},
		{"bad signature", edBlob, withSig(good, func(s *ssh.Signature) { s.Blob[0] ^= 1 })},
		{"other message", edBlob, must(ed.SignSSHSIG(ns, []byte("other")))},
	}
	for _, c := range cases {
		if err := VerifySSHSIG(c.pub, ns, msg, c.sig); !errors.Is(err, ErrSSHSIG) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestSSHSIGInteropSSHKeygen: ssh-keygen -Y sign verifies here, and SignSSHSIG and the FIDO2 emulation verify with
// ssh-keygen -Y verify (skipped without ssh-keygen).
func TestSSHSIGInteropSSHKeygen(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "k")
	if out, err := exec.Command(bin, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", keyFile).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pubLine, err := os.ReadFile(keyFile + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseSSHSIGKey(string(pubLine))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte(`{"_type":"targets"}`)
	cmd := exec.Command(bin, "-Y", "sign", "-q", "-f", keyFile, "-n", "symbolon-tuf")
	cmd.Stdin = bytes.NewReader(msg)
	armored, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySSHSIG(pub, "symbolon-tuf", msg, must(DecodeSSHSIGArmor(armored))); err != nil {
		t.Fatal(err)
	}

	ed := edSSHKey(t)
	sk := newSKKey(t)
	for _, c := range []struct {
		pub []byte
		sig []byte
	}{
		{ed.PublicBlob(), must(ed.SignSSHSIG("symbolon-release", msg))},
		{sk.blob, forgeSSHSIG(sk.blob, sk.rawSign, msg, func(b *sshsigBlob) { b.Namespace = "symbolon-release" })},
	} {
		p := must(ssh.ParsePublicKey(c.pub))
		signers := filepath.Join(dir, "allowed")
		line := "x@y " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))) + "\n"
		if err := os.WriteFile(signers, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		sigFile := filepath.Join(dir, "msg.sig")
		if err := os.WriteFile(sigFile, ArmorSSHSIG(c.sig), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "-Y", "verify", "-f", signers, "-I", "x@y", "-n", "symbolon-release", "-s", sigFile)
		cmd.Stdin = bytes.NewReader(msg)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -Y verify (%s): %v: %s", p.Type(), err, out)
		}
	}
}
