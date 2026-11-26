package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20"
)

func TestKDBXCompositeKey(t *testing.T) {
	pw := sha256.Sum256([]byte("pw"))
	kf := bytes.Repeat([]byte{7}, 32)
	cases := []struct {
		use  bool
		kf   Secret
		want []byte
	}{
		{true, nil, pw[:]},
		{false, kf, kf},
		{true, kf, append(append([]byte{}, pw[:]...), kf...)},
	}
	for _, c := range cases {
		want := sha256.Sum256(c.want)
		if got := KDBXCompositeKey([]byte("pw"), c.use, c.kf); !bytes.Equal(got, want[:]) {
			t.Fatalf("use=%v kf=%v", c.use, c.kf != nil)
		}
	}
}

func TestKDBXKeyFileKey(t *testing.T) {
	raw := bytes.Repeat([]byte{1}, 32)
	hexKey := bytes.Repeat([]byte{2}, 32)
	if got := KDBXKeyFileKey(make([]byte, 64), hexKey); !bytes.Equal(got, hexKey) {
		t.Fatal("hex key")
	}
	if got := KDBXKeyFileKey(raw, nil); !bytes.Equal(got, raw) {
		t.Fatal("raw key")
	}
	other := []byte("any file")
	sum := sha256.Sum256(other)
	if got := KDBXKeyFileKey(other, []byte{1}); !bytes.Equal(got, sum[:]) {
		t.Fatal("hashed key")
	}
}

func TestKDBXAESKDF(t *testing.T) {
	key, seed := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	b, _ := aes.NewCipher(seed)
	x := append([]byte{}, key...)
	for range 3 {
		b.Encrypt(x[:16], x[:16])
		b.Encrypt(x[16:], x[16:])
	}
	want := sha256.Sum256(x)
	got, err := KDBXAESKDF(key, seed, 3)
	if err != nil || !bytes.Equal(got, want[:]) {
		t.Fatal("aes-kdf", err)
	}
	zero := sha256.Sum256(key)
	if got, _ := KDBXAESKDF(key, seed, 0); !bytes.Equal(got, zero[:]) {
		t.Fatal("zero rounds")
	}
	_, err = KDBXAESKDF(key[:31], seed, 1)
	wantErr(t, err, ErrKeySize)
	_, err = KDBXAESKDF(key, seed[:31], 1)
	wantErr(t, err, ErrKeySize)
	_, err = KDBXAESKDF(key, seed, MaxAESKDFRounds+1)
	wantErr(t, err, ErrKDFLimit)
}

func TestKDBXKeysAndMACs(t *testing.T) {
	seed, tr := bytes.Repeat([]byte{5}, 32), Secret(bytes.Repeat([]byte{6}, 32))
	ck, base, err := KDBXKeys(seed, tr)
	if err != nil {
		t.Fatal(err)
	}
	wantCK := sha256.Sum256(append(append([]byte{}, seed...), tr...))
	wantBase := sha512.Sum512(append(append(append([]byte{}, seed...), tr...), 1))
	if !bytes.Equal(ck, wantCK[:]) || !bytes.Equal(base, wantBase[:]) {
		t.Fatal("keys")
	}
	_, _, err = KDBXKeys(seed[:31], tr)
	wantErr(t, err, ErrKeySize)

	blockKey := func(i uint64) []byte {
		h := sha512.Sum512(append(binary.LittleEndian.AppendUint64(nil, i), base...))
		return h[:]
	}
	m := hmac.New(sha256.New, blockKey(^uint64(0)))
	m.Write([]byte("header"))
	if !bytes.Equal(KDBXHeaderMAC(base, []byte("header")), m.Sum(nil)) {
		t.Fatal("header mac")
	}
	m = hmac.New(sha256.New, blockKey(7))
	m.Write(binary.LittleEndian.AppendUint64(nil, 7))
	m.Write(binary.LittleEndian.AppendUint32(nil, 4))
	m.Write([]byte("data"))
	got := KDBXBlockMAC(base, 7, []byte("data"))
	if !bytes.Equal(got, m.Sum(nil)) {
		t.Fatal("block mac")
	}
	if EqualMAC(got, m.Sum(nil)) != nil {
		t.Fatal("equal")
	}
	wantErr(t, EqualMAC(flip(got, 0), m.Sum(nil)), ErrAuth)
}

func TestKDBXCiphers(t *testing.T) {
	key := Secret(bytes.Repeat([]byte{9}, 32))
	pt := []byte("payload of a kdbx file")
	for _, c := range []struct {
		id [16]byte
		iv []byte
	}{{KDBXCipherAES256, make([]byte, 16)}, {KDBXCipherChaCha20, make([]byte, 12)}} {
		ct, err := KDBXEncrypt(c.id, key, c.iv, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := KDBXDecrypt(c.id, key, c.iv, ct)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatal("round trip", err)
		}
	}
	_, err := KDBXDecrypt([16]byte{1}, key, nil, pt)
	wantErr(t, err, ErrKDFParams)
	_, err = KDBXDecrypt(KDBXCipherChaCha20, key[:31], make([]byte, 12), pt)
	wantErr(t, err, ErrKeySize)
	_, err = KDBXDecrypt(KDBXCipherChaCha20, key, make([]byte, 11), pt)
	wantErr(t, err, ErrMalformed)
	_, err = KDBXDecrypt(KDBXCipherAES256, key, make([]byte, 16), pt[:5])
	wantErr(t, err, ErrMalformed)
}

func TestKDBXInnerStreams(t *testing.T) {
	key := []byte("inner stream key")
	data := bytes.Repeat([]byte("0123456789"), 30)
	sk := sha256.Sum256(key)
	wantSalsa := make([]byte, len(data))
	salsa20.XORKeyStream(wantSalsa, data, kdbxSalsaNonce[:], &sk)
	h := sha512.Sum512(key)
	c, _ := chacha20.NewUnauthenticatedCipher(h[:32], h[32:44])
	wantChaCha := make([]byte, len(data))
	c.XORKeyStream(wantChaCha, data)
	for _, tc := range []struct {
		id   uint32
		want []byte
	}{{KDBXStreamSalsa20, wantSalsa}, {KDBXStreamChaCha20, wantChaCha}} {
		s, err := NewKDBXInnerStream(tc.id, key)
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		for _, n := range []int{0, 5, 64, 1, 100, 130} { // across block boundaries
			got = append(got, s.XOR(data[len(got):len(got)+n])...)
		}
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("stream %d", tc.id)
		}
	}
	_, err := NewKDBXInnerStream(1, key)
	wantErr(t, err, ErrKDFParams)
}

func TestAESCBC(t *testing.T) {
	key, iv := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16)
	for _, n := range []int{0, 1, 15, 16, 17, 32} {
		pt := bytes.Repeat([]byte{'a'}, n)
		ct, err := AESCBCEncrypt(key, iv, pt, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) != (n/16+1)*16 {
			t.Fatalf("padded length %d for %d", len(ct), n)
		}
		got, err := AESCBCDecrypt(key, iv, ct, true)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatal("round trip", n, err)
		}
	}
	raw, err := AESCBCEncrypt(key, iv, make([]byte, 32), false)
	if err != nil || len(raw) != 32 {
		t.Fatal(err)
	}
	if got, _ := AESCBCDecrypt(key, iv, raw, false); !bytes.Equal(got, make([]byte, 32)) {
		t.Fatal("unpadded")
	}
	_, err = AESCBCEncrypt(key, iv, make([]byte, 5), false)
	wantErr(t, err, ErrMalformed)
	_, err = AESCBCDecrypt(key[:16], iv, raw, false)
	wantErr(t, err, ErrKeySize)
	_, err = AESCBCDecrypt(key, iv[:8], raw, false)
	wantErr(t, err, ErrMalformed)
	bad := func(last []byte) []byte {
		block := append(bytes.Repeat([]byte{'x'}, 16-len(last)), last...)
		ct, _ := AESCBCEncrypt(key, iv, block, false)
		return ct
	}
	for _, last := range [][]byte{{0}, {17}, {1, 2}, {3, 2}} {
		_, err := AESCBCDecrypt(key, iv, bad(last), true)
		wantErr(t, err, ErrAuth)
	}
	_, err = AESCBCDecrypt(key, iv, nil, true)
	wantErr(t, err, ErrAuth)
	good, _ := AESCBCDecrypt(key, iv, bad([]byte{16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16}), true)
	if len(good) != 0 {
		t.Fatal("a full padding block")
	}
}

func TestPBKDF2AndHKDFExpand(t *testing.T) {
	got, err := PBKDF2SHA256([]byte("pw"), []byte("salt"), 3, 32)
	want, _ := pbkdf2.Key(sha256.New, "pw", []byte("salt"), 3, 32)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("pbkdf2", err)
	}
	for _, c := range []struct {
		iter, n int
		err     error
	}{{0, 32, ErrKDFParams}, {MaxPBKDF2Iterations + 1, 32, ErrKDFLimit}, {1, 0, ErrLength}, {1, 65, ErrLength}} {
		_, err := PBKDF2SHA256(nil, nil, c.iter, c.n)
		wantErr(t, err, c.err)
	}
	if _, err := PBKDF2SHA256(nil, []byte("s"), 1, 64); err != nil {
		t.Fatal(err)
	}
	prk := Secret(bytes.Repeat([]byte{8}, 32))
	got, err = HKDFExpand(prk, []byte("enc"), 32)
	want, _ = hkdf.Expand(sha256.New, prk, "enc", 32)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("expand", err)
	}
	_, err = HKDFExpand(prk[:31], nil, 32)
	wantErr(t, err, ErrKeySize)
	_, err = HKDFExpand(prk, nil, 0)
	wantErr(t, err, ErrLength)
	_, err = HKDFExpand(prk, nil, maxHKDF+1)
	wantErr(t, err, ErrLength)
	if k, err := HKDFExpand(prk, nil, maxHKDF); err != nil || len(k) != maxHKDF {
		t.Fatal(err)
	}
}

func TestEncThenMAC(t *testing.T) {
	enc, mac := Secret(bytes.Repeat([]byte{1}, 32)), Secret(bytes.Repeat([]byte{2}, 32))
	iv := bytes.Repeat([]byte{3}, 16)
	ct, tag, err := EncThenMACSeal(enc, mac, iv, []byte("secret data"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := EncThenMACOpen(enc, mac, iv, ct, tag)
	if err != nil || string(pt) != "secret data" {
		t.Fatal(err)
	}
	_, err = EncThenMACOpen(enc, mac, iv, ct, flip(tag, 0))
	wantErr(t, err, ErrAuth)
	_, err = EncThenMACOpen(enc, mac, iv, flip(ct, 0), tag)
	wantErr(t, err, ErrAuth)
	_, err = EncThenMACOpen(enc, mac[:31], iv, ct, tag)
	wantErr(t, err, ErrKeySize)
	_, _, err = EncThenMACSeal(enc, mac[:31], iv, nil)
	wantErr(t, err, ErrKeySize)
	_, _, err = EncThenMACSeal(enc[:31], mac, iv, nil)
	wantErr(t, err, ErrKeySize)
}

func TestCheckPasskeyKey(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	der := func(k any) []byte { b, _ := x509.MarshalPKCS8PrivateKey(k); return b }
	if CheckPasskeyKey(der(p256)) != nil || CheckPasskeyKey(der(ed)) != nil {
		t.Fatal("valid keys")
	}
	for _, b := range [][]byte{der(p224), der(x), []byte("junk"), der(rk), make([]byte, MaxPasskeyKey+1)} {
		wantErr(t, CheckPasskeyKey(b), ErrPasskeyKey)
	}
	// The size bound comes before the parser: an oversized key (here a valid RSA PKCS#8 key) is refused without an
	// allocation, a sequence of exactly the limit reaches the parser.
	over := der(rk)
	if len(over) <= MaxPasskeyKey {
		t.Fatal("test bug: the RSA key is not above the limit")
	}
	if n := testing.AllocsPerRun(10, func() { _ = CheckPasskeyKey(over) }); n != 0 {
		t.Fatalf("oversized key: %v allocations, want 0 (parsed despite the limit)", n)
	}
	exact := append([]byte{0x30, 0x82, 0x01, 0xfc}, make([]byte, MaxPasskeyKey-4)...)
	wantErr(t, CheckPasskeyKey(exact), ErrPasskeyKey)
	if n := testing.AllocsPerRun(10, func() { _ = CheckPasskeyKey(exact) }); n == 0 {
		t.Fatal("a key of exactly the limit must reach the parser")
	}
}

func TestParseSSHPKCS8(t *testing.T) {
	k, _ := GenerateSSHKey(SSHKindEd25519)
	got, err := ParseSSHPKCS8(k.PKCS8())
	if err != nil || !bytes.Equal(got.PublicBlob(), k.PublicBlob()) {
		t.Fatal(err)
	}
	_, err = ParseSSHPKCS8(make([]byte, MaxSSHKeyData+1))
	wantErr(t, err, ErrSSHKeyLimit)
	_, err = ParseSSHPKCS8([]byte("junk"))
	wantErr(t, err, ErrSSHKey)
}
