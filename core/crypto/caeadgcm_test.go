package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestCAEADGCMRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ad := mustCBOR(t, adMap{Account: testAccount, Authority: testAuthority, Epoch: 3})
	tests := []struct {
		name  string
		label string
		ad    []byte
		pt    []byte
	}{
		{"share", "share", ad, []byte("secret text")},
		{"empty plaintext", "share", ad, nil},
		{"empty ad", "share", nil, []byte{1, 2, 3}},
		{"max label", strings.Repeat("l", MaxLabel), ad, []byte("x")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := CAEADGCMSeal(key, tc.label, tc.ad, tc.pt)
			if err != nil {
				t.Fatal(err)
			}
			if len(sealed) != GCMOverhead+len(tc.pt) {
				t.Fatalf("len = %d", len(sealed))
			}
			pt, err := CAEADGCMOpen(key, tc.label, tc.ad, sealed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pt, tc.pt) {
				t.Fatalf("pt = %x", []byte(pt))
			}
			again, err := CAEADGCMSeal(key, tc.label, tc.ad, tc.pt)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(again[:GenerationSize+GCMNonceSize], sealed[:GenerationSize+GCMNonceSize]) {
				t.Fatal("nonce reused")
			}
		})
	}
}

// TestCAEADGCMMatchesConstruction recomputes CAEAD-GCM from the spec text (01 §4) with independent calls: HKDF
// over the nonce and info, then AES-256-GCM with H(ad) as additional data.
func TestCAEADGCMMatchesConstruction(t *testing.T) {
	key := bytes.Repeat([]byte{9}, KeySize)
	nonce := bytes.Repeat([]byte{1}, GCMNonceSize)
	ad, pt := []byte{0xa0}, []byte("plaintext")
	sealed, err := caeadGCMSealNonce(key, "share", ad, pt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	adHash := Hash(ad)
	info := append(append(Label("caead"), 1, 0, 5), "share"...) // g = 1, len16("share"), "share"
	info = append(info, adHash[:]...)
	okm, err := HKDF(key, nonce, info, 64)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{1}, nonce...), okm[:32]...)
	want = append(want, newGCM(okm[32:]).Seal(nil, nonce, pt, adHash[:])...)
	if GCMOverhead != 61 {
		t.Fatalf("overhead %d", GCMOverhead)
	}
	if !bytes.Equal(sealed, want) {
		t.Fatalf("sealed = %x\nwant     %x", sealed, want)
	}
}

func TestCAEADGCMSealRejects(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	tests := []struct {
		name  string
		key   []byte
		label string
		pt    []byte
		err   error
	}{
		{"short key", key[:31], "share", nil, ErrKeySize},
		{"long key", append(bytes.Clone(key), 0), "share", nil, ErrKeySize},
		{"empty label", key, "", nil, ErrLabel},
		{"long label", key, strings.Repeat("l", MaxLabel+1), nil, ErrLabel},
		{"wrap namespace", key, "wrap/share", nil, ErrLabel},
		{"too large", key, "share", make([]byte, MaxCAEADPlaintext+1), ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CAEADGCMSeal(tc.key, tc.label, nil, tc.pt)
			wantErr(t, err, tc.err)
		})
	}
}

func TestCAEADGCMOpenRejects(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ad := []byte{0xa1, 0x61, 0x76, 0x01}
	sealed, err := CAEADGCMSeal(key, "share", ad, []byte("content"))
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{8}, KeySize)
	tests := []struct {
		name   string
		key    []byte
		label  string
		ad     []byte
		sealed []byte
		err    error
	}{
		{"wrong key", other, "share", ad, sealed, ErrAuth},
		{"wrong label", key, "request-meta", ad, sealed, ErrAuth},
		{"modified ad", key, "share", []byte{0xa1, 0x61, 0x76, 0x02}, sealed, ErrAuth},
		{"generation 0", key, "share", ad, flipByte(sealed, 0), ErrGeneration},
		{"generation 2", key, "share", ad, withByte(sealed, 0, 2), ErrGeneration},
		{"modified nonce", key, "share", ad, flipByte(sealed, GenerationSize), ErrAuth},
		{"modified commitment", key, "share", ad, flipByte(sealed, GenerationSize+GCMNonceSize), ErrAuth},
		{"modified ciphertext", key, "share", ad, flipByte(sealed, GenerationSize+GCMNonceSize+CommitmentSize),
			ErrAuth},
		{"modified tag", key, "share", ad, flipByte(sealed, len(sealed)-1), ErrAuth},
		{"truncated", key, "share", ad, sealed[:len(sealed)-1], ErrAuth},
		{"shorter than overhead", key, "share", ad, sealed[:GCMOverhead-1], ErrAuth},
		{"overhead without generation byte", key, "share", ad, sealed[GenerationSize:GCMOverhead], ErrAuth},
		{"short key", key[:31], "share", ad, sealed, ErrKeySize},
		{"empty label", key, "", ad, sealed, ErrLabel},
		{"wrap namespace", key, "wrap/share", ad, sealed, ErrLabel},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pt, err := CAEADGCMOpen(tc.key, tc.label, tc.ad, tc.sealed)
			wantErr(t, err, tc.err)
			if pt != nil {
				t.Fatal("plaintext returned on failure")
			}
		})
	}
}

// TestCAEADGCMOpenMinimal opens a ciphertext of exactly GCMOverhead bytes (empty plaintext), the boundary of the
// length check.
func TestCAEADGCMOpenMinimal(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	sealed, err := CAEADGCMSeal(key, "share", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != GCMOverhead {
		t.Fatalf("len = %d", len(sealed))
	}
	pt, err := CAEADGCMOpen(key, "share", nil, sealed)
	if err != nil || len(pt) != 0 {
		t.Fatal(pt, err)
	}
}

// TestCAEADGCMOpenRejectsAuthenticOversized builds an authentic CAEAD-GCM ciphertext of MaxCAEADPlaintext+1
// plaintext bytes (which CAEADGCMSeal refuses to produce) and checks that Open rejects it with ErrAuth, while the
// same construction of exactly MaxCAEADPlaintext bytes opens.
func TestCAEADGCMOpenRejectsAuthenticOversized(t *testing.T) {
	key := bytes.Repeat([]byte{3}, KeySize)
	nonce := bytes.Repeat([]byte{4}, GCMNonceSize)
	pt := make([]byte, MaxCAEADPlaintext+1)
	adHash := Hash(nil)
	commit, ke := caeadDerive(gen1, key, nonce, "share", adHash[:])
	head := append(append([]byte{Generation}, nonce...), commit...)
	short := newGCM(ke).Seal(bytes.Clone(head), nonce, pt[:MaxCAEADPlaintext], adHash[:])
	if got, err := CAEADGCMOpen(key, "share", nil, short); err != nil || len(got) != MaxCAEADPlaintext {
		t.Fatal("authentic ciphertext of MaxCAEADPlaintext", err)
	}
	long := newGCM(ke).Seal(bytes.Clone(head), nonce, pt, adHash[:])
	_, err := CAEADGCMOpen(key, "share", nil, long)
	wantErr(t, err, ErrAuth)
}

func TestPBKDF2(t *testing.T) {
	// RFC 7914 §11 and the widely published PBKDF2-HMAC-SHA-256 vectors for "password"/"salt".
	tests := []struct {
		iter int
		want string
	}{
		{1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
		{4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
	}
	for _, tc := range tests {
		got, err := PBKDF2([]byte("password"), []byte("salt"), tc.iter, 32)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, unhex(t, tc.want)) {
			t.Fatalf("iter %d: %x", tc.iter, []byte(got))
		}
	}
	long, err := PBKDF2(bytes.Repeat([]byte{1}, MaxPBKDF2Password), nil, 1, MaxPBKDF2Length)
	if err != nil || len(long) != MaxPBKDF2Length {
		t.Fatal("limits", err)
	}
}

func TestPBKDF2Rejects(t *testing.T) {
	tests := []struct {
		name     string
		password []byte
		iter     int
		length   int
		err      error
	}{
		{"password too long", make([]byte, MaxPBKDF2Password+1), 1, 32, ErrTooLarge},
		{"zero iterations", nil, 0, 32, ErrLength},
		{"zero length", nil, 1, 0, ErrLength},
		{"too long output", nil, 1, MaxPBKDF2Length + 1, ErrLength},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PBKDF2(tc.password, []byte("salt"), tc.iter, tc.length)
			wantErr(t, err, tc.err)
		})
	}
}

func flipByte(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 0x01
	return c
}

// TestCAEADGCMExactLimits: a plaintext of exactly MaxCAEADPlaintext seals, a PBKDF2 output of one byte is derived.
func TestCAEADGCMExactLimits(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	sealed, err := CAEADGCMSeal(key, "share", nil, make([]byte, MaxCAEADPlaintext))
	if err != nil || len(sealed) != MaxCAEADPlaintext+GCMOverhead {
		t.Fatal("plaintext of MaxCAEADPlaintext", err)
	}
	one, err := PBKDF2([]byte("password"), []byte("salt"), 1, 1)
	if err != nil || len(one) != 1 || one[0] != 0x12 {
		t.Fatalf("one-byte output: %x %v", []byte(one), err)
	}
}
