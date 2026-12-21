package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// adMap has the shape of the wrap/ak and authority-name AD (spec 02 §11): {account, authority, epoch}.
type adMap struct {
	Account   []byte `cbor:"account"`
	Authority []byte `cbor:"authority"`
	Epoch     uint64 `cbor:"epoch"`
}

var (
	testAccount   = bytes.Repeat([]byte{0xa0}, 16)
	testAuthority = bytes.Repeat([]byte{0xb0}, 16)
)

func TestCAEADRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ad := mustCBOR(t, adMap{Account: testAccount, Authority: testAuthority, Epoch: 3})
	tests := []struct {
		name  string
		label string
		ad    []byte
		pt    []byte
	}{
		{"authority-name", "authority-name", ad, []byte("secret item")},
		{"empty plaintext", "authority-name", ad, nil},
		{"empty ad", "attachment-chunk", nil, []byte{1, 2, 3}},
		{"max label", strings.Repeat("l", MaxLabel), ad, []byte("x")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := CAEADSeal(key, tc.label, tc.ad, tc.pt)
			if err != nil {
				t.Fatal(err)
			}
			if len(sealed) != Overhead+len(tc.pt) {
				t.Fatalf("len = %d", len(sealed))
			}
			pt, err := CAEADOpen(key, tc.label, tc.ad, sealed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pt, tc.pt) {
				t.Fatalf("pt = %x", []byte(pt))
			}
			again, err := CAEADSeal(key, tc.label, tc.ad, tc.pt)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(again[:NonceSize], sealed[:NonceSize]) {
				t.Fatal("nonce reused")
			}
		})
	}
}

func TestCAEADSealRejects(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	tests := []struct {
		name  string
		key   []byte
		label string
		pt    []byte
		err   error
	}{
		{"short key", key[:31], "authority-name", nil, ErrKeySize},
		{"long key", append(bytes.Clone(key), 0), "authority-name", nil, ErrKeySize},
		{"empty label", key, "", nil, ErrLabel},
		{"long label", key, strings.Repeat("l", MaxLabel+1), nil, ErrLabel},
		{"wrap namespace", key, "wrap/ak", nil, ErrLabel},
		{"too large", key, "authority-name", make([]byte, MaxCAEADPlaintext+1), ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CAEADSeal(tc.key, tc.label, nil, tc.pt)
			wantErr(t, err, tc.err)
		})
	}
}

func TestCAEADOpenRejects(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	other := bytes.Repeat([]byte{8}, KeySize)
	ad := mustCBOR(t, adMap{Account: testAccount, Authority: testAuthority, Epoch: 3})
	adEpoch := mustCBOR(t, adMap{Account: testAccount, Authority: testAuthority, Epoch: 4})
	sealed, err := CAEADSeal(key, "authority-name", ad, []byte("secret item"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		key    []byte
		label  string
		ad     []byte
		sealed []byte
		err    error
	}{
		{"wrong key", other, "authority-name", ad, sealed, ErrAuth},
		{"short key", key[:16], "authority-name", ad, sealed, ErrKeySize},
		{"wrong label", key, "authority-name2", ad, sealed, ErrAuth},
		{"empty label", key, "", ad, sealed, ErrLabel},
		{"wrap namespace", key, "wrap/item", ad, sealed, ErrLabel},
		{"modified ad", key, "authority-name", adEpoch, sealed, ErrAuth},
		{"missing ad", key, "authority-name", nil, sealed, ErrAuth},
		{"generation 0", key, "authority-name", ad, flip(sealed, 0), ErrGeneration},
		{"generation 2", key, "authority-name", ad, withByte(sealed, 0, 2), ErrGeneration},
		{"generation 0xff", key, "authority-name", ad, withByte(sealed, 0, 0xff), ErrGeneration},
		{"modified nonce", key, "authority-name", ad, flip(sealed, GenerationSize), ErrAuth},
		{"modified commitment", key, "authority-name", ad, flip(sealed, GenerationSize+NonceSize), ErrAuth},
		{"modified ciphertext", key, "authority-name", ad, flip(sealed, GenerationSize+NonceSize+CommitmentSize),
			ErrAuth},
		{"modified tag", key, "authority-name", ad, flip(sealed, -1), ErrAuth},
		{"truncated by one", key, "authority-name", ad, sealed[:len(sealed)-1], ErrAuth},
		{"appended byte", key, "authority-name", ad, append(bytes.Clone(sealed), 0), ErrAuth},
		{"truncated below overhead", key, "authority-name", ad, sealed[:Overhead-1], ErrAuth},
		{"overhead without generation byte", key, "authority-name", ad, sealed[GenerationSize:Overhead], ErrAuth},
		{"empty", key, "authority-name", ad, nil, ErrAuth},
		{"too large", key, "authority-name", ad, make([]byte, MaxCAEADPlaintext+Overhead+1), ErrAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pt, err := CAEADOpen(tc.key, tc.label, tc.ad, tc.sealed)
			wantErr(t, err, tc.err)
			if pt != nil {
				t.Fatal("plaintext returned on error")
			}
		})
	}
}

// TestCAEADCommitsToKey checks that a ciphertext whose AEAD part is valid under another key is still rejected
// by the commitment check (the commitment is checked before decryption).
func TestCAEADCommitsToKey(t *testing.T) {
	k1 := bytes.Repeat([]byte{1}, KeySize)
	k2 := bytes.Repeat([]byte{2}, KeySize)
	nonce := bytes.Repeat([]byte{3}, NonceSize)
	s1, err := caeadSealNonce(gen1, k1, "authority-name", nil, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := caeadSealNonce(gen1, k2, "authority-name", nil, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	// Commitment of k1, AEAD part of k2.
	head := GenerationSize + NonceSize + CommitmentSize
	mixed := append(bytes.Clone(s1[:head]), s2[head:]...)
	for _, k := range [][]byte{k1, k2} {
		_, err := CAEADOpen(k, "authority-name", nil, mixed)
		wantErr(t, err, ErrAuth)
	}
}

func TestCAEADSealNonceDeterministic(t *testing.T) {
	key := bytes.Repeat([]byte{1}, KeySize)
	nonce := bytes.Repeat([]byte{3}, NonceSize)
	a, err := caeadSealNonce(gen1, key, "authority-name", []byte{0xa0}, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	b, err := caeadSealNonce(gen1, key, "authority-name", []byte{0xa0}, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("not deterministic")
	}
	if a[0] != Generation {
		t.Fatal("generation byte not at the front")
	}
	if !bytes.Equal(a[GenerationSize:GenerationSize+NonceSize], nonce) {
		t.Fatal("nonce not after the generation byte")
	}
	if len(a) != Overhead+len("pt") || Overhead != 73 {
		t.Fatalf("length %d, overhead %d", len(a), Overhead)
	}
}

func TestWrap(t *testing.T) {
	kek := bytes.Repeat([]byte{5}, KeySize)
	key := bytes.Repeat([]byte{6}, KeySize)
	ad := mustCBOR(t, adMap{Account: testAccount, Authority: testAuthority, Epoch: 1})
	wrapped, err := Wrap(kek, "ak", ad, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(kek, "ak", ad, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("unwrap mismatch")
	}
	// Wrap is CAEAD under "wrap/" ‖ label.
	direct, err := caeadOpen(kek, "wrap/ak", ad, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(direct, key) {
		t.Fatal("wrap is not CAEAD under wrap/ label")
	}
	sealedAsItem, err := CAEADSeal(kek, "ak", ad, key)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		kek     []byte
		label   string
		ad      []byte
		wrapped []byte
		err     error
	}{
		{"wrong kek", key, "ak", ad, wrapped, ErrAuth},
		{"wrong label", kek, "tk", ad, wrapped, ErrAuth},
		{"wrong epoch", kek, "ak", mustCBOR(t, adMap{Account: testAccount, Authority: testAuthority, Epoch: 2}), wrapped, ErrAuth},
		{"caead is not a wrap", kek, "ak", ad, sealedAsItem, ErrAuth},
		{"empty label", kek, "", ad, wrapped, ErrLabel},
		{"truncated", kek, "ak", ad, wrapped[:10], ErrAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Unwrap(tc.kek, tc.label, tc.ad, tc.wrapped)
			wantErr(t, err, tc.err)
		})
	}
	if _, err := Wrap(kek, "", ad, key); !errors.Is(err, ErrLabel) {
		t.Fatalf("Wrap empty label: %v", err)
	}
	if _, err := Wrap(kek[:5], "ak", ad, key); !errors.Is(err, ErrKeySize) {
		t.Fatalf("Wrap short kek: %v", err)
	}
	// A wrapped key cannot be opened through CAEADOpen.
	if _, err := CAEADOpen(kek, "wrap/ak", ad, wrapped); !errors.Is(err, ErrLabel) {
		t.Fatalf("CAEADOpen wrap label: %v", err)
	}
}
