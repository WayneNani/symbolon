package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type adMap struct {
	Vault string `cbor:"vault"`
	Epoch uint64 `cbor:"epoch"`
}

func TestCAEADRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ad := mustCBOR(t, adMap{Vault: "v1", Epoch: 3})
	tests := []struct {
		name  string
		label string
		ad    []byte
		pt    []byte
	}{
		{"item", "item", ad, []byte("secret item")},
		{"empty plaintext", "item", ad, nil},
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
		{"short key", key[:31], "item", nil, ErrKeySize},
		{"long key", append(bytes.Clone(key), 0), "item", nil, ErrKeySize},
		{"empty label", key, "", nil, ErrLabel},
		{"long label", key, strings.Repeat("l", MaxLabel+1), nil, ErrLabel},
		{"wrap namespace", key, "wrap/ak", nil, ErrLabel},
		{"too large", key, "item", make([]byte, MaxCAEADPlaintext+1), ErrTooLarge},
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
	ad := mustCBOR(t, adMap{Vault: "v1", Epoch: 3})
	adEpoch := mustCBOR(t, adMap{Vault: "v1", Epoch: 4})
	sealed, err := CAEADSeal(key, "item", ad, []byte("secret item"))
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
		{"wrong key", other, "item", ad, sealed, ErrAuth},
		{"short key", key[:16], "item", ad, sealed, ErrKeySize},
		{"wrong label", key, "item2", ad, sealed, ErrAuth},
		{"empty label", key, "", ad, sealed, ErrLabel},
		{"wrap namespace", key, "wrap/item", ad, sealed, ErrLabel},
		{"modified ad", key, "item", adEpoch, sealed, ErrAuth},
		{"missing ad", key, "item", nil, sealed, ErrAuth},
		{"modified nonce", key, "item", ad, flip(sealed, 0), ErrAuth},
		{"modified commitment", key, "item", ad, flip(sealed, NonceSize), ErrAuth},
		{"modified ciphertext", key, "item", ad, flip(sealed, NonceSize+CommitmentSize), ErrAuth},
		{"modified tag", key, "item", ad, flip(sealed, -1), ErrAuth},
		{"truncated by one", key, "item", ad, sealed[:len(sealed)-1], ErrAuth},
		{"appended byte", key, "item", ad, append(bytes.Clone(sealed), 0), ErrAuth},
		{"truncated below overhead", key, "item", ad, sealed[:Overhead-1], ErrAuth},
		{"empty", key, "item", ad, nil, ErrAuth},
		{"too large", key, "item", ad, make([]byte, MaxCAEADPlaintext+Overhead+1), ErrAuth},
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
	s1, err := caeadSealNonce(k1, "item", nil, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := caeadSealNonce(k2, "item", nil, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	// Commitment of k1, AEAD part of k2.
	mixed := append(bytes.Clone(s1[:NonceSize+CommitmentSize]), s2[NonceSize+CommitmentSize:]...)
	for _, k := range [][]byte{k1, k2} {
		_, err := CAEADOpen(k, "item", nil, mixed)
		wantErr(t, err, ErrAuth)
	}
}

func TestCAEADSealNonceDeterministic(t *testing.T) {
	key := bytes.Repeat([]byte{1}, KeySize)
	nonce := bytes.Repeat([]byte{3}, NonceSize)
	a, err := caeadSealNonce(key, "item", []byte{0xa0}, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	b, err := caeadSealNonce(key, "item", []byte{0xa0}, []byte("pt"), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("not deterministic")
	}
	if !bytes.Equal(a[:NonceSize], nonce) {
		t.Fatal("nonce not at the front")
	}
}

func TestWrap(t *testing.T) {
	kek := bytes.Repeat([]byte{5}, KeySize)
	key := bytes.Repeat([]byte{6}, KeySize)
	ad := mustCBOR(t, adMap{Vault: "v1", Epoch: 1})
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
		{"wrong epoch", kek, "ak", mustCBOR(t, adMap{Vault: "v1", Epoch: 2}), wrapped, ErrAuth},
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
