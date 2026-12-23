package tpmstore

import (
	"bytes"
	"os"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// TestMain runs the tests with stretchOnce: the fault sweeps unlock hundreds of times with the same PIN, and Argon2id
// with 256 MiB takes seconds each time under the race detector. TestStretch covers the derivation of the real store.
func TestMain(m *testing.M) {
	stretch = stretchOnce
	os.Exit(m.Run())
}

var (
	realStretch = stretch
	stretchMu   sync.Mutex
	stretched   = map[string]*crypto.TPMPIN{}
)

// stretchOnce derives each PIN of a store once with the real function and wipes nothing.
func stretchOnce(id string, pin []byte) (*crypto.TPMPIN, func(), error) {
	stretchMu.Lock()
	defer stretchMu.Unlock()
	key := id + "/" + string(pin)
	if k, ok := stretched[key]; ok {
		return k, func() {}, nil
	}
	k, _, err := realStretch(id, pin)
	if err != nil {
		return nil, nil, err
	}
	stretched[key] = k
	return k, func() {}, nil
}

// TestStretch (07 KS-19): the store derives with crypto.DeriveTPMPIN, wipes the result and passes its error on.
func TestStretch(t *testing.T) {
	k, wipe, err := realStretch(testID, []byte("123456"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := crypto.DeriveTPMPIN(testID, []byte("123456"))
	if err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, crypto.KeySize)
	got, err := k.Mask(zero)
	if err != nil {
		t.Fatal(err)
	}
	mask, err := want.Mask(zero)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, mask) || !bytes.Equal(k.Auth, want.Auth) {
		t.Fatal("another derivation")
	}
	wipe()
	if !bytes.Equal(k.Auth, make([]byte, len(k.Auth))) {
		t.Fatal("not wiped")
	}
	if _, _, err := realStretch(testID, make([]byte, crypto.MaxArgon2Input+1)); err != crypto.ErrKDFLimit {
		t.Fatal(err)
	}
}
