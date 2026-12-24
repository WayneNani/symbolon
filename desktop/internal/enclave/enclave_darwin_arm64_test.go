package enclave

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/keystore"
)

// create makes a key, or skips on a Mac without a Secure Enclave (a virtual machine).
func create(t *testing.T) (key, peer, secret []byte) {
	t.Helper()
	key, peer, s, err := API{}.Create()
	if errors.Is(err, keystore.ErrUnavailable) {
		t.Skip("no Secure Enclave")
	}
	if err != nil || len(key) == 0 || len(peer) != peerSize || len(s) != keystore.SecretSize {
		t.Fatalf("create: %d, %d, %d bytes, %v", len(key), len(peer), len(s), err)
	}
	return key, peer, s
}

// TestNoPrompt: what must fail before the user is asked.
func TestNoPrompt(t *testing.T) {
	key, peer, secret := create(t)
	key2, peer2, secret2 := create(t)
	if bytes.Equal(key, key2) || bytes.Equal(peer, peer2) || bytes.Equal(secret, secret2) {
		t.Fatal("two keys are equal")
	}
	// Only a bug shows a prompt here; it closes by itself and fails the test.
	open, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	closed, cancel := context.WithCancel(context.Background())
	cancel()
	bad := bytes.Clone(peer)
	bad[64] ^= 1 // not on the curve
	for _, c := range []struct {
		name      string
		ctx       context.Context
		key, peer []byte
		want      error
	}{
		{"no key", open, nil, peer, keystore.ErrCorrupt},
		{"no peer", open, key, nil, keystore.ErrCorrupt},
		{"damaged key", open, key[:len(key)-1], peer, keystore.ErrCorrupt},
		{"damaged peer", open, key, bad, keystore.ErrCorrupt},
		{"cancelled", closed, key, peer, keystore.ErrCancelled},
	} {
		if s, err := (API{}).Agree(c.ctx, c.key, c.peer); !errors.Is(err, c.want) || s != nil {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// TestPrompt shows the real prompt three times: the first closes by itself, the others (setup and unlock of the store)
// need Touch ID or the login password.
func TestPrompt(t *testing.T) {
	if os.Getenv("SYMBOLON_TEST_ENCLAVE") != "1" {
		t.Skip("set SYMBOLON_TEST_ENCLAVE=1 and answer the prompts")
	}
	key, peer, _ := create(t)
	short, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := (API{}).Agree(short, key, peer); !errors.Is(err, keystore.ErrCancelled) {
		t.Fatalf("the end of the context does not close the prompt: %v", err)
	}
	ctx, id := context.Background(), keystore.NewID()
	s := keystore.Enclave{Dir: t.TempDir(), API: API{}}
	a, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Load(ctx, id)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("load: %v", err)
	}
}
