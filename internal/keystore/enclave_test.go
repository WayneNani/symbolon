package keystore

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// fakeEnclave does what the Secure Enclave does with real ECDH: a stored key is only a handle, every Agree is a prompt.
type fakeEnclave struct {
	keys      map[string]*ecdh.PrivateKey
	prompts   int
	createErr error
	agreeErr  error
	other     crypto.Secret   // returned by Agree instead of the real secret
	given     []crypto.Secret // every secret returned, to check that the store wipes it
}

func (f *fakeEnclave) give(s crypto.Secret) crypto.Secret {
	f.given = append(f.given, s)
	return s
}

// left counts the secrets returned so far that are not wiped, and forgets them.
func (f *fakeEnclave) left() (n int) {
	for _, s := range f.given {
		if !bytes.Equal(s, make([]byte, len(s))) {
			n++
		}
	}
	f.given = nil
	return n
}

func (f *fakeEnclave) Create() (key, peer []byte, secret crypto.Secret, err error) {
	if f.createErr != nil {
		return nil, nil, nil, f.createErr
	}
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	key = []byte("sealed " + NewID())
	f.keys[string(key)] = k
	s, err := p.ECDH(k.PublicKey())
	return key, p.PublicKey().Bytes(), f.give(s), err
}

func (f *fakeEnclave) Agree(ctx context.Context, key, peer []byte) (crypto.Secret, error) {
	f.prompts++
	if ctx.Err() != nil {
		return nil, ErrCancelled
	}
	if f.agreeErr != nil {
		return nil, f.agreeErr
	}
	if f.other != nil {
		return f.give(bytes.Clone(f.other)), nil
	}
	k := f.keys[string(key)]
	p, err := ecdh.P256().NewPublicKey(peer)
	if err != nil || k == nil {
		return nil, ErrCorrupt
	}
	s, err := k.ECDH(p)
	return f.give(s), err
}

func newEnclave(t *testing.T) (Enclave, *fakeEnclave, string) {
	t.Helper()
	f := &fakeEnclave{keys: map[string]*ecdh.PrivateKey{}}
	dir := filepath.Join(t.TempDir(), "data")
	return Enclave{Dir: dir, API: f}, f, filepath.Join(dir, "enclave-"+testID)
}

func TestEnclaveRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, f, path := newEnclave(t)
	if s.Kind() != "secure-enclave" {
		t.Fatal(s.Kind())
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load before create: %v", err)
	}
	a, err := s.Create(ctx, testID)
	if err != nil || len(a) != SecretSize || f.prompts != 1 {
		t.Fatalf("create: %d bytes, %d prompts, %v", len(a), f.prompts, err)
	}
	if n := f.left(); n != 1 { // the caller's
		t.Fatalf("%d secrets left after create", n)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", st, err)
	}
	if st, err = os.Stat(s.Dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v %v", st, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, a) {
		t.Fatalf("the file holds the secret (%v)", err)
	}
	for want := 2; want < 4; want++ { // DV-3: every load asks again
		b, err := s.Load(ctx, testID)
		if err != nil || !bytes.Equal(a, b) || f.prompts != want {
			t.Fatalf("load: %d prompts, %v", f.prompts, err)
		}
	}
	c, err := s.Create(ctx, testID)
	if err != nil || bytes.Equal(a, c) {
		t.Fatalf("replace: %v", err)
	}
	if b, err := s.Load(ctx, testID); err != nil || !bytes.Equal(b, c) {
		t.Fatalf("load after replace: %v", err)
	}
	for range 2 { // a missing file is no error
		if err := s.Delete(ctx, testID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load after delete: %v", err)
	}
}

// TestEnclaveCreateFails: whatever fails, the key that was there keeps opening (KS-27).
func TestEnclaveCreateFails(t *testing.T) {
	s, f, _ := newEnclave(t)
	old, err := s.Create(context.Background(), testID)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name string
		ctx  context.Context
		set  fakeEnclave
		want error
	}{
		{"no enclave", context.Background(), fakeEnclave{createErr: ErrUnavailable}, ErrUnavailable},
		{"refused", context.Background(), fakeEnclave{agreeErr: ErrCancelled}, ErrCancelled},
		{"lock", cancelled, fakeEnclave{}, ErrCancelled},
		{"other secret", context.Background(), fakeEnclave{other: NewSecret()}, ErrCorrupt},
		{"short secret", context.Background(), fakeEnclave{other: NewSecret()[1:]}, ErrCorrupt},
	} {
		c.set.keys = f.keys
		if sec, err := (Enclave{Dir: s.Dir, API: &c.set}).Create(c.ctx, testID); !errors.Is(err, c.want) || sec != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if n := c.set.left(); n != 0 {
			t.Errorf("%s: %d secrets left", c.name, n)
		}
		if b, err := s.Load(context.Background(), testID); err != nil || !bytes.Equal(b, old) {
			t.Errorf("%s: the old key is gone: %v", c.name, err)
		}
	}
}

func TestEnclaveLoadFails(t *testing.T) {
	ctx := context.Background()
	s, f, path := newEnclave(t)
	if _, err := s.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{ErrCancelled, ErrUnavailable, ErrCorrupt} {
		f.agreeErr = want
		if sec, err := s.Load(ctx, testID); !errors.Is(err, want) || sec != nil {
			t.Errorf("load: %v, want %v", err, want)
		}
	}
	f.agreeErr, f.other = nil, append(NewSecret(), 1)
	f.given = nil
	if sec, err := s.Load(ctx, testID); !errors.Is(err, ErrCorrupt) || sec != nil || f.left() != 0 {
		t.Errorf("long secret: %v", err)
	}
	f.other, f.prompts = nil, 0
	// KS-28: no damaged file reaches the Secure Enclave (CryptoKit would end the process on some).
	load := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(ctx, testID); !errors.Is(err, ErrCorrupt) || f.prompts != 0 {
			t.Errorf("%s: %v, %d prompts", name, err, f.prompts)
		}
	}
	for i := range good {
		b := bytes.Clone(good)
		b[i] ^= 1
		load("bit flip", b)
		load("truncated", good[:i])
	}
	load("trailing byte", append(bytes.Clone(good), 0))
	var e enclaveFile
	if err := cbor.Unmarshal(good, &e); err != nil {
		t.Fatal(err)
	}
	e.V++
	b, err := cbor.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	load("next version", b)
}

// TestEnclaveFile fixes the stored form (KS-28) and its size limit.
func TestEnclaveFile(t *testing.T) {
	sum := crypto.Hash([]byte("peer"), []byte("key"))
	b, err := cbor.Marshal(enclaveFile{V: 1, Key: []byte("key"), Peer: []byte("peer"), Sum: sum[:]})
	if err != nil {
		t.Fatal(err)
	}
	const want = "a461760163" + "6b6579436b6579" + "6373756d5820" // {v: 1, key: "key", sum: …, peer: "peer"}
	if got := hex.EncodeToString(b); got != want+hex.EncodeToString(sum[:])+"64706565724470656572" {
		t.Fatalf("stored form changed: %s", got)
	}
	sized := func(n int) []byte {
		f := enclaveFile{V: 1, Key: make([]byte, n), Peer: []byte("peer")}
		h := crypto.Hash(f.Peer, f.Key)
		f.Sum = h[:]
		b, err := cbor.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	n := 4096 - (len(sized(1000)) - 1000)
	if f, err := decodeEnclaveFile(sized(n)); err != nil || len(f.Key) != n {
		t.Fatalf("largest file: %v", err)
	}
	if _, err := decodeEnclaveFile(sized(n + 1)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("too large: %v", err)
	}
}

func TestEnclaveDirectory(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newEnclave(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Dir = filepath.Join(blocker, "sub")
	var pe *fs.PathError
	if sec, err := s.Create(ctx, testID); !errors.As(err, &pe) || pe.Op != "mkdir" || sec != nil {
		t.Fatalf("create under a file: %v", err)
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("load under a file: %v", err)
	}
	if err := s.Delete(ctx, testID); err == nil {
		t.Fatal("delete under a file succeeded")
	}
	s.Dir = filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(s.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if sec, err := s.Create(ctx, testID); err == nil || sec != nil {
		t.Fatal("create in a read-only directory succeeded")
	}
}
