package keystore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testID = "0123456789abcdef0123456789abcdef"

// fakeService is an in-memory Secret Service that enforces what the daemon enforces: items of a locked collection
// cannot be read, written or deleted. It records every call so that tests can check that the collection is locked
// again after each use (KS-2).
type fakeService struct {
	cols    []*fakeCol
	calls   []string
	fail    map[string]error // method name -> error to return
	dismiss bool             // the user dismisses every prompt
}

type fakeCol struct {
	path, label string
	locked      bool
	items       map[string]fakeItem
}

type fakeItem struct {
	attrs  map[string]string
	secret []byte
}

var errBus = errors.New("bus failure")

func newFake() *fakeService { return &fakeService{fail: map[string]error{}} }

func (f *fakeService) call(name string) error {
	f.calls = append(f.calls, name)
	return f.fail[name]
}

func (f *fakeService) col(path string) *fakeCol {
	for _, c := range f.cols {
		if c.path == path {
			return c
		}
	}
	return nil
}

func (f *fakeService) Collections(context.Context) ([]Collection, error) {
	if err := f.call("Collections"); err != nil {
		return nil, err
	}
	var out []Collection
	for _, c := range f.cols {
		out = append(out, Collection{Path: c.path, Label: c.label})
	}
	return out, nil
}

func (f *fakeService) CreateCollection(_ context.Context, label string) (string, error) {
	if err := f.call("CreateCollection"); err != nil {
		return "", err
	}
	if f.dismiss {
		return "", ErrCancelled
	}
	c := &fakeCol{path: fmt.Sprintf("/org/freedesktop/secrets/collection/c%d", len(f.cols)), label: label,
		items: map[string]fakeItem{}}
	f.cols = append(f.cols, c)
	return c.path, nil
}

func (f *fakeService) Unlock(_ context.Context, path string) error {
	if err := f.call("Unlock"); err != nil {
		return err
	}
	c := f.col(path)
	if c.locked && f.dismiss {
		return ErrCancelled
	}
	c.locked = false
	return nil
}

func (f *fakeService) Lock(_ context.Context, path string) error {
	if err := f.call("Lock"); err != nil {
		return err
	}
	f.col(path).locked = true
	return nil
}

func (f *fakeService) unlockedCol(path string) (*fakeCol, error) {
	c := f.col(path)
	if c.locked {
		return nil, errors.New("org.freedesktop.Secret.Error.IsLocked")
	}
	return c, nil
}

func (f *fakeService) SearchItems(_ context.Context, path string, attrs map[string]string) ([]string, error) {
	if err := f.call("SearchItems"); err != nil {
		return nil, err
	}
	c := f.col(path)
	var out []string
	for p, it := range c.items {
		if matches(it.attrs, attrs) {
			out = append(out, p)
		}
	}
	return out, nil
}

func matches(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func (f *fakeService) CreateItem(_ context.Context, path, _ string, attrs map[string]string, secret []byte) error {
	if err := f.call("CreateItem"); err != nil {
		return err
	}
	c, err := f.unlockedCol(path)
	if err != nil {
		return err
	}
	for p, it := range c.items {
		if maps.Equal(it.attrs, attrs) {
			delete(c.items, p)
		}
	}
	c.items[fmt.Sprintf("%s/i%d", path, len(c.items)+len(f.calls))] = fakeItem{attrs: maps.Clone(attrs),
		secret: append([]byte(nil), secret...)}
	return nil
}

func (f *fakeService) itemCol(item string) *fakeCol {
	return f.col(item[:strings.LastIndex(item, "/")])
}

func (f *fakeService) GetSecret(_ context.Context, item string) ([]byte, error) {
	if err := f.call("GetSecret"); err != nil {
		return nil, err
	}
	c, err := f.unlockedCol(f.itemCol(item).path)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), c.items[item].secret...), nil
}

func (f *fakeService) DeleteItem(_ context.Context, item string) error {
	if err := f.call("DeleteItem"); err != nil {
		return err
	}
	c, err := f.unlockedCol(f.itemCol(item).path)
	if err != nil {
		return err
	}
	delete(c.items, item)
	return nil
}

// lockedAfterUse checks that every Unlock is followed by a Lock and that the collections end locked.
func (f *fakeService) lockedAfterUse(t *testing.T) {
	t.Helper()
	open := false
	for _, c := range f.calls {
		switch c {
		case "Unlock":
			open = true
		case "Lock":
			open = false
		}
	}
	if open {
		t.Fatalf("collection left unlocked: %v", f.calls)
	}
	for _, c := range f.cols {
		if !c.locked {
			t.Fatalf("collection %s is unlocked after use", c.path)
		}
	}
}

func TestSecretServiceRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	s := SecretService{API: f}
	if s.Kind() != KindSecretService {
		t.Fatal(s.Kind())
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load before create: %v", err)
	}
	created, err := s.Create(ctx, testID)
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != SecretSize {
		t.Fatalf("size %d", len(created))
	}
	f.lockedAfterUse(t)
	if len(f.cols) != 1 || f.cols[0].label != CollectionLabel {
		t.Fatalf("collections: %+v", f.cols)
	}
	for _, it := range f.cols[0].items {
		want := map[string]string{"application": "space.symbolon.desktop", "store": testID,
			"xdg:schema": "space.symbolon.desktop.PlatformSecret"}
		if !maps.Equal(it.attrs, want) {
			t.Fatalf("attributes %v", it.attrs)
		}
	}
	f.calls = nil
	loaded, err := s.Load(ctx, testID)
	if err != nil {
		t.Fatal(err)
	}
	if string(loaded) != string(created) {
		t.Fatal("loaded secret differs")
	}
	// The read happens between Unlock and Lock (KS-2).
	if got := strings.Join(f.calls, ","); got != "Collections,Unlock,SearchItems,GetSecret,Lock" {
		t.Fatalf("calls %s", got)
	}
	f.lockedAfterUse(t)
	// A second create replaces the secret and reuses the collection.
	again, err := s.Create(ctx, testID)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) == string(created) || len(f.cols) != 1 || len(f.cols[0].items) != 1 {
		t.Fatal("create did not replace the secret in the same collection")
	}
	// Another id is not found.
	if _, err := s.Load(ctx, strings.Repeat("f", 32)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other id: %v", err)
	}
	if err := s.Delete(ctx, testID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load after delete: %v", err)
	}
	f.lockedAfterUse(t)
}

func TestSecretServiceIgnoresOtherCollections(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.cols = append(f.cols, &fakeCol{path: "/c/login", label: "Login", items: map[string]fakeItem{
		"/c/login/i1": {attrs: attrs(testID), secret: make([]byte, SecretSize)}}})
	s := SecretService{API: f}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a secret in another collection must not be used: %v", err)
	}
	if _, err := s.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	if len(f.cols) != 2 {
		t.Fatal("no dedicated collection was created")
	}
	if len(f.cols[0].items) != 1 {
		t.Fatal("the login collection was changed")
	}
}

func TestSecretServiceCancelAndCorrupt(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	s := SecretService{API: f}
	f.dismiss = true
	if _, err := s.Create(ctx, testID); !errors.Is(err, ErrCancelled) {
		t.Fatalf("dismissed create: %v", err)
	}
	f.dismiss = false
	if _, err := s.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	f.dismiss = true
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrCancelled) {
		t.Fatalf("dismissed unlock: %v", err)
	}
	f.dismiss = false
	// A value of the wrong size and two items for one id are corrupt.
	col := f.cols[0]
	for p, it := range col.items {
		col.items[p] = fakeItem{attrs: it.attrs, secret: []byte("short")}
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("short secret: %v", err)
	}
	col.items["/x/second"] = fakeItem{attrs: attrs(testID), secret: make([]byte, SecretSize)}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("two items: %v", err)
	}
	f.lockedAfterUse(t)
}

func TestSecretServiceFaults(t *testing.T) {
	ctx := context.Background()
	methods := []string{"Collections", "CreateCollection", "Unlock", "Lock", "SearchItems", "CreateItem",
		"GetSecret", "DeleteItem"}
	ops := map[string]func(SecretService) error{
		"create": func(s SecretService) error { _, err := s.Create(ctx, testID); return err },
		"load":   func(s SecretService) error { _, err := s.Load(ctx, testID); return err },
		"delete": func(s SecretService) error { return s.Delete(ctx, testID) },
	}
	for _, m := range methods {
		for name, op := range ops {
			for _, existing := range []bool{false, true} {
				f := newFake()
				s := SecretService{API: f}
				if existing {
					if _, err := s.Create(ctx, testID); err != nil {
						t.Fatal(err)
					}
				}
				f.fail[m] = errBus
				f.calls = nil
				err := op(s)
				used := false
				for _, c := range f.calls {
					used = used || c == m
				}
				if used && !errors.Is(err, errBus) {
					t.Fatalf("%s with failing %s (existing %v): %v", name, m, existing, err)
				}
				if !used && err != nil && !errors.Is(err, ErrNotFound) {
					t.Fatalf("%s (existing %v): unexpected %v", name, existing, err)
				}
				if m != "Lock" {
					f.lockedAfterUse(t)
				}
			}
		}
	}
}

func TestInvalidIDs(t *testing.T) {
	ctx := context.Background()
	stores := []Store{SecretService{API: newFake()}, File{Dir: t.TempDir()}, Enclave{Dir: t.TempDir(), API: &fakeEnclave{}}}
	for _, s := range stores {
		for _, id := range []string{"", "../etc", strings.Repeat("A", 32), strings.Repeat("g", 32),
			strings.Repeat("0", 31), "0123456789abcdef0123456789abcde/"} {
			if _, err := s.Create(ctx, id); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("%s create %q: %v", s.Kind(), id, err)
			}
			if _, err := s.Load(ctx, id); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("%s load %q: %v", s.Kind(), id, err)
			}
			if err := s.Delete(ctx, id); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("%s delete %q: %v", s.Kind(), id, err)
			}
		}
	}
}

func TestFileStore(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "data")
	s := File{Dir: dir}
	if s.Kind() != KindFile {
		t.Fatal(s.Kind())
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load before create: %v", err)
	}
	a, err := s.Create(ctx, testID)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, "platform-secret-"+testID))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	b, err := s.Load(ctx, testID)
	if err != nil || string(a) != string(b) {
		t.Fatalf("load: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "platform-secret-"+testID), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, testID); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("short file: %v", err)
	}
	if err := s.Delete(ctx, testID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, testID); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	// A directory that cannot be created or read fails.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := File{Dir: filepath.Join(blocker, "sub")}
	if _, err := bad.Create(ctx, testID); err == nil {
		t.Fatal("create under a file succeeded")
	}
	if _, err := bad.Load(ctx, testID); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("load under a file: %v", err)
	}
	if err := bad.Delete(ctx, testID); err == nil {
		t.Fatal("delete under a file succeeded")
	}
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.MkdirAll(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := (File{Dir: ro}).Create(ctx, testID); err == nil {
		t.Fatal("create in a read-only directory succeeded")
	}
}

func TestNewID(t *testing.T) {
	a, b := NewID(), NewID()
	if CheckID(a) != nil || a == b {
		t.Fatalf("ids %q %q", a, b)
	}
	if ErrCancelled.Error() == "" {
		t.Fatal("empty error text")
	}
}
