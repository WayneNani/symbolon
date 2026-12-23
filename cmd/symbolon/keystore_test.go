package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/tpmstore"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// fakeSecrets is the Secret Service of the session bus as the CLI sees it (keystore.SecretAPI): one collection per
// label, locked except between Unlock and Lock; down makes it unreachable, dismiss refuses every prompt.
type fakeSecrets struct {
	cols    map[string]*fakeCollection
	items   map[string]fakeSecretItem
	n       int
	unlocks int
	down    bool
	dismiss bool
	delErr  error // DeleteItem fails with it
}

type fakeCollection struct {
	label  string
	locked bool
}

type fakeSecretItem struct {
	col    string
	attrs  map[string]string
	secret []byte
}

func newFakeSecrets() *fakeSecrets {
	return &fakeSecrets{cols: map[string]*fakeCollection{}, items: map[string]fakeSecretItem{}}
}

// connect is env.secrets.
func (f *fakeSecrets) connect() (keystore.SecretAPI, error) {
	if f.down {
		return nil, keystore.ErrUnavailable
	}
	return f, nil
}

func (f *fakeSecrets) Collections(context.Context) ([]keystore.Collection, error) {
	var out []keystore.Collection
	for p, c := range f.cols {
		out = append(out, keystore.Collection{Path: p, Label: c.label})
	}
	return out, nil
}

func (f *fakeSecrets) CreateCollection(_ context.Context, label string) (string, error) {
	if f.dismiss {
		return "", keystore.ErrCancelled
	}
	f.n++
	p := "/c/" + strings.Repeat("x", f.n)
	f.cols[p] = &fakeCollection{label: label}
	return p, nil
}

func (f *fakeSecrets) Unlock(_ context.Context, col string) error {
	if f.dismiss {
		return keystore.ErrCancelled
	}
	f.unlocks++
	f.cols[col].locked = false
	return nil
}

func (f *fakeSecrets) Lock(_ context.Context, col string) error {
	f.cols[col].locked = true
	return nil
}

func (f *fakeSecrets) SearchItems(_ context.Context, col string, attrs map[string]string) ([]string, error) {
	var out []string
	for p, it := range f.items {
		match := it.col == col
		for k, v := range attrs {
			match = match && it.attrs[k] == v
		}
		if match {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeSecrets) CreateItem(_ context.Context, col, _ string, attrs map[string]string, secret []byte) error {
	if f.cols[col].locked {
		return errors.New("locked")
	}
	f.n++
	f.items["/i/"+strings.Repeat("y", f.n)] = fakeSecretItem{col: col, attrs: attrs, secret: secret}
	return nil
}

func (f *fakeSecrets) GetSecret(_ context.Context, item string) ([]byte, error) {
	it := f.items[item]
	if f.cols[it.col].locked {
		return nil, errors.New("locked")
	}
	return it.secret, nil
}

func (f *fakeSecrets) DeleteItem(_ context.Context, item string) error {
	if f.delErr != nil {
		return f.delErr
	}
	delete(f.items, item)
	return nil
}

// locked reports whether every collection is locked (07 KS-2: locked right after every use).
func (f *fakeSecrets) locked() bool {
	for _, c := range f.cols {
		if !c.locked {
			return false
		}
	}
	return true
}

// TestKeyStoreSecretService (07 KS-1…KS-7, OI-38): a device created with --key-store secret-service keeps its
// platform secret in the Secret Service instead of a file; every command unlocks the collection and locks it again;
// a dismissed prompt, a missing service or a missing item stop the command; deleting the account removes the item.
func TestKeyStoreSecretService(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.fail("invalid usage", "", "init", "--server", origin, "--handle", "alice", "--key-store", "tpm")
	w.secrets.down = true
	if r := a.tryInitNamed("alice", "laptop", "--key-store", "secret-service"); r.code == 0 ||
		!strings.Contains(r.err, "no Secret Service on the session bus") {
		t.Fatalf("init without a service: %+v", r)
	}
	w.secrets.down = false
	r := a.tryInitNamed("alice", "laptop", "--key-store", "secret-service")
	if r.code != 0 || !strings.Contains(r.out, "Key storage: software (Secret Service") {
		t.Fatalf("init: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(a.home, filePlatform)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a platform-secret file was written: %v", err)
	}
	if len(w.secrets.items) != 1 || !w.secrets.locked() {
		t.Fatalf("items %d, locked %v", len(w.secrets.items), w.secrets.locked())
	}
	before := w.secrets.unlocks
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	if w.secrets.unlocks != before+1 || !w.secrets.locked() {
		t.Fatalf("unlocks %d → %d, locked %v", before, w.secrets.unlocks, w.secrets.locked())
	}
	if !strings.Contains(statusField(a.must("", "status"), "Key storage"), "Secret Service") {
		t.Fatal("status does not name the Secret Service")
	}
	a.must("", "health", "hibp", "status")
	w.secrets.dismiss = true
	a.fail("prompt was dismissed", "", "status")
	w.secrets.dismiss = false
	w.secrets.down = true
	a.fail("no Secret Service on the session bus", "", "health", "hibp", "status")
	w.secrets.down = false

	// Pairing and recovery choose the store of the new device; the file stays the default.
	b := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	b.must("", "pair", "--server", origin, "--account", "alice", "--key-store", "secret-service")
	if len(w.secrets.items) != 2 {
		t.Fatalf("pairing: %d items", len(w.secrets.items))
	}
	b.fail("invalid usage", "", "pair", "--server", origin, "--account", "alice", "--key-store", "x")
	n := w.cli()
	n.fail("invalid usage", "", "recover", "--server", origin, "--account", "alice", "--key-store", "x")
	n.fail("invalid usage", "", "unlock", "--key", "--server", origin, "--account", "alice", "--key-store", "x")

	// A record that names an unknown store, and an item that is gone.
	h := &home{dir: b.home}
	f, err := h.loadDevice()
	noErr(t, err)
	f.KeyStore = "tpm"
	noErr(t, h.saveDevice(f))
	b.fail("unknown key store", "", "status")
	f.KeyStore = keystore.KindSecretService
	noErr(t, h.saveDevice(f))
	for p, it := range w.secrets.items {
		if it.attrs["store"] == f.StoreID {
			delete(w.secrets.items, p)
		}
	}
	b.fail("missing from its key store", "", "status")

	// Deleting the account removes the item; a service that is gone by then is only reported.
	out := a.must("alice\n", "account", "delete")
	if !strings.Contains(out, "Account alice deleted") || len(w.secrets.items) != 0 {
		t.Fatalf("delete: %s, items %d", out, len(w.secrets.items))
	}
}

// TestKeyStoreRecover: a device that joins with a recovery code keeps its key in the Secret Service; an account
// deletion whose item cannot be removed reports the leftover item and still succeeds.
func TestKeyStoreRecover(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice", "--key-store", "secret-service")
	if len(w.secrets.items) != 1 {
		t.Fatalf("items %d", len(w.secrets.items))
	}
	r.must("", "status")
	c := w.cli()
	w.secrets.dismiss = true
	c.fail("prompt was dismissed", "y\n"+codes[1]+"\n", "recover", "--server", origin, "--account", "alice",
		"--key-store", "secret-service")
	w.secrets.dismiss = false
	x := w.cli()
	x.tryInitNamed("xavier", "laptop", "--key-store", "secret-service")
	w.secrets.delErr = errors.New("refused")
	if r := x.run("xavier\n", "account", "delete"); r.code != 0 || !strings.Contains(r.err, "could not be removed") {
		t.Fatalf("delete: %+v", r)
	}
	if !strings.Contains(x.run("", "status").err, "no Symbolon device") {
		t.Fatal("the device survived the deletion")
	}
}

// TestKeyStoreTPM (07 KS-17…KS-24, OI-72): --key-store tpm2 seals the platform secret by the TPM under a PIN; the
// PIN is asked twice at setup and once by every command that opens the device; a wrong PIN stops the command with
// the attempts left; the device registers the storage of KS-22 (swtpm is a software TPM: "software"); pairing and
// recovery choose the store as well; without a TPM, or after the TPM was cleared, the command stops.
func TestKeyStoreTPM(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	if r := a.tryInitNamed("alice", "laptop", "--key-store", "tpm2"); r.code == 0 ||
		!strings.Contains(r.err, "no TPM 2.0 device") {
		t.Fatalf("init without a TPM: %+v", r)
	}
	w.swtpm = swtpm.Start(t)
	for _, c := range []struct {
		pins []string
		want string
	}{
		{[]string{"1234567890", "0987654321"}, "the two PINs differ"},
		{[]string{"123456789"}, "at least 10 characters on a TPM that does not limit guesses"},
	} {
		a.initPIN = c.pins
		if r := a.tryInitNamed("alice", "laptop", "--key-store", "tpm2"); r.code == 0 || !strings.Contains(r.err, c.want) {
			t.Fatalf("%v: %+v", c.pins, r)
		}
	}
	a.initPIN = []string{"1234567890", "1234567890"}
	r := a.tryInitNamed("alice", "laptop", "--key-store", "tpm2")
	if r.code != 0 || !strings.Contains(r.out, "Key storage: software (sealed by the TPM under a PIN") {
		t.Fatalf("init: %+v", r)
	}
	if !strings.Contains(r.err, "no lockout password") || !strings.Contains(r.err, "at least 10 characters here") ||
		strings.Contains(r.err, "reminder:") {
		t.Fatalf("init does not name the reason and the minimum length: %s", r.err)
	}
	h := &home{dir: a.home}
	f, err := h.loadDevice()
	noErr(t, err)
	if f.KeyStore != keystore.KindTPM2 || len(f.StoreID) != 32 {
		t.Fatalf("record %+v", f)
	}
	if _, err := os.Stat(filepath.Join(a.home, "tpm-"+f.StoreID)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.home, filePlatform)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a platform-secret file was written: %v", err)
	}
	if !strings.Contains(statusField(a.must("1234567890\n", "status"), "Key storage"), "TPM") {
		t.Fatal("status does not name the TPM")
	}
	if r := a.fail("wrong TPM PIN", "000000\n", "status"); !strings.Contains(r.err, "attempts left") {
		t.Fatalf("%+v", r)
	}
	if r := a.run("1234567890\n", "status"); r.code != 0 || strings.Count(r.err, "reminder: this TPM") != 1 ||
		strings.Contains(r.err, "WARNING") {
		t.Fatalf("status: %+v", r)
	}
	a.must("1234567890\n", "health", "hibp", "status")

	// Pairing and recovery with the TPM store.
	b := w.cli()
	w.onSleep = func() bool {
		a.must("1234567890\n"+lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	b.must("2345670000\n2345670000\n", "pair", "--server", origin, "--account", "alice", "--key-store", "tpm2")
	b.must("2345670000\n", "status")
	codes := w.cli().initAccount("carol")
	c := w.cli()
	c.must("y\n"+codes[0]+"\n3456780000\n3456780000\n", "recover", "--server", origin, "--account", "carol",
		"--key-store", "tpm2")
	c.must("3456780000\n", "status")

	// Every way to a new PIN has the same minimum (KS-19).
	x := w.cli()
	const short = "123456789\n123456789\n"
	x.fail("at least 10 characters", short, "pair", "--server", origin, "--account", "alice", "--key-store", "tpm2")
	x.fail("at least 10 characters", "y\n"+codes[1]+"\n"+short, "recover", "--server", origin, "--account", "carol",
		"--key-store", "tpm2")

	// The input ends at the first or at the repeated PIN prompt: nothing is created.
	for _, in := range []string{"", "4567890000\n"} {
		if r := x.run(in, "pair", "--server", origin, "--account", "alice", "--key-store", "tpm2"); r.code == 0 {
			t.Fatalf("pair without a PIN: %+v", r)
		}
	}
	if entries, _ := os.ReadDir(x.home); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}

	// A cleared TPM: the device key is lost.
	w.swtpm.Clear(t)
	a.fail("the TPM was cleared", "1234567890\n", "status")
}

// TestWarnTPM (07 KS-21): the setup warning names the reason, the reminder at unlock is one line.
func TestWarnTPM(t *testing.T) {
	for _, c := range []struct {
		l      tpmstore.Limit
		create bool
		want   string
		lines  int
	}{
		{tpmstore.LimitResettable, true, "tpm2_changeauth -c lockout", 11},
		{tpmstore.LimitLoose, true, "--setup-parameters", 11},
		{tpmstore.LimitResettable, false, "reminder", 1},
		{tpmstore.LimitLoose, false, "reminder", 1},
	} {
		var b bytes.Buffer
		warnTPM(&env{stderr: &b}, c.l, c.create)
		if !strings.Contains(b.String(), c.want) || strings.Count(b.String(), "\n") != c.lines {
			t.Fatalf("%+v:\n%s", c, b.String())
		}
	}
}

// TestRegisteredStorage: the storage a device restores with is the one its log registered (02 DV-4).
func TestRegisteredStorage(t *testing.T) {
	d, _, err := account.Create(options(make(crypto.Secret, 32), logs.StorageHardware, "x", nil))
	noErr(t, err)
	if registeredStorage(d.Log(), d.Authority()) != logs.StorageHardware ||
		registeredStorage(d.Log(), logs.ID{1}) != logs.StorageSoftware {
		t.Fatal("registeredStorage")
	}
	if (keyRef{hardware: true}).storage() != logs.StorageHardware || (keyRef{}).storage() != logs.StorageSoftware {
		t.Fatal("keyRef.storage")
	}
}
