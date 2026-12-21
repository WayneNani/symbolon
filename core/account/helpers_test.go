package account

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// world is a simulated honest server for one account: it stores what devices output.
type world struct {
	t       *testing.T
	entries []*logs.Entry
	vault   []*logs.Entry
	envs    Envelopes
	blobs   map[logs.Hash][]byte
	kinds   map[string][][]byte
	account logs.ID
}

func opts(name string) Options {
	return Options{Platform: bytes.Repeat([]byte{7}, 32), Storage: logs.StorageHardware, Name: name,
		Now: func() uint64 { return 1700000000 }, Generation: testGeneration}
}

func newWorld(t *testing.T) (*world, *Device) {
	t.Helper()
	d, out, err := Create(opts("laptop"))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, envs: Envelopes{}, blobs: map[logs.Hash][]byte{}, kinds: map[string][][]byte{}, account: d.Log().Account()}
	w.store(out)
	return w, d
}

func (w *world) store(out *Output) {
	w.t.Helper()
	w.entries = append(w.entries, out.Account...)
	w.vault = append(w.vault, out.Vault...)
	out.AddTo(w.envs)
	for _, b := range out.Blobs {
		w.blobs[b.Ref] = b.Bytes
		w.kinds[b.Kind] = append(w.kinds[b.Kind], b.Bytes)
	}
}

// served returns encoded-then-decoded copies of the stored entries (as a client receives them).
func (w *world) served() []*logs.Entry {
	w.t.Helper()
	return roundTrip(w.t, w.entries)
}

func roundTrip(t *testing.T, es []*logs.Entry) []*logs.Entry {
	t.Helper()
	out := make([]*logs.Entry, 0, len(es))
	for _, e := range es {
		d, err := logs.Decode(e.Encode())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// personal replays the personal vault log.
func (w *world) personal() *logs.VaultLog {
	w.t.Helper()
	acct, err := logs.ReplayAccount(w.account, w.served())
	if err != nil {
		w.t.Fatal(err)
	}
	dir := logs.NewDirectory()
	if err := dir.AddAccount(acct); err != nil {
		w.t.Fatal(err)
	}
	pv, _ := acct.PersonalVault()
	v, err := logs.ReplayVault(pv, dir, roundTrip(w.t, w.vault))
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func prf(b byte) crypto.Secret { return bytes.Repeat([]byte{b}, 32) }

// deriveKeys derives authority keys from a secret in the generation of the tests' accounts (testGeneration).
func deriveKeys(secret crypto.Secret, id []byte) *crypto.AuthorityKeys {
	return must(crypto.DeriveAuthorityKeysOf(opts("").generation(), secret, id))
}

// wrapSeed wraps an authority seed of the tests' generation as a device does (crypto.WrapAuthority): the wrap names
// the generation of the seed.
func wrapSeed(kek crypto.Secret, label string, ad any, seed crypto.Secret) []byte {
	return must(crypto.WrapOf(opts("").generation(), kek, label, mustCBOR(ad), seed))
}
