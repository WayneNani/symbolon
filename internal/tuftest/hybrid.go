package tuftest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
)

// HybridKey is a hybrid key (spec/16 PQ-2): an Ed25519 SSH half and an SLH-DSA half from a random seed.
type HybridKey struct {
	SSH  *Key
	Key  tuf.Key
	priv crypto.Secret
}

// NewHybridKey returns a random hybrid key.
func NewHybridKey() *HybridKey {
	seed := make([]byte, 3*crypto.SLHPublicKeySize/2)
	_, _ = rand.Read(seed)
	pub, priv, err := crypto.SLHKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	ssh := NewKey()
	key, err := tuf.HybridKey(ssh.k.PublicBlob(), pub)
	if err != nil {
		panic(err)
	}
	return &HybridKey{SSH: ssh, Key: key, priv: priv}
}

// JSON returns the key object, as tufrepo.ParseKey reads it.
func (k *HybridKey) JSON() string {
	b, _ := json.Marshal(k.Key)
	return string(b)
}

// WriteSLH writes the SLH-DSA private key in hex (symbolon-tuf -slh-key) to dir/name and returns the path.
func (k *HybridKey) WriteSLH(t testing.TB, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(hex.EncodeToString(k.priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Signer returns the tufrepo signer of both halves.
func (k *HybridKey) Signer(t testing.TB) tufrepo.Signer {
	return tufrepo.Hybrid{SSH: k.SSH, SLH: tufrepo.SLHKeyFile(k.WriteSLH(t, t.TempDir(), "slh"))}
}

// HybridRoot returns version 1 of a root whose keys are all hybrid, with release as the release key. Its signatures
// are left out: the release tools trust the root file they are given.
func HybridRoot(t testing.TB, now time.Time, release *HybridKey) []byte {
	t.Helper()
	keys := func(n int) []string {
		var out []string
		for range n {
			out = append(out, NewHybridKey().JSON())
		}
		return out
	}
	root, err := tufrepo.Root(tufrepo.RootSpec{Version: 1, Expires: now.Add(365 * 24 * time.Hour), Root: keys(3),
		RootThreshold: 2, Targets: keys(1), TargetsThreshold: 1, Online: keys(1), Release: []string{release.JSON()}})
	if err != nil {
		t.Fatal(err)
	}
	return tufrepo.Unsigned(root)
}
