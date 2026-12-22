package tuftest

import (
	"context"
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

// HybridRepo writes a repository with a hybrid root (one root key) and empty targets, both signed, to dir and returns
// its targets key; release is its release key.
func HybridRepo(t testing.TB, now time.Time, dir string, release *HybridKey) (targets *HybridKey) {
	t.Helper()
	root, targets := NewHybridKey(), NewHybridKey()
	r, err := tufrepo.Root(tufrepo.RootSpec{Version: 1, Expires: now.Add(365 * 24 * time.Hour), Root: []string{root.JSON()},
		RootThreshold: 1, Targets: []string{targets.JSON()}, TargetsThreshold: 1, Online: []string{NewHybridKey().JSON()},
		Release: []string{release.JSON()}})
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]struct {
		s    *tuf.Signed
		role string
		key  *HybridKey
	}{
		"1.root.json":    {r, tuf.RoleRoot, root},
		"1.targets.json": {tufrepo.Targets(1, now.Add(90*24*time.Hour), nil), tuf.RoleTargets, targets},
	} {
		b, err := tufrepo.Sign(context.Background(), tufrepo.Unsigned(f.s), f.role, f.key.Signer(t), []tuf.Key{f.key.Key})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return targets
}
