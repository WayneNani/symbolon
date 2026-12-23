// Package tuftest builds TUF update repositories for tests (spec/16): software keys that sign like ssh-keygen -Y
// sign (Ed25519, and emulated FIDO2 keys with user presence and verification), a repository directory written by
// internal/tufrepo and an HTTP mirror for metadata and release files. Never used outside tests.
package tuftest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
)

// Key is a software Ed25519 signing key (FIDO2 keys sign the same way, with flags; core/crypto tests them).
type Key struct {
	k *crypto.SSHKey
}

// NewKey returns a random Ed25519 key.
func NewKey() *Key {
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	if err != nil {
		panic(err)
	}
	return &Key{k: k}
}

// AuthorizedKey returns the public key in authorized_keys form.
func (k *Key) AuthorizedKey() string { return k.k.AuthorizedKey("") }

// TUFKey returns the key as a tuf.Key.
func (k *Key) TUFKey() tuf.Key {
	key, err := tuf.KeyFromBlob(k.k.PublicBlob())
	if err != nil {
		panic(err)
	}
	return key
}

// Sign implements tufrepo.Signer.
func (k *Key) Sign(_ context.Context, namespace string, data []byte) ([]byte, error) {
	return k.Armored(namespace, data), nil
}

// Armored returns the armored SSHSIG signature of data in namespace, as ssh-keygen -Y sign writes it.
func (k *Key) Armored(namespace string, data []byte) []byte {
	blob, err := k.k.SignSSHSIG(namespace, data)
	if err != nil {
		panic(err)
	}
	return crypto.ArmorSSHSIG(blob)
}

// WriteKey writes the public key to dir/name.pub and returns the path.
func (k *Key) WriteKey(t testing.TB, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name+".pub")
	if err := os.WriteFile(p, []byte(k.AuthorizedKey()+" "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Repo is a repository with its keys: root 2 of 3, targets 1 of 2, one online key, one release key. Dir holds the offline files (release/tuf layout), Site the published metadata and Files
// the release files (v<version>/<name>).
type Repo struct {
	T       testing.TB
	Root    []*Key
	Targets []*Key
	Online  *Key
	Release *Key
	Now     time.Time
	Dir     string
	Site    string
	Files   map[string][]byte
	// Expiry of new metadata (relative to Now).
	RootTTL, TargetsTTL, SnapshotTTL, TimestampTTL time.Duration
	// SHA3: new targets, snapshot and timestamp also list SHA3-256.
	SHA3      bool
	published time.Time
}

// New returns a repository with root version 1 and an empty targets version 1, published at Now.
func New(t testing.TB, now time.Time) *Repo {
	t.Helper()
	r := &Repo{T: t, Root: []*Key{NewKey(), NewKey(), NewKey()}, Targets: []*Key{NewKey(), NewKey()},
		Online: NewKey(), Release: NewKey(), Now: now, Dir: t.TempDir(), Site: t.TempDir(),
		Files: map[string][]byte{}, RootTTL: 365 * 24 * time.Hour, TargetsTTL: 90 * 24 * time.Hour,
		SnapshotTTL: 7 * 24 * time.Hour, TimestampTTL: 24 * time.Hour}
	r.WriteRoot(r.Root[0], r.Root[1])
	p, err := r.repo().WriteTargets(now.Add(r.TargetsTTL), nil)
	r.check(err)
	r.sign(p, tuf.RoleTargets, r.Targets[0])
	r.Publish()
	return r
}

func (r *Repo) repo() tufrepo.Repo {
	root, _ := os.ReadFile(filepath.Join(r.Dir, "1.root.json")) // none before the first root is written
	return tufrepo.Repo{Dir: r.Dir, SHA3: r.SHA3, Trusted: root}
}

func (r *Repo) check(err error) {
	r.T.Helper()
	if err != nil {
		r.T.Fatal(err)
	}
}

// Spec returns the root specification of the current keys.
func (r *Repo) Spec() tufrepo.RootSpec {
	keys := func(ks []*Key) []string {
		var out []string
		for _, k := range ks {
			out = append(out, k.AuthorizedKey())
		}
		return out
	}
	return tufrepo.RootSpec{Expires: r.Now.Add(r.RootTTL), Root: keys(r.Root), RootThreshold: 2,
		Targets: keys(r.Targets), TargetsThreshold: 1, Online: keys([]*Key{r.Online}), Release: keys([]*Key{r.Release})}
}

// WriteRoot writes the next root version from the current keys, signed by signers.
func (r *Repo) WriteRoot(signers ...*Key) {
	r.T.Helper()
	p, err := r.repo().WriteRoot(r.Spec())
	r.check(err)
	r.sign(p, tuf.RoleRoot, signers...)
}

func (r *Repo) sign(path, role string, signers ...*Key) {
	r.T.Helper()
	file, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test repository
	r.check(err)
	allowed, err := r.repo().AllowedKeys(path, role, file)
	r.check(err)
	for _, k := range signers {
		file, err = tufrepo.Sign(context.Background(), file, role, k, allowed)
		r.check(err)
	}
	r.check(os.WriteFile(path, file, 0o600)) //nolint:gosec // G703: a file of the test repository
}

// AddRelease adds a release: the assets (name to content), SHA256SUMS signed by the release key, a new targets
// version signed by the first targets key. Publish puts it on the site.
func (r *Repo) AddRelease(version string, assets map[string][]byte) {
	r.T.Helper()
	dir := r.T.TempDir()
	var sums strings.Builder
	for name, data := range assets {
		sum := sha256.Sum256(data)
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
		r.check(os.WriteFile(filepath.Join(dir, name), data, 0o600))
		r.Files["v"+version+"/"+name] = data
	}
	sumsB := []byte(sums.String())
	sig := r.Release.Armored(tuf.NamespaceRelease, sumsB)
	r.check(os.WriteFile(filepath.Join(dir, tuf.SumsName), sumsB, 0o600))
	r.check(os.WriteFile(filepath.Join(dir, tuf.SigName), sig, 0o600))
	r.Files["v"+version+"/"+tuf.SumsName] = sumsB
	r.Files["v"+version+"/"+tuf.SigName] = sig
	root, err := r.repo().LatestRoot()
	r.check(err)
	add, err := tufrepo.ReleaseTargets("v"+version, dir, root, r.SHA3)
	r.check(err)
	p, err := r.repo().WriteTargets(r.Now.Add(r.TargetsTTL), add)
	r.check(err)
	r.sign(p, tuf.RoleTargets, r.Targets[0])
}

// Publish writes the site with the online key at Now; the versions of snapshot and timestamp are the Unix time, so
// Now moves on by a second if it has not passed the last publication.
func (r *Repo) Publish() {
	r.T.Helper()
	if !r.Now.After(r.published) {
		r.Now = r.published.Add(time.Second)
	}
	r.published = r.Now
	r.check(tufrepo.Publish(context.Background(), r.repo(), r.Site, r.Online, r.Now, r.SnapshotTTL, r.TimestampTTL))
}

// RootFile returns root version n.
func (r *Repo) RootFile(n int64) []byte {
	b, err := os.ReadFile(r.repo().Path(n, tuf.RoleRoot))
	r.check(err)
	return b
}

// Handler serves the site under /metadata/ and the release files under /releases/ (like GitHub Pages and the
// release downloads). Requests are counted in Hits.
func (r *Repo) Handler(hits map[string]int) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metadata/", http.StripPrefix("/metadata/", http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if hits != nil {
			hits["metadata/"+q.URL.Path]++
		}
		http.ServeFile(w, q, filepath.Join(r.Site, filepath.Base(q.URL.Path)))
	})))
	mux.HandleFunc("/releases/", func(w http.ResponseWriter, q *http.Request) {
		p := strings.TrimPrefix(q.URL.Path, "/releases/")
		if hits != nil {
			hits["releases/"+p]++
		}
		b, ok := r.Files[p]
		if !ok {
			http.NotFound(w, q)
			return
		}
		_, _ = w.Write(b)
	})
	return mux
}
