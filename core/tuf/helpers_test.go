package tuf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// testKey is a software Ed25519 key (FIDO2 signatures are tested in core/crypto).
type testKey struct {
	k   *crypto.SSHKey
	key Key
	id  string
}

func newKey(t testing.TB) *testKey {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	key, err := KeyFromBlob(k.PublicBlob())
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{k: k, key: key, id: key.ID()}
}

// sigBlob returns the SSHSIG blob of msg in namespace ns.
func (k *testKey) sigBlob(ns string, msg []byte) []byte {
	b, err := k.k.SignSSHSIG(ns, msg)
	if err != nil {
		panic(err)
	}
	return b
}

func (k *testKey) sign(ns string, msg []byte) Signature {
	return Signature{KeyID: k.id, Sig: hex.EncodeToString(k.sigBlob(ns, msg))}
}

func armor(blob []byte) []byte { return crypto.ArmorSSHSIG(blob) }

// envelope signs s with the keys (metadata namespace) and returns the file.
func envelope(t testing.TB, s *Signed, keys ...*testKey) []byte {
	t.Helper()
	msg := s.Canonical()
	sigs := []Signature{}
	for _, k := range keys {
		sigs = append(sigs, k.sign(NamespaceMetadata, msg))
	}
	// The canonical form escapes only '"' and '\\'; line breaks (only inside strings) are escaped for the file.
	signed := strings.NewReplacer("\n", `\n`, "\r", `\r`).Replace(string(msg))
	b, err := json.Marshal(Envelope{Signatures: sigs, Signed: json.RawMessage(signed)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ids(keys []*testKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.id)
	}
	return out
}

func fileRef(version int64, b []byte) MetaFile {
	sum := sha256.Sum256(b)
	return MetaFile{Version: version, Length: int64(len(b)), Hashes: map[string]string{"sha256": hex.EncodeToString(sum[:])}}
}

func targetFile(b []byte) TargetFile {
	sum := sha256.Sum256(b)
	return TargetFile{Length: int64(len(b)), Hashes: map[string]string{"sha256": hex.EncodeToString(sum[:])}}
}

var testNow = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

func exp(d time.Duration) string { return testNow.Add(d).Format(ExpiresLayout) }

// remote is an in-memory mirror.
type remote struct {
	files map[string][]byte
	errs  map[string]error
	gen   func(name string) ([]byte, bool)
	calls []string
}

var errTooLarge = errors.New("test: too large")

func (r *remote) Fetch(_ context.Context, name string, limit int64) ([]byte, error) {
	r.calls = append(r.calls, name)
	if err := r.errs[name]; err != nil {
		return nil, err
	}
	b, ok := r.files[name]
	if !ok && r.gen != nil {
		b, ok = r.gen(name)
	}
	if !ok {
		return nil, ErrNotFound
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge
	}
	return b, nil
}

// store is an in-memory Store.
type store struct {
	files map[string][]byte
	errs  map[string]error
}

func (s *store) Load(name string) ([]byte, error) {
	b, ok := s.files[name]
	if !ok {
		return nil, ErrNotFound
	}
	return b, nil
}

func (s *store) Save(name string, b []byte) error {
	if err := s.errs[name]; err != nil {
		return err
	}
	s.files[name] = b
	return nil
}

// world is a repository with its keys, a mirror and an installation.
type world struct {
	t                                        testing.TB
	rootKeys, onlineKeys, targetKeys, relKey []*testKey
	rootThreshold, targetThreshold           int
	rootVersion                              int64
	rootExpires                              string
	remote                                   *remote
	store                                    *store
	shipped                                  []byte
	now                                      time.Time
	// last published files
	targets, snapshot, timestamp []byte
	targetsV, snapshotV          int64
	targetMap                    map[string]TargetFile
	files                        map[string][]byte
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{t: t,
		rootKeys:      []*testKey{newKey(t), newKey(t), newKey(t)},
		onlineKeys:    []*testKey{newKey(t)},
		targetKeys:    []*testKey{newKey(t), newKey(t)},
		relKey:        []*testKey{newKey(t)},
		rootThreshold: 2, targetThreshold: 1,
		rootExpires: exp(365 * 24 * time.Hour),
		remote:      &remote{files: map[string][]byte{}, errs: map[string]error{}},
		store:       &store{files: map[string][]byte{}, errs: map[string]error{}},
		now:         testNow,
		files:       map[string][]byte{},
	}
	w.shipped = w.rootFile(1, w.rootKeys[:2]...)
	w.rootVersion = 1
	w.remote.files["1.root.json"] = w.shipped
	w.addRelease("1.0.0", "symbolon_linux_amd64", "symbolon_linux_arm64")
	w.publish(1, exp(90*24*time.Hour), exp(7*24*time.Hour), exp(24*time.Hour))
	return w
}

func (w *world) rootSigned(version int64) *Signed {
	keys := map[string]Key{}
	for _, set := range [][]*testKey{w.rootKeys, w.onlineKeys, w.targetKeys, w.relKey} {
		for _, k := range set {
			keys[k.id] = k.key
		}
	}
	return &Signed{Type: RoleRoot, SpecVersion: SpecVersion, Version: version, Expires: w.rootExpires,
		ConsistentSnapshot: true, Keys: keys, Roles: map[string]Role{
			RoleRoot:      {ids(w.rootKeys), w.rootThreshold},
			RoleTimestamp: {ids(w.onlineKeys), 1},
			RoleSnapshot:  {ids(w.onlineKeys), 1},
			RoleTargets:   {ids(w.targetKeys), w.targetThreshold},
			RoleRelease:   {ids(w.relKey), 1},
		}}
}

func (w *world) rootFile(version int64, signers ...*testKey) []byte {
	return envelope(w.t, w.rootSigned(version), signers...)
}

// addRelease adds the files of a release (assets, SHA256SUMS signed by the release key) to the target map.
func (w *world) addRelease(version string, assets ...string) {
	if w.targetMap == nil {
		w.targetMap = map[string]TargetFile{}
	}
	var sums strings.Builder
	for _, a := range assets {
		data := []byte(a + " " + version)
		sum := sha256.Sum256(data)
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + a + "\n")
		w.targetMap["v"+version+"/"+a] = targetFile(data)
		w.files["v"+version+"/"+a] = data
	}
	sumsB := []byte(sums.String())
	sig := armor(w.relKey[0].sigBlob(NamespaceRelease, sumsB))
	w.targetMap["v"+version+"/"+SumsName] = targetFile(sumsB)
	w.targetMap["v"+version+"/"+SigName] = targetFile(sig)
	w.files["v"+version+"/"+SumsName] = sumsB
	w.files["v"+version+"/"+SigName] = sig
}

// publish signs targets (version v) and the online roles and puts them on the mirror.
func (w *world) publish(v int64, targetsExp, snapExp, tsExp string) {
	tm := map[string]TargetFile{}
	for k, f := range w.targetMap {
		tm[k] = f
	}
	w.targets = envelope(w.t, &Signed{Type: RoleTargets, SpecVersion: SpecVersion, Version: v, Expires: targetsExp,
		Targets: tm}, w.targetKeys[:w.targetThreshold]...)
	w.targetsV = v
	w.remote.files[strconv.FormatInt(v, 10)+".targets.json"] = w.targets
	w.publishOnline(v, v, w.targets, snapExp, tsExp)
}

// publishOnline signs snapshot (version sv, referencing targets of version w.targetsV) and timestamp (tv).
func (w *world) publishOnline(sv, tv int64, targets []byte, snapExp, tsExp string) {
	w.snapshot = envelope(w.t, &Signed{Type: RoleSnapshot, SpecVersion: SpecVersion, Version: sv, Expires: snapExp,
		Meta: map[string]MetaFile{TargetsFile: fileRef(w.targetsV, targets)}}, w.onlineKeys...)
	w.snapshotV = sv
	w.remote.files[strconv.FormatInt(sv, 10)+".snapshot.json"] = w.snapshot
	w.timestamp = envelope(w.t, &Signed{Type: RoleTimestamp, SpecVersion: SpecVersion, Version: tv, Expires: tsExp,
		Meta: map[string]MetaFile{SnapshotFile: fileRef(sv, w.snapshot)}}, w.onlineKeys...)
	w.remote.files[TimestampFile] = w.timestamp
}

func (w *world) client() *Client {
	return &Client{Remote: w.remote, Store: w.store, Root: w.shipped, Now: func() time.Time { return w.now }}
}

func (w *world) refresh() (*Repo, error) {
	return w.client().Refresh(context.Background())
}

func (w *world) mustRefresh() *Repo {
	w.t.Helper()
	r, err := w.refresh()
	if err != nil {
		w.t.Fatalf("refresh: %v", err)
	}
	return r
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}
