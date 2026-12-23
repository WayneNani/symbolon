package tuf

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

const day = 24 * time.Hour

func TestRefreshAndRelease(t *testing.T) {
	w := newWorld(t)
	w.addRelease("1.2.0", "symbolon_linux_amd64")
	w.addRelease("1.10.0", "symbolon_linux_amd64", "symbolon_linux_arm64")
	w.addRelease("1.9.3", "symbolon_linux_amd64")
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	r := w.mustRefresh()
	if got := r.Versions(); got != [4]int64{1, 2, 2, 2} {
		t.Fatalf("versions %v", got)
	}
	if !r.Expires().Equal(testNow.Add(day)) {
		t.Fatalf("expires %v", r.Expires())
	}
	if !r.TargetsExpires().Equal(testNow.Add(90 * day)) {
		t.Fatalf("targets expire %v", r.TargetsExpires())
	}
	rel, ok := r.Latest("symbolon_linux_amd64")
	if !ok {
		t.Fatal("no release")
	}
	if rel.Version.String() != "1.10.0" {
		t.Fatalf("latest %v", rel.Version)
	}
	if err := r.VerifyRelease(rel, w.files["v1.10.0/SHA256SUMS"], w.files["v1.10.0/SHA256SUMS.sig"]); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Latest("symbolon-desktop_linux_amd64"); ok {
		t.Fatal("release of an unknown asset")
	}
	// The stored state is used by the next refresh; nothing changed, so snapshot and targets come from the store.
	w.remote.calls = nil
	w.mustRefresh()
	if len(w.remote.calls) != 2 { // 2.root.json (missing) and timestamp.json
		t.Fatalf("fetches %v", w.remote.calls)
	}
}

func TestExpiresPicksEarliest(t *testing.T) {
	w := newWorld(t)
	w.publish(2, exp(2*day), exp(3*day), exp(4*day))
	if r := w.mustRefresh(); !r.Expires().Equal(testNow.Add(2 * day)) {
		t.Fatalf("expires %v", r.Expires())
	}
	w.rootExpires = exp(time.Hour)
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	if r := w.mustRefresh(); !r.Expires().Equal(testNow.Add(time.Hour)) {
		t.Fatalf("expires %v", r.Expires())
	}
}

func TestNoRoot(t *testing.T) {
	w := newWorld(t)
	w.shipped = []byte("{}")
	_, err := w.refresh()
	wantErr(t, err, ErrNoRoot)
}

func TestShippedRootNeedsOwnThreshold(t *testing.T) {
	w := newWorld(t)
	w.shipped = w.rootFile(1, w.rootKeys[0])
	_, err := w.refresh()
	wantErr(t, err, ErrNoRoot)
}

func TestStoredAndShippedRoot(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	w.mustRefresh()
	// The stored root (2) is newer than the shipped one (1): 2.root.json is not fetched again.
	w.remote.calls = nil
	w.mustRefresh()
	if w.remote.calls[0] != "3.root.json" {
		t.Fatalf("fetches %v", w.remote.calls)
	}
	// A newer shipped root (a new program version) wins over the stored one.
	w.shipped = w.rootFile(3, w.rootKeys...)
	w.remote.calls = nil
	w.mustRefresh()
	if w.remote.calls[0] != "4.root.json" {
		t.Fatalf("fetches %v", w.remote.calls)
	}
	// An invalid shipped root does not matter while the stored one is valid.
	w.shipped = []byte("garbage")
	w.mustRefresh()
	// Equal versions: the stored root is preferred (here the shipped one has expired).
	w.store.files[RootFile] = w.rootFile(1, w.rootKeys...)
	delete(w.remote.files, "2.root.json")
	w.rootExpires = exp(0)
	w.shipped = w.rootFile(1, w.rootKeys...)
	w.mustRefresh()
	w.rootExpires = exp(365 * day)
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	// A corrupt stored root is ignored.
	w.store.files[RootFile] = []byte("garbage")
	w.shipped = w.rootFile(1, w.rootKeys...)
	w.remote.calls = nil
	w.mustRefresh()
	if w.remote.calls[0] != "2.root.json" {
		t.Fatalf("fetches %v", w.remote.calls)
	}
}

func TestRootRotation(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()
	old := w.rootKeys
	w.rootKeys = []*testKey{newKey(t), newKey(t), newKey(t)}
	newRoot := func(signers ...*testKey) {
		w.remote.files["2.root.json"] = w.rootFile(2, signers...)
	}
	cases := []struct {
		name    string
		signers []*testKey
		want    error
	}{
		{"only old keys", []*testKey{old[0], old[1]}, ErrSignature},
		{"only new keys", []*testKey{w.rootKeys[0], w.rootKeys[1]}, ErrSignature},
		{"old threshold not met", []*testKey{old[0], w.rootKeys[0], w.rootKeys[1]}, ErrSignature},
		{"new threshold not met", []*testKey{old[0], old[2], w.rootKeys[2]}, ErrSignature},
		{"same key twice", []*testKey{old[0], old[0], w.rootKeys[0], w.rootKeys[0]}, ErrSignature},
		{"both thresholds", []*testKey{old[1], old[2], w.rootKeys[0], w.rootKeys[2]}, nil},
	}
	for _, c := range cases {
		newRoot(c.signers...)
		_, err := w.refresh()
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// 3.root.json needs only the new keys now; a file whose version is not 3 is refused (higher or replayed).
	w.remote.files["3.root.json"] = w.rootFile(4, w.rootKeys...)
	_, err := w.refresh()
	wantErr(t, err, ErrMismatch)
	w.remote.files["3.root.json"] = w.remote.files["2.root.json"]
	_, err = w.refresh()
	wantErr(t, err, ErrMismatch)
	w.remote.files["3.root.json"] = w.rootFile(3, w.rootKeys[0], w.rootKeys[1])
	if r := w.mustRefresh(); r.Versions()[0] != 3 {
		t.Fatalf("versions %v", r.Versions())
	}
}

func TestRootUpdateErrors(t *testing.T) {
	w := newWorld(t)
	boom := errors.New("network down")
	w.remote.errs["2.root.json"] = boom
	_, err := w.refresh()
	wantErr(t, err, boom)
	delete(w.remote.errs, "2.root.json")
	w.remote.files["2.root.json"] = []byte("{}")
	_, err = w.refresh()
	wantErr(t, err, ErrFormat)
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	w.store.errs[RootFile] = errors.New("disk full")
	_, err = w.refresh()
	wantErr(t, err, w.store.errs[RootFile])
}

func TestExpiredRoot(t *testing.T) {
	w := newWorld(t)
	w.publish(2, exp(500*day), exp(500*day), exp(500*day))
	w.now = testNow.Add(400 * day)
	_, err := w.refresh()
	wantErr(t, err, ErrExpired)
	// An expired intermediate root does not matter, only the final one.
	w.rootExpires = exp(800 * day)
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	w.mustRefresh()
	// Expiry is inclusive.
	w.now = testNow.Add(500 * day)
	_, err = w.refresh()
	wantErr(t, err, ErrExpired)
}

func TestMaxRootRotations(t *testing.T) {
	w := newWorld(t)
	w.remote.gen = func(name string) ([]byte, bool) {
		var v int64
		for i := range len(name) {
			if name[i] == '.' {
				v, _ = strconv.ParseInt(name[:i], 10, 64)
				break
			}
		}
		if v < 2 {
			return nil, false
		}
		return w.rootFile(v, w.rootKeys[:2]...), true
	}
	r := w.mustRefresh()
	if r.Versions()[0] != 1+MaxRootRotations {
		t.Fatalf("root version %d", r.Versions()[0])
	}
}

func TestTimestamp(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()

	// A mirror serving an older timestamp: rollback.
	oldTS := w.timestamp
	w.publishOnline(2, 2, w.targets, exp(7*day), exp(day))
	w.mustRefresh()
	w.remote.files[TimestampFile] = oldTS
	_, err := w.refresh()
	wantErr(t, err, ErrRollback)

	// A timestamp of a higher version that references an older snapshot: rollback.
	w.publishOnline(1, 3, w.targets, exp(7*day), exp(day))
	_, err = w.refresh()
	wantErr(t, err, ErrRollback)

	// Same version as the trusted one, other content (an older snapshot): the trusted timestamp stays in use.
	w.publishOnline(1, 2, w.targets, exp(7*day), exp(day))
	if r := w.mustRefresh(); r.Versions()[2] != 2 {
		t.Fatalf("versions %v", r.Versions())
	}

	// Freeze: the trusted timestamp has expired and the mirror serves nothing newer.
	w.now = testNow.Add(day)
	w.remote.files[TimestampFile] = w.store.files[TimestampFile]
	_, err = w.refresh()
	wantErr(t, err, ErrExpired)
}

func TestTimestampErrors(t *testing.T) {
	w := newWorld(t)
	boom := errors.New("offline")
	w.remote.errs[TimestampFile] = boom
	_, err := w.refresh()
	wantErr(t, err, boom)
	delete(w.remote.errs, TimestampFile)

	w.remote.files[TimestampFile] = []byte("[]")
	_, err = w.refresh()
	wantErr(t, err, ErrFormat)

	// Signed by a key that is not the timestamp key.
	w.publishOnline(1, 1, w.targets, exp(7*day), exp(day))
	good := w.timestamp
	w.remote.files[TimestampFile] = envelope(t, mustSigned(t, good, RoleTimestamp), w.targetKeys[0])
	_, err = w.refresh()
	wantErr(t, err, ErrSignature)

	w.remote.files[TimestampFile] = good
	w.store.errs[TimestampFile] = errors.New("disk full")
	_, err = w.refresh()
	wantErr(t, err, w.store.errs[TimestampFile])
}

func TestSnapshotAndTargets(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()

	// A mirror serving other bytes for the referenced snapshot (length or hash): mismatch.
	w.publishOnline(2, 2, w.targets, exp(7*day), exp(day))
	good := w.remote.files["2.snapshot.json"]
	w.remote.files["2.snapshot.json"] = good[:len(good)-1]
	_, err := w.refresh()
	wantErr(t, err, ErrMismatch)
	w.remote.files["2.snapshot.json"] = append([]byte(" "), good[:len(good)-1]...)
	_, err = w.refresh()
	wantErr(t, err, ErrMismatch)

	// Mix and match: the timestamp references (by hash) a snapshot whose own version differs.
	snap1 := w.remote.files["1.snapshot.json"]
	w.timestamp = envelope(t, &Signed{Type: RoleTimestamp, SpecVersion: SpecVersion, Version: 3, Expires: exp(day),
		Meta: map[string]MetaFile{SnapshotFile: fileRef(2, snap1)}}, w.onlineKeys...)
	w.remote.files[TimestampFile] = w.timestamp
	w.remote.files["2.snapshot.json"] = snap1
	_, err = w.refresh()
	wantErr(t, err, ErrMismatch)
	// Missing on the mirror.
	w.publishOnline(4, 4, w.targets, exp(7*day), exp(day))
	delete(w.remote.files, "4.snapshot.json")
	_, err = w.refresh()
	wantErr(t, err, ErrNotFound)

	// Not well-formed, wrong signer.
	w.publishOnline(5, 5, w.targets, exp(7*day), exp(day))
	snap := mustSigned(t, w.snapshot, RoleSnapshot)
	// The timestamp is trusted (and saved) before the snapshot is checked, so each case needs a new version.
	setSnapshot := func(v int64, b []byte) {
		w.remote.files[strconv.FormatInt(v, 10)+".snapshot.json"] = b
		w.remote.files[TimestampFile] = envelope(t, &Signed{Type: RoleTimestamp, SpecVersion: SpecVersion, Version: v,
			Expires: exp(day), Meta: map[string]MetaFile{SnapshotFile: fileRef(v, b)}}, w.onlineKeys...)
	}
	setSnapshot(5, []byte(`{"signatures":[],"signed":{}}`))
	_, err = w.refresh()
	wantErr(t, err, ErrFormat)
	snap.Version = 6
	setSnapshot(6, envelope(t, snap, w.targetKeys[0]))
	_, err = w.refresh()
	wantErr(t, err, ErrSignature)

	// Expired snapshot.
	w.publishOnline(6, 7, w.targets, exp(0), exp(day))
	_, err = w.refresh()
	wantErr(t, err, ErrExpired)

	// Saving fails.
	w.publishOnline(7, 8, w.targets, exp(7*day), exp(day))
	w.store.errs[SnapshotFile] = errors.New("disk full")
	_, err = w.refresh()
	wantErr(t, err, w.store.errs[SnapshotFile])
	delete(w.store.errs, SnapshotFile)
	w.mustRefresh()

	// Targets: a snapshot that references an older targets version than the trusted snapshot: rollback.
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	w.publishOnline(8, 9, w.targets, exp(7*day), exp(day))
	w.mustRefresh()
	oldTargets := w.remote.files["1.targets.json"]
	w.targetsV = 1
	w.publishOnline(9, 10, oldTargets, exp(7*day), exp(day))
	_, err = w.refresh()
	wantErr(t, err, ErrRollback)

	// The same with the stored targets lost: the stored snapshot alone catches it.
	delete(w.store.files, TargetsFile)
	_, err = w.refresh()
	wantErr(t, err, ErrRollback)

	// Expired targets.
	w.publish(3, exp(0), exp(7*day), exp(day))
	w.publishOnline(10, 11, w.targets, exp(7*day), exp(day))
	_, err = w.refresh()
	wantErr(t, err, ErrExpired)

	// Mix and match the other way: the referenced snapshot's own version is higher than the reference.
	w.publishOnline(51, 99, w.targets, exp(7*day), exp(day))
	w.remote.files[TimestampFile] = envelope(t, &Signed{Type: RoleTimestamp, SpecVersion: SpecVersion, Version: 100,
		Expires: exp(day), Meta: map[string]MetaFile{SnapshotFile: fileRef(50, w.snapshot)}}, w.onlineKeys...)
	w.remote.files["50.snapshot.json"] = w.snapshot
	_, err = w.refresh()
	wantErr(t, err, ErrMismatch)
}

// TestFastForwardRecovery: an attacker with the online key published a timestamp with a huge version; after the
// owner rotates the online key in the root, the stored timestamp no longer verifies and the client recovers. A
// snapshot older than the stored one is still refused.
func TestFastForwardRecovery(t *testing.T) {
	w := newWorld(t)
	w.publishOnline(5, 1<<40, w.targets, exp(7*day), exp(day))
	w.mustRefresh()
	w.publishOnline(6, 2, w.targets, exp(7*day), exp(day))
	_, err := w.refresh()
	wantErr(t, err, ErrRollback)

	w.onlineKeys = []*testKey{newKey(t)}
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	w.publishOnline(6, 2, w.targets, exp(7*day), exp(day))
	if r := w.mustRefresh(); r.Versions() != [4]int64{2, 2, 6, 1} {
		t.Fatalf("versions %v", r.Versions())
	}

	// The stored snapshot (6) is no longer verifiable either after another rotation; the stored targets are.
	w.onlineKeys = []*testKey{newKey(t)}
	w.remote.files["3.root.json"] = w.rootFile(3, w.rootKeys...)
	w.publishOnline(3, 3, w.targets, exp(7*day), exp(day))
	w.mustRefresh()

	// A snapshot older than the stored, still verifiable one is refused even if the timestamp is new.
	w.store.files[TimestampFile] = []byte("lost")
	w.publishOnline(2, 4, w.targets, exp(7*day), exp(day))
	_, err = w.refresh()
	wantErr(t, err, ErrRollback)
}

// TestTargetsRollbackWithoutSnapshot: the stored snapshot is lost, the stored targets still bound the version.
func TestTargetsRollbackWithoutSnapshot(t *testing.T) {
	w := newWorld(t)
	old := w.targets
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	w.mustRefresh()
	delete(w.store.files, SnapshotFile)
	delete(w.store.files, TimestampFile)
	w.targetsV = 1
	w.publishOnline(3, 3, old, exp(7*day), exp(day))
	_, err := w.refresh()
	wantErr(t, err, ErrRollback)
}

// TestMaliciousMirror: a mirror replays a complete older, validly signed state after the client saw a newer one.
func TestMaliciousMirror(t *testing.T) {
	w := newWorld(t)
	old := map[string][]byte{}
	for k, v := range w.remote.files {
		old[k] = v
	}
	w.addRelease("1.1.0", "symbolon_linux_amd64")
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	w.mustRefresh()
	w.remote.files = old
	_, err := w.refresh()
	wantErr(t, err, ErrRollback)
	// A fresh installation can be served the old state, but never a version below its own (UP-10, update
	// package); within the metadata the old state is consistent.
	w.store.files = map[string][]byte{}
	r := w.mustRefresh()
	if rel, _ := r.Latest("symbolon_linux_amd64"); rel.Version.String() != "1.0.0" {
		t.Fatalf("latest %v", rel.Version)
	}
}

func TestStoredFilesThatDoNotVerify(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()
	w.store.files[TimestampFile] = []byte("{}")
	w.store.files[SnapshotFile] = w.timestamp
	w.mustRefresh()
}

func mustSigned(t *testing.T, b []byte, role string) *Signed {
	t.Helper()
	m, err := parse(b, role)
	if err != nil {
		t.Fatal(err)
	}
	return &m.Signed
}

// TestKeyAliasThreshold: Go's base64 decoder skips '\r' and '\n', so a root could list one key twice under two
// key ids (the canonical public text and one with a line break) and let one key meet a threshold of two. Such a
// root is refused: keyval.public must be the canonical base64 of the key blob.
func TestKeyAliasThreshold(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()
	k := w.targetKeys[0]
	pub := k.key.KeyVal.Public
	aliasKey := k.key
	aliasKey.KeyVal.Public = pub[:8] + "\n" + pub[8:]
	alias := &testKey{k: k.k, key: aliasKey, id: aliasKey.ID()}
	w.targetKeys = []*testKey{k, alias}
	w.targetThreshold = 2
	w.remote.files["2.root.json"] = w.rootFile(2, w.rootKeys...)
	w.publish(2, exp(90*24*time.Hour), exp(7*24*time.Hour), exp(24*time.Hour))
	_, err := w.refresh()
	wantErr(t, err, ErrFormat)
	for _, public := range []string{pub + "\r\n", "\r" + pub} {
		bad := k.key
		bad.KeyVal.Public = public
		if _, err := bad.parse(); err != ErrFormat {
			t.Fatalf("%q: %v", public, err)
		}
	}
}

// TestVerifyMetadata: the tools' check of a committed file (UP-17) accepts what the role's threshold signed and
// nothing else; it does not look at the root's own signatures or at the expiry.
func TestVerifyMetadata(t *testing.T) {
	w := newWorld(t)
	unsignedRoot := w.rootFile(1)
	s, err := VerifyMetadata(unsignedRoot, w.targets, RoleTargets)
	if err != nil || s.Version != 1 || len(s.Targets) != 4 {
		t.Fatal(s, err)
	}
	next := w.rootFile(2, w.rootKeys[1], w.rootKeys[2])
	if s, err := VerifyMetadata(w.shipped, next, RoleRoot); err != nil || s.Version != 2 {
		t.Fatal(s, err)
	}
	for name, tc := range map[string]struct {
		root, file []byte
		role       string
		want       error
	}{
		"root malformed":      {[]byte("{}"), w.targets, RoleTargets, ErrFormat},
		"file malformed":      {w.shipped, []byte("{}"), RoleTargets, ErrFormat},
		"file of other role":  {w.shipped, w.snapshot, RoleTargets, ErrFormat},
		"below the threshold": {w.shipped, w.rootFile(2, w.rootKeys[0]), RoleRoot, ErrSignature},
		"same key twice":      {w.shipped, w.rootFile(2, w.rootKeys[0], w.rootKeys[0]), RoleRoot, ErrSignature},
		"key of another role": {w.shipped, w.rootFile(2, w.targetKeys...), RoleRoot, ErrSignature},
	} {
		if s, err := VerifyMetadata(tc.root, tc.file, tc.role); err != tc.want || s != nil {
			t.Errorf("%s: %v %v, want %v", name, s, err, tc.want)
		}
	}
}
