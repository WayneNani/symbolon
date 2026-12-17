package tuf

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"strings"
	"testing"
)

func hex256(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func hex3(b []byte) string   { s := sha3.Sum256(b); return hex.EncodeToString(s[:]) }

// withSHA3 returns a copy of hashes with the SHA3-256 of b added.
func withSHA3(hashes map[string]string, b []byte) map[string]string {
	h := map[string]string{HashSHA3: hex3(b)}
	for k, v := range hashes {
		h[k] = v
	}
	return h
}

func TestParseHashes(t *testing.T) {
	x := []byte("x")
	s2, s3 := hex256(x), hex3(x)
	good := map[string]map[string]string{
		"sha256":                 {HashSHA256: s2},
		"sha256 and sha3-256":    {HashSHA256: s2, HashSHA3: s3},
		"unknown ignored":        {HashSHA256: s2, "sha512": "00"},
		"MaxHashes":              {HashSHA256: s2, HashSHA3: s3, "a": "", "b": "zz"},
		"uppercase hex accepted": {HashSHA256: strings.ToUpper(s2)},
	}
	for name, h := range good {
		d, err := parseHashes(h)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if hex.EncodeToString(d.sha256[:]) != s2 {
			t.Errorf("%s: sha256 %x", name, d.sha256)
		}
		_, has := h[HashSHA3]
		if d.hasSHA3 != has {
			t.Errorf("%s: hasSHA3 %v", name, d.hasSHA3)
		}
		if has && hex.EncodeToString(d.sha3[:]) != s3 {
			t.Errorf("%s: sha3 %x", name, d.sha3)
		}
	}
	bad := map[string]map[string]string{
		"none":           {},
		"only sha3-256":  {HashSHA3: s3},
		"too many":       {HashSHA256: s2, HashSHA3: s3, "a": "", "b": "", "c": ""},
		"short sha256":   {HashSHA256: s2[:62]},
		"long sha256":    {HashSHA256: s2 + "00"},
		"sha256 not hex": {HashSHA256: strings.Repeat("g", 64)},
		"empty sha3":     {HashSHA256: s2, HashSHA3: ""},
		"short sha3":     {HashSHA256: s2, HashSHA3: s3[:62]},
		"long sha3":      {HashSHA256: s2, HashSHA3: s3 + "00"},
		"sha3 not hex":   {HashSHA256: s2, HashSHA3: strings.Repeat("g", 64)},
	}
	for name, h := range bad {
		if _, err := parseHashes(h); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDigestsMatch(t *testing.T) {
	x, y := []byte("x"), []byte("y")
	only := must(parseHashes(map[string]string{HashSHA256: hex256(x)}))
	both := must(parseHashes(map[string]string{HashSHA256: hex256(x), HashSHA3: hex3(x)}))
	// The SHA-256 of x with the SHA3-256 of y: a file matching only one of them does not match.
	mixed := must(parseHashes(map[string]string{HashSHA256: hex256(x), HashSHA3: hex3(y)}))
	cases := []struct {
		name string
		d    digests
		b    []byte
		want bool
	}{
		{"sha256 only, same file", only, x, true},
		{"sha256 only, other file", only, y, false},
		{"both, same file", both, x, true},
		{"both, other file", both, y, false},
		{"sha3 differs", mixed, x, false},
		{"sha256 differs", mixed, y, false},
	}
	for _, c := range cases {
		if got := c.d.match(c.b); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestReferenceWithSHA3(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()
	// A timestamp whose snapshot reference also lists SHA3-256: it must match as well.
	publish := func(v int64, right bool) {
		w.publishOnline(v, v, w.targets, exp(7*day), exp(day))
		ref := fileRef(v, w.snapshot)
		sha3Of := w.snapshot
		if !right {
			sha3Of = []byte("another snapshot")
		}
		ref.Hashes = withSHA3(ref.Hashes, sha3Of)
		w.timestamp = envelope(t, &Signed{Type: RoleTimestamp, SpecVersion: SpecVersion, Version: v, Expires: exp(day),
			Meta: map[string]MetaFile{SnapshotFile: ref}}, w.onlineKeys...)
		w.remote.files[TimestampFile] = w.timestamp
	}
	publish(2, false)
	_, err := w.refresh()
	wantErr(t, err, ErrMismatch)
	publish(3, true)
	if r := w.mustRefresh(); r.Versions()[2] != 3 {
		t.Fatalf("versions %v", r.Versions())
	}
	// The stored snapshot matches the reference, also by SHA3-256: a new timestamp naming it needs no fetch.
	delete(w.remote.files, "3.snapshot.json")
	ref := fileRef(3, w.snapshot)
	ref.Hashes = withSHA3(ref.Hashes, w.snapshot)
	w.timestamp = envelope(t, &Signed{Type: RoleTimestamp, SpecVersion: SpecVersion, Version: 4, Expires: exp(day),
		Meta: map[string]MetaFile{SnapshotFile: ref}}, w.onlineKeys...)
	w.remote.files[TimestampFile] = w.timestamp
	if r := w.mustRefresh(); r.Versions()[1] != 4 {
		t.Fatalf("versions %v", r.Versions())
	}
}

func TestTargetWithSHA3(t *testing.T) {
	w := newWorld(t)
	path := "v1.0.0/symbolon_linux_amd64"
	data := w.files[path]
	tf := w.targetMap[path]
	tf.Hashes = withSHA3(tf.Hashes, data)
	w.targetMap[path] = tf
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	tg, ok := w.mustRefresh().Target(path)
	if !ok || !tg.HasSHA3 || tg.SHA3 != sha3.Sum256(data) || tg.SHA256 != sha256.Sum256(data) {
		t.Fatalf("target %+v %v", tg, ok)
	}
	if err := tg.Check(int64(len(data)), sha256.Sum256(data), sha3.Sum256(data)); err != nil {
		t.Fatal(err)
	}
	if err := tg.Check(int64(len(data)), sha256.Sum256(data), sha3.Sum256([]byte("y"))); err != ErrTarget {
		t.Fatal(err)
	}
	// Without SHA3-256 in the targets, the caller's SHA3-256 does not count.
	other, _ := w.mustRefresh().Target("v1.0.0/" + SumsName)
	if other.HasSHA3 {
		t.Fatal("sha3 without one listed")
	}
	sums := w.files["v1.0.0/"+SumsName]
	if err := other.Check(int64(len(sums)), sha256.Sum256(sums), [32]byte{}); err != nil {
		t.Fatal(err)
	}
}
