package tuf

import (
	"crypto/sha256"
	"crypto/sha3"
	"strconv"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	good := map[string]Version{"0.0.0": {}, "1.2.3": {1, 2, 3}, "10.0.4294967295": {10, 0, 4294967295}}
	for s, want := range good {
		v, err := ParseVersion(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if v != want {
			t.Fatalf("%s: %v", s, v)
		}
		if v.String() != s {
			t.Fatalf("%s: %s", s, v)
		}
	}
	for _, s := range []string{"", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.x", "1.2.-3", "1.2.+3",
		"1.2.3-rc1", "1.2.4294967296", "1..3"} {
		if _, err := ParseVersion(s); err != ErrFormat {
			t.Errorf("%q: %v", s, err)
		}
	}
	less := [][2]string{{"1.2.3", "2.0.0"}, {"1.2.3", "1.3.0"}, {"1.2.3", "1.2.4"}, {"0.9.9", "0.10.0"}}
	for _, p := range less {
		a, _ := ParseVersion(p[0])
		b, _ := ParseVersion(p[1])
		if !a.Less(b) {
			t.Errorf("%s < %s", a, b)
		}
		if b.Less(a) {
			t.Errorf("%s < %s", b, a)
		}
		if a.Less(a) {
			t.Errorf("%s < %s", a, a)
		}
	}
}

func TestTargetCheck(t *testing.T) {
	sum, sum3 := sha256.Sum256([]byte("x")), sha3.Sum256([]byte("x"))
	other3 := sha3.Sum256([]byte("y"))
	tg := Target{Path: "x", Length: 1, SHA256: sum}
	if err := tg.Check(1, sum, sum3); err != nil {
		t.Fatal(err)
	}
	// No SHA3-256 listed: whatever the caller computed does not count.
	if err := tg.Check(1, sum, other3); err != nil {
		t.Fatal(err)
	}
	if err := tg.Check(2, sum, sum3); err != ErrTarget {
		t.Fatal(err)
	}
	if err := tg.Check(0, sum, sum3); err != ErrTarget {
		t.Fatal(err)
	}
	if err := tg.Check(1, sha256.Sum256([]byte("y")), sum3); err != ErrTarget {
		t.Fatal(err)
	}
	tg.SHA3, tg.HasSHA3 = sum3, true
	if err := tg.Check(1, sum, sum3); err != nil {
		t.Fatal(err)
	}
	if err := tg.Check(1, sum, other3); err != ErrTarget {
		t.Fatal(err)
	}
}

func TestLatestNeedsReleaseFiles(t *testing.T) {
	w := newWorld(t)
	w.addRelease("2.0.0", "symbolon_linux_amd64")
	delete(w.targetMap, "v2.0.0/"+SigName)
	w.addRelease("3.0.0", "symbolon_linux_amd64")
	delete(w.targetMap, "v3.0.0/"+SumsName)
	tf := w.targetMap["v1.0.0/symbolon_linux_amd64"]
	// Directories that are not v<version>, each with complete release files.
	for _, dir := range []string{"x4.0.0", "4.0.0", "v4.0", "v4.0.0-rc1"} {
		w.targetMap[dir+"/symbolon_linux_amd64"] = tf
		w.targetMap[dir+"/"+SumsName] = tf
		w.targetMap[dir+"/"+SigName] = tf
	}
	w.targetMap["symbolon_linux_amd64"] = tf
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	r := w.mustRefresh()
	rel, ok := r.Latest("symbolon_linux_amd64")
	if !ok {
		t.Fatal("no release")
	}
	if rel.Version.String() != "1.0.0" {
		t.Fatalf("latest %v", rel.Version)
	}
	if rel.Asset.Path != "v1.0.0/symbolon_linux_amd64" {
		t.Fatalf("asset %v", rel.Asset)
	}
	if rel.Sums.Path != "v1.0.0/SHA256SUMS" {
		t.Fatalf("sums %v", rel.Sums)
	}
	if rel.Sig.Path != "v1.0.0/SHA256SUMS.sig" {
		t.Fatalf("sig %v", rel.Sig)
	}
	if _, ok := r.Target("nope"); ok {
		t.Fatal("unknown target found")
	}
}

func TestLatestInvalidVersionOnly(t *testing.T) {
	w := newWorld(t)
	tf := w.targetMap["v1.0.0/symbolon_linux_amd64"]
	w.targetMap = map[string]TargetFile{}
	for _, name := range []string{"symbolon_linux_amd64", SumsName, SigName} {
		w.targetMap["v4.0/"+name] = tf
	}
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	if _, ok := w.mustRefresh().Latest("symbolon_linux_amd64"); ok {
		t.Fatal("release with an invalid version")
	}
}

func TestLatestZeroVersion(t *testing.T) {
	w := newWorld(t)
	w.targetMap = nil
	w.addRelease("0.0.0", "symbolon_linux_amd64")
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	if rel, ok := w.mustRefresh().Latest("symbolon_linux_amd64"); !ok || rel.Version != (Version{}) {
		t.Fatalf("latest %v %v", rel, ok)
	}
}

func TestVerifyRelease(t *testing.T) {
	w := newWorld(t)
	r := w.mustRefresh()
	rel, _ := r.Latest("symbolon_linux_amd64")
	sums := w.files["v1.0.0/SHA256SUMS"]
	sig := w.files["v1.0.0/SHA256SUMS.sig"]
	if err := r.VerifyRelease(rel, sums, sig); err != nil {
		t.Fatal(err)
	}
	other := newKey(t)
	sign := func(k *testKey, b []byte) []byte { return armor(k.sigBlob(NamespaceRelease, b)) }
	otherSum := sha256.Sum256([]byte("other"))
	relOther := rel
	relOther.Asset.SHA256 = otherSum
	relMissing := rel
	relMissing.Asset.Path = "v1.0.0/symbolon-desktop_linux_amd64"
	badSums := []byte("zz  symbolon_linux_amd64\n")
	cases := []struct {
		name      string
		rel       Release
		sums, sig []byte
	}{
		{"not armored", rel, sums, []byte("x")},
		{"other key", rel, sums, sign(other, sums)},
		{"metadata namespace", rel, sums, armor(w.relKey[0].sigBlob(NamespaceMetadata, sums))},
		{"signature over other sums", rel, sums, sign(w.relKey[0], badSums)},
		{"sums malformed", rel, badSums, sign(w.relKey[0], badSums)},
		{"asset not listed", relMissing, sums, sig},
		{"asset hash differs", relOther, sums, sig},
	}
	for _, c := range cases {
		if err := r.VerifyRelease(c.rel, c.sums, c.sig); err != ErrRelease {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestParseSums(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got, err := ParseSums([]byte(h + "  a\n" + h + " *b.json\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
	bad := []string{
		"",
		h + "  a",
		h + "  a\n" + h + "  a\n",
		"\n",
		h + "\n",
		h + " \n",
		h + "  \n",
		h + " xa\n",
		h + "  a/b\n",
		h + "  ..\n",
		h[:62] + "  a\n",
		h + "  " + strings.Repeat("0", MaxTargetPath+1) + "\n",
	}
	for _, in := range bad {
		if _, err := ParseSums([]byte(in)); err != ErrFormat {
			t.Errorf("%q: %v", in, err)
		}
	}
	// The longest name is the longest target path of one segment (TargetPathOK).
	longest := strings.Repeat("0", MaxTargetPath)
	if got, err := ParseSums([]byte(h + "  " + longest + "\n")); err != nil || len(got) != 1 {
		t.Fatal(len(got), err)
	}
	// Size limit: exactly MaxSumsSize bytes of distinct lines are accepted, one more byte is not.
	build := func(n int) []byte {
		var b strings.Builder
		for i := 0; b.Len() < n-200; i++ {
			b.WriteString(h + "  f" + strconv.Itoa(i) + "\n")
		}
		b.WriteString(h + "  last" + strings.Repeat("x", n-b.Len()-len(h)-7) + "\n")
		if b.Len() != n {
			t.Fatalf("built %d bytes", b.Len())
		}
		return []byte(b.String())
	}
	if _, err := ParseSums(build(MaxSumsSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSums(build(MaxSumsSize + 1)); err != ErrFormat {
		t.Fatal(err)
	}
}
