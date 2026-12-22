package tufrepo_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/core/tufpq"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/tufrepo"
	"github.com/WayneNani/symbolon/internal/tuftest"
)

// pqWorld is a classical repository (tuftest) and the owner's three YubiKeys, each with a software Ed25519 key as
// its SSH half and an emulated FIDO2 authenticator for the derivation credential (spec/16 §10.2). One key is
// connected at a time (cur).
type pqWorld struct {
	t        *testing.T
	r        *tuftest.Repo
	keys     string // public key files
	ssh      map[string]*tuftest.Key
	fido     map[string]*ctaptest.Authenticator
	cur      *ctaptest.Authenticator
	out      bytes.Buffer
	password string // what the owner types at a password prompt ("" : read it from the output)
	epochPW  map[uint32]string
	pins     int
}

func newPQWorld(t *testing.T) *pqWorld {
	w := &pqWorld{t: t, r: tuftest.New(t, t0), keys: t.TempDir(), ssh: map[string]*tuftest.Key{},
		fido: map[string]*ctaptest.Authenticator{}, epochPW: map[uint32]string{}}
	// A has a root, targets and release SSH key, B and C a root key (docs/release.md, one SSH credential per role).
	// The SSH keys of the classical root and release roles stay at the switch (SHA256SUMS.sig of earlier releases
	// keeps verifying for operators); targets gets a new one.
	for i, n := range []string{"A-root", "B-root", "C-root"} {
		w.ssh[n] = w.r.Root[i]
	}
	w.ssh["A-targets"], w.ssh["A-release"] = tuftest.NewKey(), w.r.Release
	for _, n := range []string{"A-root", "A-targets", "A-release", "B-root", "C-root"} {
		w.ssh[n].WriteKey(t, w.keys, n)
	}
	for _, n := range []string{"A", "B", "C"} {
		w.fido[n] = ctaptest.New(ctaptest.Config{PIN: "1234"})
	}
	w.ssh["online"] = w.r.Online
	w.r.Online.WriteKey(t, w.keys, "online")
	w.r.AddRelease("1.0.0", map[string][]byte{"symbolon_linux_amd64": []byte("v1")})
	w.r.Publish()
	return w
}

var groups = regexp.MustCompile(`\n\n    ([a-z2-7 ]+)\n\n`)

func (w *pqWorld) env() tufrepo.Env {
	return tufrepo.Env{Stdout: &w.out, Stderr: &w.out, Now: func() time.Time { return w.r.Now },
		Signer: func(k string) tufrepo.Signer { return w.ssh[k] },
		Secret: func(prompt string) ([]byte, error) {
			if strings.HasPrefix(prompt, "PIN") {
				w.pins++
				return []byte("1234"), nil
			}
			for e, pw := range w.epochPW {
				if strings.Contains(prompt, "epoch "+strconv.FormatUint(uint64(e), 10)+":") {
					return []byte(pw), nil
				}
			}
			if w.password != "" {
				return []byte(w.password), nil
			}
			m := groups.FindStringSubmatch(w.out.String())
			if m == nil {
				w.t.Fatal("no password shown")
			}
			return []byte(m[1]), nil
		},
		Keys: func() ([]ctap.Conn, error) { return w.cur.Opener()() }, Trusted: root1(w.r.Dir)}
}

func (w *pqWorld) run(args ...string) (int, string) {
	w.t.Helper()
	w.out.Reset()
	code := tufrepo.Run(context.Background(), args, w.env())
	return code, w.out.String()
}

func (w *pqWorld) must(args ...string) string {
	w.t.Helper()
	code, out := w.run(args...)
	if code != 0 {
		w.t.Fatalf("%v: exit %d: %s", args, code, out)
	}
	return out
}

func (w *pqWorld) pub(name string) string { return filepath.Join(w.keys, name+".pub") }
func (w *pqWorld) key(name string) string { return filepath.Join(w.keys, name+".json") }

// enroll enrolls A (every role, new epoch and password), then B and C (root).
func (w *pqWorld) enroll() {
	w.t.Helper()
	w.cur = w.fido["A"]
	w.must("pq-enroll", "-dir", w.r.Dir, "-name", "A", "-root", w.pub("A-root"), "-targets", w.pub("A-targets"),
		"-release", w.pub("A-release"), "-out", w.keys, "-new-epoch", "1", "-new-password")
	w.password = groups.FindStringSubmatch(w.out.String())[1]
	for _, n := range []string{"B", "C"} {
		w.cur = w.fido[n]
		w.must("pq-enroll", "-dir", w.r.Dir, "-name", n, "-root", w.pub(n+"-root"), "-out", w.keys)
	}
	w.must("online-keygen", "-ssh", w.pub("online"), "-out", w.keys)
}

// switchRoot writes the hybrid root 2 (spec/16 §10.5 step 2) and has YubiKeys A and B sign it: each SSHSIG counts
// for the classical key of root 1 and the hybrid key of root 2 (the same SSH half), the hybrid entry with its SLH
// half.
func (w *pqWorld) switchRoot() string {
	w.t.Helper()
	w.must("root", "-dir", w.r.Dir, "-expires", "365d", "-root", w.key("A-root"), "-root", w.key("B-root"),
		"-root", w.key("C-root"), "-targets", w.key("A-targets"), "-online", w.key("online"),
		"-release", w.key("A-release"))
	root2 := filepath.Join(w.r.Dir, "2.root.json")
	for _, n := range []string{"A", "B"} {
		w.cur = w.fido[n]
		w.must("sign", "-dir", w.r.Dir, "-key", n+"-root", "-pq", root2)
	}
	b, _ := os.ReadFile(root2)
	if _, sigs, err := tuf.ParseUnverified(b, tuf.RoleRoot); err != nil || len(sigs) != 4 {
		w.t.Fatal("root 2 needs a classical and a hybrid entry of A and B", len(sigs), err)
	}
	return root2
}

// assets writes the files of release version v to a new directory.
func (w *pqWorld) assets(v string) string {
	dir := w.t.TempDir()
	for p, b := range w.r.Files {
		if name, ok := strings.CutPrefix(p, "v"+v+"/"); ok {
			write(w.t, filepath.Join(dir, name), b)
		}
	}
	return dir
}

// TestHybridCeremony: the switch of spec/16 §10.5 with emulated YubiKeys, from enrolment to a client that ships
// the classical root 1 and ends on the hybrid root 2 with a release it can verify.
func TestHybridCeremony(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := newPQWorld(t)
	w.enroll()
	creds, err := os.ReadFile(filepath.Join(w.r.Dir, "pq-credentials.json"))
	if err != nil || !bytes.Contains(creds, []byte(`"epoch": 1`)) || bytes.Count(creds, []byte(`"credential"`)) != 3 {
		t.Fatalf("%s %v", creds, err)
	}
	if b, _ := os.ReadFile(filepath.Join(w.keys, tufrepo.OnlineSLHKeyFile)); len(bytes.TrimSpace(b)) != 128 {
		t.Fatal("online SLH key")
	}
	root2 := w.switchRoot()
	if out := w.must("payload", root2); !strings.Contains(out, tuf.KeyTypeHybrid) {
		t.Fatal(out)
	}

	// The release since step 1 gets SHA256SUMS.sigs and its targets sha3-256 (step 3).
	assets := w.assets("1.0.0")
	w.cur = w.fido["A"]
	if out := w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq"); !strings.Contains(out,
		"1 signature(s), threshold met") {
		t.Fatal(out)
	}
	w.must("release", "-dir", w.r.Dir, "-tag", "v1.0.0", "-assets", assets, "-expires", "90d")
	targets := filepath.Join(w.r.Dir, "3.targets.json")
	w.must("sign", "-dir", w.r.Dir, "-key", "A-targets", "-pq", targets)

	w.r.Now = w.r.Now.Add(time.Hour)
	w.must("publish", "-dir", w.r.Dir, "-out", w.r.Site, "-key", "online",
		"-slh-key", filepath.Join(w.keys, tufrepo.OnlineSLHKeyFile))
	root1 := filepath.Join(w.r.Dir, "1.root.json")
	if out := w.must("verify", "-site", w.r.Site, "-root", root1); !strings.HasPrefix(out, "verified: root 2, ") {
		t.Fatal(out)
	}

	// A client that ships root 1 updates to the hybrid root and verifies the release with SHA256SUMS.sigs.
	root1File, _ := os.ReadFile(root1)
	repo, err := tufrepo.Verify(context.Background(), w.r.Site, root1File, w.r.Now)
	if err != nil {
		t.Fatal(err)
	}
	rel, ok := repo.Latest("symbolon_linux_amd64")
	if !ok || rel.Sig.Path != "v1.0.0/"+tuf.SigsName {
		t.Fatal(rel, ok)
	}
	sums, _ := os.ReadFile(filepath.Join(assets, tuf.SumsName))
	sigs, _ := os.ReadFile(filepath.Join(assets, tuf.SigsName))
	if err := repo.VerifyRelease(rel, sums, sigs); err != nil {
		t.Fatal(err)
	}
	if _, ok := repo.Target("v1.0.0/" + tuf.SigName); !ok {
		t.Fatal("SHA256SUMS.sig for operators not listed")
	}
	if w.pins == 0 {
		t.Fatal("no PIN asked")
	}
}

// TestEpochChange: the yearly root renewal of spec/16 PQ-1b end to end. Every YubiKey enrolls for epoch 2 (new
// nonce, new root password, the old file archived); root 3 lists the new hybrid keys (same SSH halves, new SLH
// halves) and is signed by A and B, whose one SSHSIG counts for the old and the new key with an SLH half of each
// epoch; the newest release gets SHA256SUMS.sigs of the new release key and passes UP-12 for a client that ships
// root 1; the keys of epoch 1 are no longer listed.
func TestEpochChange(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := newPQWorld(t)
	w.enroll()
	root2 := w.switchRoot()
	assets := w.assets("1.0.0")
	w.cur = w.fido["A"]
	w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq")
	w.must("release", "-dir", w.r.Dir, "-tag", "v1.0.0", "-assets", assets, "-expires", "90d")
	w.must("sign", "-dir", w.r.Dir, "-key", "A-targets", "-pq", filepath.Join(w.r.Dir, "3.targets.json"))
	_ = root2

	// Epoch 2.
	w.epochPW[1] = w.password
	w.password = ""
	keys2 := t.TempDir()
	w.cur = w.fido["A"]
	w.must("pq-enroll", "-dir", w.r.Dir, "-name", "A", "-root", w.pub("A-root"), "-targets", w.pub("A-targets"),
		"-release", w.pub("A-release"), "-out", keys2, "-new-epoch", "2", "-new-password")
	w.password = groups.FindStringSubmatch(w.out.String())[1]
	w.epochPW[2] = w.password
	if w.epochPW[2] == w.epochPW[1] {
		t.Fatal("same root password in both epochs")
	}
	for _, n := range []string{"B", "C"} {
		w.cur = w.fido[n]
		w.must("pq-enroll", "-dir", w.r.Dir, "-name", n, "-root", w.pub(n+"-root"), "-out", keys2)
	}
	old, err := os.ReadFile(filepath.Join(w.r.Dir, tufpq.ArchiveFile(1)))
	if err != nil || !bytes.Contains(old, []byte(`"epoch": 1`)) {
		t.Fatalf("archive %s %v", old, err)
	}
	if !bytes.Contains(w.creds().Marshal(), []byte(`"epoch": 2`)) {
		t.Fatal("epoch 2 not current")
	}
	// A third epoch cannot start while the archive of epoch 2 would overwrite nothing, but epoch 4 is refused.
	if code, out := w.run("pq-enroll", "-dir", w.r.Dir, "-name", "A", "-targets", w.pub("A-targets"), "-out", keys2,
		"-new-epoch", "4"); code != 2 || !strings.Contains(out, "the next is 3") {
		t.Fatal(code, out)
	}
	w.must("online-keygen", "-ssh", w.pub("online"), "-out", keys2)
	k2 := func(n string) string { return filepath.Join(keys2, n+".json") }
	w.must("root", "-dir", w.r.Dir, "-expires", "365d", "-root", k2("A-root"), "-root", k2("B-root"),
		"-root", k2("C-root"), "-targets", k2("A-targets"), "-online", k2("online"), "-release", k2("A-release"))
	root3 := filepath.Join(w.r.Dir, "3.root.json")
	for _, n := range []string{"A", "B"} {
		w.cur = w.fido[n]
		w.must("sign", "-dir", w.r.Dir, "-key", n+"-root", "-pq", root3)
	}
	b, _ := os.ReadFile(root3)
	if _, sigs, err := tuf.ParseUnverified(b, tuf.RoleRoot); err != nil || len(sigs) != 4 {
		t.Fatal("root 3 needs an entry of the old and the new key of A and B", len(sigs), err)
	}
	r3, _, _ := tuf.ParseUnverified(b, tuf.RoleRoot)
	for _, n := range []string{"A-root", "A-targets", "A-release", "online"} {
		if _, ok := r3.Keys[w.hybridKey(n).ID()]; ok {
			t.Fatalf("key %s of epoch 1 in root 3", n)
		}
	}

	// The newest release: SHA256SUMS.sigs of the new release key, the targets again, signed by the new targets key.
	w.cur = w.fido["A"]
	w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq")
	w.must("release", "-dir", w.r.Dir, "-tag", "v1.0.0", "-assets", assets, "-expires", "90d")
	w.must("sign", "-dir", w.r.Dir, "-key", "A-targets", "-pq", filepath.Join(w.r.Dir, "4.targets.json"))
	w.r.Now = w.r.Now.Add(time.Hour)
	w.must("publish", "-dir", w.r.Dir, "-out", w.r.Site, "-key", "online",
		"-slh-key", filepath.Join(keys2, tufrepo.OnlineSLHKeyFile))
	root1, _ := os.ReadFile(filepath.Join(w.r.Dir, "1.root.json"))
	repo, err := tufrepo.Verify(context.Background(), w.r.Site, root1, w.r.Now)
	if err != nil {
		t.Fatal(err)
	}
	if repo.Versions()[0] != 3 {
		t.Fatal(repo.Versions())
	}
	// PQ-5: the renewal root (4 hybrid entries, as at the switch) stays below half the limit, so a root signed by all
	// three YubiKeys in both epochs (6 entries) fits as well; the timestamp only ever has the online key's entry.
	if n := len(mustRead(t, filepath.Join(w.r.Dir, "3.root.json"))); n > tuf.MaxRootSize/2 {
		t.Errorf("root: %d bytes", n)
	}
	if n := len(mustRead(t, filepath.Join(w.r.Site, "timestamp.json"))); n > tuf.MaxTimestampSize*3/4 {
		t.Errorf("timestamp: %d bytes", n)
	}
	rel, ok := repo.Latest("symbolon_linux_amd64")
	if !ok {
		t.Fatal("no release")
	}
	sums, _ := os.ReadFile(filepath.Join(assets, tuf.SumsName))
	sigs, _ := os.ReadFile(filepath.Join(assets, tuf.SigsName))
	if err := repo.VerifyRelease(rel, sums, sigs); err != nil {
		t.Fatal(err)
	}
	// The archive of epoch 1: malformed or of another epoch it stops signing with -pq; without it the keys of
	// epoch 2 still sign.
	archive := filepath.Join(w.r.Dir, tufpq.ArchiveFile(1))
	good := mustRead(t, archive)
	t4 := filepath.Join(w.r.Dir, "4.targets.json")
	for content, want := range map[string]string{"{": "malformed", string(w.creds().Marshal()): "has epoch 2"} {
		write(t, archive, []byte(content))
		if code, out := w.run("sign", "-dir", w.r.Dir, "-key", "A-targets", "-pq", t4); code != 1 || !strings.Contains(out, want) {
			t.Fatal(code, out)
		}
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	w.must("sign", "-dir", w.r.Dir, "-key", "A-targets", "-pq", t4)
	write(t, archive, good)
	// Epoch 3 cannot start while an archive of epoch 2 exists.
	write(t, filepath.Join(w.r.Dir, tufpq.ArchiveFile(2)), good)
	if code, out := w.run("pq-enroll", "-dir", w.r.Dir, "-name", "A", "-targets", w.pub("A-targets"), "-out", keys2,
		"-new-epoch", "3"); code != 2 || !strings.Contains(out, "exists") {
		t.Fatal(code, out)
	}
	// SHA256SUMS.sigs keeps only the signature of the release key of root 3.
	if n := bytes.Count(sigs, []byte(`"keyid"`)); n != 1 {
		t.Fatalf("%d entries in %s", n, tuf.SigsName)
	}
	// Signing targets under root 3 uses the key of epoch 2: the YubiKey's SSH half is the same, the archived
	// credential of epoch 1 is not chosen.
	w.must("renew", "-dir", w.r.Dir, "-expires", "90d")
	t5 := filepath.Join(w.r.Dir, "5.targets.json")
	w.must("sign", "-dir", w.r.Dir, "-key", "A-targets", "-pq", t5)
	b, _ = os.ReadFile(t5)
	new2, err := tufrepo.ParseKey(string(mustRead(t, k2("A-targets"))))
	if err != nil {
		t.Fatal(err)
	}
	if _, s5, _ := tuf.ParseUnverified(b, tuf.RoleTargets); len(s5) != 1 || s5[0].KeyID != new2.ID() {
		t.Fatal(s5)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
