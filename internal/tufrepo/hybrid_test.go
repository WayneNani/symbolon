package tufrepo_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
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
	pins     int
}

func newPQWorld(t *testing.T) *pqWorld {
	w := &pqWorld{t: t, r: tuftest.New(t, t0), keys: t.TempDir(), ssh: map[string]*tuftest.Key{},
		fido: map[string]*ctaptest.Authenticator{}}
	// A has a root, targets and release SSH key, B and C a root key (docs/release.md, one SSH credential per role).
	for _, n := range []string{"A-root", "A-targets", "A-release", "B-root", "C-root"} {
		w.ssh[n] = tuftest.NewKey()
		w.ssh[n].WriteKey(t, w.keys, n)
	}
	for _, n := range []string{"A", "B", "C"} {
		w.fido[n] = ctaptest.New(ctaptest.Config{PIN: "1234"})
	}
	w.ssh["online"] = w.r.Online
	w.r.Online.WriteKey(t, w.keys, "online")
	for i, k := range w.r.Root {
		w.ssh["root"+string(rune('0'+i))] = k
	}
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
			if w.password != "" {
				return []byte(w.password), nil
			}
			m := groups.FindStringSubmatch(w.out.String())
			if m == nil {
				w.t.Fatal("no password shown")
			}
			return []byte(m[1]), nil
		},
		Keys: func() ([]ctap.Conn, error) { return w.cur.Opener()() }}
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

// switchRoot writes the hybrid root 2 (spec/16 §10.5 step 2) and signs it with two classical and two hybrid keys.
func (w *pqWorld) switchRoot() string {
	w.t.Helper()
	w.must("root", "-dir", w.r.Dir, "-expires", "365d", "-root", w.key("A-root"), "-root", w.key("B-root"),
		"-root", w.key("C-root"), "-targets", w.key("A-targets"), "-online", w.key("online"),
		"-release", w.key("A-release"))
	root2 := filepath.Join(w.r.Dir, "2.root.json")
	w.must("sign", "-dir", w.r.Dir, "-key", "root0", root2)
	w.must("sign", "-dir", w.r.Dir, "-key", "root1", root2)
	for _, n := range []string{"A", "B"} {
		w.cur = w.fido[n]
		w.must("sign", "-dir", w.r.Dir, "-key", n+"-root", "-pq", root2)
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
