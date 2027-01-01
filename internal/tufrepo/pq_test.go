package tufrepo_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/core/tufpq"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/tufrepo"
	"github.com/WayneNani/symbolon/internal/tuftest"
)

var bg = context.Background()

func newCreds(t *testing.T) *tufpq.Credentials {
	t.Helper()
	c, err := tufpq.NewCredentials(1, bytes.Repeat([]byte{7}, tufpq.NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func authsOf(t *testing.T, keys ...*ctaptest.Authenticator) []*ctap.Authenticator {
	t.Helper()
	var conns []ctap.Conn
	for _, k := range keys {
		conns = append(conns, k.Conn())
	}
	auths, err := ctap.OpenAll(bg, func() ([]ctap.Conn, error) { return conns, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctap.CloseAll(auths) })
	return auths
}

type pinPrompt struct{}

func (pinPrompt) PIN(int) ([]byte, error) { return []byte("1234"), nil }
func (pinPrompt) Touch()                  {}

var testPassword = tufpq.Password("abcdefghijklmnopqrstuvwxyz234567")

// TestEnrollRefuses: the checks of pq-enroll (spec/16 PQ-1a, PQ-1c) and the entry, before and after the key.
func TestEnrollRefuses(t *testing.T) {
	ssh := tuftest.NewKey().TUFKey().SSHBlob()
	spec := func(name string, pw tufpq.Password) tufrepo.EnrollSpec {
		return tufrepo.EnrollSpec{Name: name, SSH: map[string][]byte{tuf.RoleRoot: ssh}, Password: pw, NewPassword: true}
	}
	good := ctaptest.New(ctaptest.Config{PIN: "1234"})
	for name, tc := range map[string]struct {
		keys []*ctaptest.Authenticator
		spec tufrepo.EnrollSpec
		want error
	}{
		"root without password": {[]*ctaptest.Authenticator{good}, spec("A", nil), tufpq.ErrPasswordLength},
		"invalid name":          {[]*ctaptest.Authenticator{good}, spec("A B", testPassword), tufpq.ErrCredentials},
		"invalid SSH key": {[]*ctaptest.Authenticator{good},
			tufrepo.EnrollSpec{Name: "A", SSH: map[string][]byte{tuf.RoleTargets: []byte("x")}}, tufpq.ErrCredentials},
		"two keys connected": {[]*ctaptest.Authenticator{good, ctaptest.New(ctaptest.Config{PIN: "1234"})},
			spec("A", testPassword), ctap.ErrNoDevice},
		"no credProtect": {[]*ctaptest.Authenticator{ctaptest.New(ctaptest.Config{PIN: "1234", NoCredProtect: true})},
			spec("A", testPassword), ctap.ErrCredProtect},
		"same output without UV": {[]*ctaptest.Authenticator{ctaptest.New(ctaptest.Config{PIN: "1234",
			IgnoreCredProtect: true, SameOutputWithoutUV: true})}, spec("A", testPassword), ctap.ErrNoUVSeparation},
		"unstable output": {[]*ctaptest.Authenticator{ctaptest.New(ctaptest.Config{PIN: "1234", UnstableUV: true})},
			spec("A", testPassword), tufrepo.ErrUnstable},
		"touch refused": {[]*ctaptest.Authenticator{ctaptest.New(ctaptest.Config{PIN: "1234", Deny: true})},
			spec("A", testPassword), ctap.ErrDenied},
	} {
		creds := newCreds(t)
		if _, err := tufrepo.Enroll(bg, authsOf(t, tc.keys...), pinPrompt{}, creds, tc.spec); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if len(creds.Keys) != 0 {
			t.Errorf("%s: entry added", name)
		}
	}
	// A key that ignores credProtect but separates the outputs passes the measurement (KS-14c 2: a different
	// output), like a key that hides the credential.
	creds := newCreds(t)
	k := ctaptest.New(ctaptest.Config{PIN: "1234", IgnoreCredProtect: true})
	keys, err := tufrepo.Enroll(bg, authsOf(t, k), pinPrompt{}, creds, spec("A", testPassword))
	if err != nil || !keys[tuf.RoleRoot].IsHybrid() || len(creds.Keys) != 1 {
		t.Fatal(keys, err)
	}
}

// TestEnrollEvaluationFails: an error of the first or the second evaluation stops the enrolment.
func TestEnrollEvaluationFails(t *testing.T) {
	ssh := map[string][]byte{tuf.RoleRoot: tuftest.NewKey().TUFKey().SSHBlob(),
		tuf.RoleTargets: tuftest.NewKey().TUFKey().SSHBlob()}
	// Count the assertions and refuse the n-th (by tampering with its status): the pair of the first pass, the pair
	// of the second, and the single evaluation of a key with one role.
	one := map[string][]byte{tuf.RoleTargets: ssh[tuf.RoleTargets]}
	for _, tc := range []struct {
		n   int
		ssh map[string][]byte
	}{{1, ssh}, {3, ssh}, {1, one}} {
		n := tc.n
		k := ctaptest.New(ctaptest.Config{PIN: "1234"})
		seen := 0
		k.SetConfig(ctaptest.Config{PIN: "1234", Tamper: func(cmd byte, resp []byte) []byte {
			if cmd != 0x02 {
				return resp
			}
			seen++
			if seen == n {
				return []byte{0x27} // CTAP2_ERR_OPERATION_DENIED
			}
			return resp
		}})
		creds := newCreds(t)
		_, err := tufrepo.Enroll(bg, authsOf(t, k), pinPrompt{}, creds,
			tufrepo.EnrollSpec{Name: "A", SSH: tc.ssh, Password: testPassword, NewPassword: true})
		if !errors.Is(err, ctap.ErrDenied) {
			t.Errorf("assertion %d: %v", n, err)
		}
	}
}

// hybridWorld enrolls the keys of a pqWorld and writes the (unsigned) hybrid root 2.
func hybridWorld(t *testing.T) *pqWorld {
	t.Helper()
	w := newPQWorld(t)
	w.enroll()
	w.must("root", "-dir", w.r.Dir, "-expires", "365d", "-root", w.key("A-root"), "-root", w.key("B-root"),
		"-root", w.key("C-root"), "-targets", w.key("A-targets"), "-online", w.key("online"),
		"-release", w.key("A-release"))
	return w
}

func (w *pqWorld) creds() *tufpq.Credentials {
	w.t.Helper()
	b, err := os.ReadFile(filepath.Join(w.r.Dir, "pq-credentials.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	c, err := tufpq.ParseCredentials(b)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func (w *pqWorld) hybridKey(name string) tuf.Key {
	w.t.Helper()
	b, err := os.ReadFile(w.key(name))
	if err != nil {
		w.t.Fatal(err)
	}
	k, err := tufrepo.ParseKey(string(b))
	if err != nil {
		w.t.Fatal(err)
	}
	return k
}

// TestYubiKeySLHRefuses: the SLH-DSA half is made only by the YubiKey enrolled for the key and role, with the
// right root password, and only with one key connected.
func TestYubiKeySLHRefuses(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	opener := func(keys ...*ctaptest.Authenticator) ctap.Opener {
		return func() ([]ctap.Conn, error) {
			var conns []ctap.Conn
			for _, k := range keys {
				conns = append(conns, k.Conn())
			}
			return conns, nil
		}
	}
	y := func(role string, pw tufpq.Password, keys ...*ctaptest.Authenticator) tufrepo.YubiKeySLH {
		s := tufrepo.YubiKeySLH{Keys: opener(keys...), Prompt: pinPrompt{}, Creds: []*tufpq.Credentials{w.creds()},
			Role: role}
		if pw != nil {
			s.Password = func(e uint32) (tufpq.Password, error) {
				if e != 1 {
					t.Fatal("epoch", e)
				}
				return bytes.Clone(pw), nil // SignSLH wipes it
			}
		}
		return s
	}
	wrong := tufpq.Password(strings.Repeat("a", tufpq.PasswordLength))
	right, err := tufpq.ParsePassword([]byte(w.password))
	if err != nil {
		t.Fatal(err)
	}
	a, b := w.fido["A"], w.fido["B"]
	for name, tc := range map[string]struct {
		s    tufrepo.YubiKeySLH
		key  tuf.Key
		want error
	}{
		"key not enrolled":      {y(tuf.RoleRoot, right, a), w.r.Root[0].TUFKey(), tufrepo.ErrSLHKey},
		"other role":            {y(tuf.RoleRoot, right, a), w.hybridKey("A-targets"), tufrepo.ErrPQRole},
		"root without password": {y(tuf.RoleRoot, nil, a), w.hybridKey("A-root"), tufpq.ErrPasswordLength},
		"no key connected":      {y(tuf.RoleRoot, right), w.hybridKey("A-root"), ctap.ErrNoDevice},
		"two keys connected":    {y(tuf.RoleRoot, right, a, b), w.hybridKey("A-root"), ctap.ErrNoDevice},
		"another YubiKey":       {y(tuf.RoleRoot, right, b), w.hybridKey("A-root"), ctap.ErrNoCredential},
		"wrong root password":   {y(tuf.RoleRoot, wrong, a), w.hybridKey("A-root"), tufpq.ErrPasswordWrong},
	} {
		if _, err := tc.s.SignSLH(bg, tuf.NamespaceMetadata, []byte("m"), tc.key); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSLHKeyFile(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	dir := t.TempDir()
	online := w.hybridKey("online")
	for name, content := range map[string]string{
		"not hex":     "zz",
		"short":       strings.Repeat("00", 63),
		"another key": strings.Repeat("00", 64),
	} {
		p := filepath.Join(dir, name)
		write(t, p, []byte(content))
		if _, err := tufrepo.SLHKeyFile(p).SignSLH(bg, tuf.NamespaceMetadata, nil, online); !errors.Is(err, tufrepo.ErrSLHKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := tufrepo.SLHKeyFile(filepath.Join(dir, "missing")).SignSLH(bg, "", nil, online); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// online-keygen does not overwrite a key.
	code, out := w.run("online-keygen", "-ssh", w.pub("online"), "-out", w.keys)
	if code != 1 || !strings.Contains(out, "exists") {
		t.Fatal(code, out)
	}
	code, out = w.run("online-keygen", "-ssh", w.pub("missing"), "-out", w.keys)
	if code != 1 {
		t.Fatal(code, out)
	}
	write(t, filepath.Join(dir, "bad.pub"), []byte("ssh-ed25519 !"))
	if code, out = w.run("online-keygen", "-ssh", filepath.Join(dir, "bad.pub"), "-out", w.keys); code != 1 {
		t.Fatal(code, out)
	}
	if code, out = w.run("online-keygen", "-ssh", w.pub("online"), "-out", filepath.Join(dir, "none")); code != 1 {
		t.Fatal(code, out)
	}
}

// TestHybridSigningRules: a hybrid key needs its SLH half; the half must verify; SHA256SUMS.sigs needs a hybrid root.
func TestHybridSigningRules(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	root2 := filepath.Join(w.r.Dir, "2.root.json")
	file, _ := os.ReadFile(root2)
	allowed, err := tufrepo.Repo{Dir: w.r.Dir, Trusted: root1(w.r.Dir)}.AllowedKeys(root2, tuf.RoleRoot, file)
	if err != nil {
		t.Fatal(err)
	}
	ssh := w.ssh["A-root"]
	// Without an SLH signer.
	if _, err := tufrepo.Sign(bg, file, tuf.RoleRoot, ssh, allowed); !errors.Is(err, tufrepo.ErrSLHKey) {
		t.Fatal(err)
	}
	// An SLH half that does not verify, and an armored signature without an SLH half.
	s, _, _ := tuf.ParseUnverified(file, tuf.RoleRoot)
	armored := ssh.Armored(tuf.NamespaceMetadata, s.Canonical())
	if _, err := tufrepo.AddHybridSignature(file, tuf.RoleRoot, armored, make([]byte, crypto.SLHSignatureSize), allowed); !errors.Is(err, tuf.ErrSignature) {
		t.Fatal(err)
	}
	// Without an SLH half the SSHSIG counts for the classical key of root 1 only.
	if out, err := tufrepo.AddHybridSignature(file, tuf.RoleRoot, armored, nil, allowed); err != nil ||
		bytes.Count(out, []byte(`"keyid"`)) != 1 || bytes.Contains(out, []byte(`"slh"`)) {
		t.Fatal(err)
	}
	// A key of targets 1 that is no root key has no hybrid key: an SLH half is refused.
	targets := w.ssh["A-targets"].Armored(tuf.NamespaceMetadata, s.Canonical())
	if _, err := tufrepo.AddHybridSignature(file, tuf.RoleRoot, targets, nil, allowed); !errors.Is(err, tufrepo.ErrNotAllowed) {
		t.Fatal(err)
	}
	if _, err := tufrepo.AddHybridSignature(file, tuf.RoleTargets, armored, nil, allowed); err == nil {
		t.Fatal("wrong role")
	}
	// add-signature -slh: a file that is not hex, a missing file.
	write(t, filepath.Join(w.keys, "slh"), []byte("zz"))
	write(t, filepath.Join(w.keys, "sig"), armored)
	if code, out := w.run("add-signature", "-dir", w.r.Dir, "-slh", filepath.Join(w.keys, "slh"), root2,
		filepath.Join(w.keys, "sig")); code != 1 || !strings.Contains(out, "not hex") {
		t.Fatal(code, out)
	}
	if code, _ := w.run("add-signature", "-dir", w.r.Dir, "-slh", filepath.Join(w.keys, "none"), root2,
		filepath.Join(w.keys, "sig")); code != 1 {
		t.Fatal(code)
	}
	write(t, filepath.Join(w.keys, "slh"), []byte(strings.Repeat("00", crypto.SLHSignatureSize)))
	if code, out := w.run("add-signature", "-dir", w.r.Dir, "-slh", filepath.Join(w.keys, "slh"), root2,
		filepath.Join(w.keys, "sig")); code != 1 || !strings.Contains(out, "signature") {
		t.Fatal(code, out)
	}
	// -slh-key with a key that is not the SLH half of the signing key.
	if code, out := w.run("sign", "-dir", w.r.Dir, "-key", "A-root", "-slh-key",
		filepath.Join(w.keys, tufrepo.OnlineSLHKeyFile), root2); code != 1 || !strings.Contains(out, "not the one") {
		t.Fatal(code, out)
	}
	// The root password cannot be read.
	env := w.env()
	env.Secret = func(prompt string) ([]byte, error) {
		if strings.HasPrefix(prompt, "Root") {
			return nil, errors.New("no terminal")
		}
		return w.env().Secret(prompt)
	}
	w.out.Reset()
	if code := tufrepo.Run(bg, []string{"sign", "-dir", w.r.Dir, "-key", "A-root", "-pq", root2}, env); code != 1 ||
		!strings.Contains(w.out.String(), "no terminal") {
		t.Fatal(code, w.out.String())
	}
	// -pq and -slh-key exclude each other; -pq needs pq-credentials.json.
	if code, _ := w.run("sign", "-dir", w.r.Dir, "-key", "A-root", "-pq", "-slh-key", "x", root2); code != 2 {
		t.Fatal(code)
	}
	creds := filepath.Join(w.r.Dir, "pq-credentials.json")
	if err := os.Rename(creds, creds+".x"); err != nil {
		t.Fatal(err)
	}
	if code, out := w.run("sign", "-dir", w.r.Dir, "-key", "A-root", "-pq", root2); code != 1 || !strings.Contains(out, "pq-credentials") {
		t.Fatal(code, out)
	}
	if err := os.Rename(creds+".x", creds); err != nil {
		t.Fatal(err)
	}
	password := w.password
	w.password = "1"
	if code, out := w.run("sign", "-dir", w.r.Dir, "-key", "A-root", "-pq", root2); code != 1 || !strings.Contains(out, "password") {
		t.Fatal(code, out)
	}

	// SHA256SUMS.sigs under a classical root, from a key that is no release key, over an existing malformed file.
	c := tuftest.New(t, t0)
	if _, err := tufrepo.SignRelease(bg, mustRoot(t, c.Dir), []byte("sums"), nil, c.Release); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	// An unsigned newest root is nothing to build on (UP-17).
	repo := tufrepo.Repo{Dir: w.r.Dir, Trusted: root1(w.r.Dir)}
	if _, err := repo.LatestRoot(); !errors.Is(err, tufrepo.ErrUntrusted) {
		t.Fatal(err)
	}
	w.password = password
	w.switchRootSigned()
	root, err := repo.LatestRoot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tufrepo.SignRelease(bg, root, []byte("sums"), nil, w.ssh["A-targets"]); !errors.Is(err, tufrepo.ErrNotAllowed) {
		t.Fatal(err)
	}
	if _, err := tufrepo.SignRelease(bg, root, []byte("sums"), []byte("{"), w.ssh["A-release"]); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	if _, err := tufrepo.SignRelease(bg, root, []byte("sums"), nil, failSigner{}); err == nil {
		t.Fatal("signer error")
	}
	if _, err := tufrepo.SignRelease(bg, root, []byte("sums"), nil, w.ssh["A-release"]); !errors.Is(err, tufrepo.ErrSLHKey) {
		t.Fatal(err)
	}
	bad := tufrepo.Hybrid{SSH: w.ssh["A-release"], SLH: fixedSLH(make([]byte, crypto.SLHSignatureSize))}
	if _, err := tufrepo.SignRelease(bg, root, []byte("sums"), nil, bad); !errors.Is(err, tuf.ErrSignature) {
		t.Fatal(err)
	}
	// sign-release: a classical root, a malformed existing file, missing SHA256SUMS.
	dir := t.TempDir()
	write(t, filepath.Join(dir, tuf.SumsName), []byte("sums"))
	if code, _ := w.run("sign-release", "-dir", c.Dir, "-assets", dir, "-key", "A-release"); code != 1 {
		t.Fatal(code)
	}
	write(t, filepath.Join(dir, tuf.SigsName), []byte("{"))
	if code, _ := w.run("sign-release", "-dir", w.r.Dir, "-assets", dir, "-key", "A-release"); code != 1 {
		t.Fatal(code)
	}
	if code, _ := w.run("sign-release", "-dir", w.r.Dir, "-assets", t.TempDir(), "-key", "A-release"); code != 1 {
		t.Fatal(code)
	}
	if code, _ := w.run("sign-release", "-dir", t.TempDir(), "-assets", dir, "-key", "A-release"); code != 1 {
		t.Fatal(code)
	}
	if code, _ := w.run("sign-release", "-dir", w.r.Dir, "-assets", dir, "-key", "A-release", "-pq", "-slh-key", "x"); code != 2 {
		t.Fatal(code)
	}
}

// fixedSLH returns the same bytes as every SLH-DSA half.
type fixedSLH []byte

func (f fixedSLH) SignSLH(context.Context, string, []byte, tuf.Key) ([]byte, error) { return f, nil }

func mustRoot(t *testing.T, dir string) *tuf.Signed {
	t.Helper()
	root, err := tufrepo.Repo{Dir: dir, Trusted: root1(dir)}.LatestRoot()
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// TestHybridTargetsAndRelease: under a hybrid root targets need sha3-256 (PQ-7) and a release needs
// SHA256SUMS.sigs (PQ-4).
func TestHybridTargetsAndRelease(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	w.switchRootSigned()
	old := tufrepo.FileInfo([]byte("x"))
	delete(old.Hashes, tuf.HashSHA3)
	if _, err := (tufrepo.Repo{Dir: w.r.Dir, Trusted: root1(w.r.Dir)}).WriteTargets(t0,
		map[string]tuf.TargetFile{"v0.9.0/a": old}); !errors.Is(err, tufrepo.ErrSHA3) ||
		!strings.HasSuffix(err.Error(), " for v0.9.0/a") {
		t.Fatal(err)
	}
	// A release without SHA256SUMS.sigs is refused; one without SHA256SUMS.sig is listed without it.
	assets := w.assets("1.0.0")
	if code, out := w.run("release", "-dir", w.r.Dir, "-tag", "v1.0.0", "-assets", assets, "-expires", "90d"); code != 1 ||
		!strings.Contains(out, tuf.SigsName) {
		t.Fatal(code, out)
	}
	// SHA256SUMS.sig, listed for operators, must be made by the SSH half of a release key.
	sigFile := filepath.Join(assets, tuf.SigName)
	sums0 := mustRead(t, filepath.Join(assets, tuf.SumsName))
	w.cur = w.fido["A"]
	w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq")
	for name, b := range map[string][]byte{
		"not armored":     []byte("x"),
		"another SSH key": w.ssh["A-targets"].Armored(tuf.NamespaceRelease, sums0),
		"another payload": w.ssh["A-release"].Armored(tuf.NamespaceRelease, []byte("x")),
	} {
		write(t, sigFile, b)
		if code, out := w.run("release", "-dir", w.r.Dir, "-tag", "v1.0.0", "-assets", assets, "-expires", "90d"); code != 1 ||
			!strings.Contains(out, "SSH half of a release key") {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if err := os.Remove(filepath.Join(assets, tuf.SigsName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sigFile); err != nil {
		t.Fatal(err)
	}
	w.cur = w.fido["A"]
	w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq")
	// Signing again replaces the entry of the same key.
	if out := w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq"); !strings.Contains(out, "1 signature(s)") {
		t.Fatal(out)
	}
	root, err := tufrepo.Repo{Dir: w.r.Dir, Trusted: root1(w.r.Dir)}.LatestRoot()
	if err != nil {
		t.Fatal(err)
	}
	got, err := tufrepo.ReleaseTargets("v1.0.0", assets, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["v1.0.0/"+tuf.SigName]; ok {
		t.Fatal("missing SHA256SUMS.sig listed")
	}
	for p, f := range got {
		if f.Hashes[tuf.HashSHA3] == "" {
			t.Fatalf("%s without sha3-256", p)
		}
	}
	// verify -release-signers compares the ssh halves of the hybrid release keys with allowed_signers.
	signers := filepath.Join(w.keys, "allowed_signers")
	write(t, signers, []byte("r namespaces=\"symbolon-release\" "+w.ssh["A-release"].AuthorizedKey()+"\n"))
	if err := tufrepo.SameReleaseKeys(w.r.Dir, 2, signers); err != nil {
		t.Fatal(err)
	}
	write(t, signers, []byte("r "+w.ssh["A-targets"].AuthorizedKey()+"\n"))
	if err := tufrepo.SameReleaseKeys(w.r.Dir, 2, signers); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
}

func TestParseKey(t *testing.T) {
	h := tuftest.NewKey()
	k, err := tufrepo.ParseKey(h.AuthorizedKey())
	if err != nil || k.ID() != h.TUFKey().ID() {
		t.Fatal(k, err)
	}
	hybrid, err := tuf.HybridKey(h.TUFKey().SSHBlob(), make([]byte, crypto.SLHPublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	k, err = tufrepo.ParseKey(string(tufrepo.KeyJSON(hybrid)))
	if err != nil || k.ID() != hybrid.ID() {
		t.Fatal(k, err)
	}
	text := string(tufrepo.KeyJSON(hybrid))
	for name, s := range map[string]string{
		"unknown field": strings.Replace(text, "{", `{"x":1,`, 1),
		"trailing":      strings.TrimSpace(text) + "{}",
		"not JSON":      "{",
		"broken key":    strings.Replace(text, hex.EncodeToString(make([]byte, 4)), "ZZ", 1),
	} {
		if _, err := tufrepo.ParseKey(s); !errors.Is(err, tuf.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestPQEnrollCommand: the command line of pq-enroll and its password rules (PQ-1c).
func TestPQEnrollCommand(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := newPQWorld(t)
	w.cur = w.fido["A"]
	enroll := func(args ...string) (int, string) {
		return w.run(append([]string{"pq-enroll", "-dir", w.r.Dir, "-name", "A", "-out", w.keys}, args...)...)
	}
	if code, out := enroll(); code != 2 || !strings.Contains(out, "at least one role") {
		t.Fatal(code, out)
	}
	if code, _ := enroll("-root", w.pub("none")); code != 1 {
		t.Fatal(code)
	}
	write(t, filepath.Join(w.keys, "bad.pub"), []byte("ssh-ed25519 !"))
	if code, _ := enroll("-root", filepath.Join(w.keys, "bad.pub")); code != 1 {
		t.Fatal(code)
	}
	// No credentials file and no new epoch.
	if code, _ := enroll("-targets", w.pub("A-targets")); code != 1 {
		t.Fatal(code)
	}
	if code, _ := enroll("-targets", w.pub("A-targets"), "-new-epoch", "4294967296"); code != 2 {
		t.Fatal(code)
	}
	if code, out := enroll("-targets", w.pub("A-targets"), "-new-epoch", "2"); code != 2 || !strings.Contains(out, "first epoch is 1") {
		t.Fatal(code, out)
	}
	// A typed-back copy that differs, a password with a foreign character.
	n := 0
	env := w.env()
	env.Secret = func(prompt string) ([]byte, error) {
		n++
		if strings.HasPrefix(prompt, "Type the password from the second") {
			return []byte(strings.Repeat("b", tufpq.PasswordLength)), nil
		}
		return w.env().Secret(prompt)
	}
	w.out.Reset()
	if code := tufrepo.Run(bg, []string{"pq-enroll", "-dir", w.r.Dir, "-name", "A", "-out", w.keys, "-root",
		w.pub("A-root"), "-new-epoch", "1", "-new-password"}, env); code != 1 || !strings.Contains(w.out.String(), "differs") {
		t.Fatal(code, w.out.String())
	}
	w.password = strings.Repeat("1", tufpq.PasswordLength)
	if code, out := enroll("-root", w.pub("A-root"), "-new-epoch", "1", "-new-password"); code != 1 || !strings.Contains(out, "2-7") {
		t.Fatal(code, out)
	}
	// The root password of an epoch is generated by its first root key (PQ-1c), not chosen.
	if code, out := enroll("-root", w.pub("A-root"), "-new-epoch", "1"); code != 2 || !strings.Contains(out, "-new-password") {
		t.Fatal(code, out)
	}
	if code, out := enroll("-targets", w.pub("A-targets"), "-new-epoch", "1", "-new-password"); code != 2 ||
		!strings.Contains(out, "needs a root key") {
		t.Fatal(code, out)
	}
	w.password = ""
	w.must("pq-enroll", "-dir", w.r.Dir, "-name", "A", "-out", w.keys, "-root", w.pub("A-root"), "-new-epoch", "1",
		"-new-password")
	w.password = groups.FindStringSubmatch(w.out.String())[1]
	// Later root keys type the password once; a wrong one is refused before the key is touched.
	w.cur = w.fido["B"]
	if code, out := w.run("pq-enroll", "-dir", w.r.Dir, "-name", "B", "-out", w.keys, "-root", w.pub("B-root"),
		"-new-password"); code != 2 || !strings.Contains(out, "already") {
		t.Fatal(code, out)
	}
	right := w.password
	w.password = string(testPassword)
	if code, out := w.run("pq-enroll", "-dir", w.r.Dir, "-name", "B", "-out", w.keys, "-root", w.pub("B-root")); code != 1 ||
		!strings.Contains(out, "wrong root password") {
		t.Fatal(code, out)
	}
	w.password = right
	w.must("pq-enroll", "-dir", w.r.Dir, "-name", "B", "-out", w.keys, "-root", w.pub("B-root"))
	w.cur = w.fido["A"]
	// A key that cannot confirm credProtect 3.
	w.fido["X"] = ctaptest.New(ctaptest.Config{PIN: "1234", NoCredProtect: true})
	w.cur = w.fido["X"]
	if code, out := enroll("-targets", w.pub("A-targets")); code != 1 || !strings.Contains(out, "credential protection") {
		t.Fatal(code, out)
	}
	w.cur = w.fido["A"]
	// The epoch exists already; no key connected.
	if code, out := enroll("-targets", w.pub("A-targets"), "-new-epoch", "1"); code != 2 || !strings.Contains(out, "epoch 1") {
		t.Fatal(code, out)
	}
	w.cur = nil
	env = w.env()
	env.Keys = func() ([]ctap.Conn, error) { return nil, ctap.ErrNoDevice }
	w.out.Reset()
	if code := tufrepo.Run(bg, []string{"pq-enroll", "-dir", w.r.Dir, "-name", "B", "-out", w.keys, "-targets",
		w.pub("A-targets")}, env); code != 1 {
		t.Fatal(code)
	}
	// An unwritable output directory.
	w.cur = w.fido["B"]
	if code, _ := w.run("pq-enroll", "-dir", w.r.Dir, "-name", "B", "-out", filepath.Join(w.keys, "none"), "-targets",
		w.pub("A-targets")); code != 1 {
		t.Fatal(code)
	}
	if n == 0 {
		t.Fatal("no prompt")
	}
	// A new epoch starts a new file; a malformed file is not replaced.
	w.cur = w.fido["C"]
	w.must("pq-enroll", "-dir", w.r.Dir, "-name", "C", "-out", w.keys, "-targets", w.pub("A-targets"), "-new-epoch", "2")
	b, _ := os.ReadFile(filepath.Join(w.r.Dir, "pq-credentials.json"))
	if !bytes.Contains(b, []byte(`"epoch": 2`)) || bytes.Contains(b, []byte(`"name": "A"`)) {
		t.Fatalf("%s", b)
	}
	write(t, filepath.Join(w.r.Dir, "pq-credentials.json"), []byte("{"))
	if code, out := enroll("-targets", w.pub("A-targets"), "-new-epoch", "3"); code != 1 || !strings.Contains(out, "malformed") {
		t.Fatal(code, out)
	}
	// Usage errors.
	for _, cmd := range []string{"pq-enroll", "sign-release", "online-keygen"} {
		if code, _ := w.run(cmd); code != 2 {
			t.Errorf("%s: %d", cmd, code)
		}
	}
}

// TestRootCommandRelease: -release-signers and -release exclude each other; a release threshold of 2 needs
// hybrid keys.
func TestRootCommandRelease(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	w.switchRootSigned()
	base := []string{"root", "-dir", w.r.Dir, "-expires", "365d", "-root", w.key("A-root"), "-root", w.key("B-root"),
		"-root", w.key("C-root"), "-targets", w.key("A-targets"), "-online", w.key("online")}
	if code, _ := w.run(base...); code != 2 {
		t.Fatal(code)
	}
	if code, _ := w.run(append(base, "-release", w.key("A-release"), "-release-signers", "x")...); code != 2 {
		t.Fatal(code)
	}
	if code, _ := w.run(append(base, "-release", w.key("none"))...); code != 1 {
		t.Fatal(code)
	}
	if code, _ := w.run(append(base, "-release", w.key("A-release"), "-release-signers", "x")...); code != 2 {
		t.Fatal(code)
	}
	// A second release key on YubiKey D (a second machine, OI-163).
	w.ssh["D-release"] = tuftest.NewKey()
	w.ssh["D-release"].WriteKey(t, w.keys, "D-release")
	w.fido["D"] = ctaptest.New(ctaptest.Config{PIN: "1234"})
	w.cur = w.fido["D"]
	w.must("pq-enroll", "-dir", w.r.Dir, "-name", "D", "-release", w.pub("D-release"), "-out", w.keys)
	out := w.must(append(base, "-release", w.key("A-release"), "-release", w.key("D-release"), "-release-threshold", "2")...)
	if !strings.Contains(out, "3.root.json") {
		t.Fatal(out)
	}
	w.signRoot(filepath.Join(w.r.Dir, "3.root.json"))
	// One signature does not meet the release threshold 2 of root 3, two do.
	assets := t.TempDir()
	write(t, filepath.Join(assets, tuf.SumsName), []byte("sums"))
	signRelease := func(n string) string {
		w.cur = w.fido[n]
		return w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", n+"-release", "-pq")
	}
	if out := signRelease("A"); !strings.Contains(out, "1 signature(s), below the threshold") {
		t.Fatal(out)
	}
	if out := signRelease("D"); !strings.Contains(out, "2 signature(s), threshold met") {
		t.Fatal(out)
	}
	// An entry that does not verify is dropped when the file is signed again.
	sigs := filepath.Join(assets, tuf.SigsName)
	var f tuf.ReleaseSignatures
	if err := json.Unmarshal(mustRead(t, sigs), &f); err != nil {
		t.Fatal(err)
	}
	f.Signatures[1].SLH = strings.Repeat("00", crypto.SLHSignatureSize)
	b, _ := json.Marshal(f)
	write(t, sigs, b)
	if out := signRelease("A"); !strings.Contains(out, "1 signature(s), below the threshold") {
		t.Fatal(out)
	}
	// More than 16 release keys are refused (SHA256SUMS.sigs has one entry per key).
	many := w.r.Spec()
	for range tuf.MaxReleaseSignatures {
		many.Release = append(many.Release, tuftest.NewKey().AuthorizedKey())
	}
	if _, err := tufrepo.Root(many); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	c := tuftest.New(t, t0)
	spec := c.Spec()
	spec.Release = append(spec.Release, c.Targets[0].AuthorizedKey())
	spec.ReleaseThreshold = 2
	if _, err := tufrepo.Root(spec); err == nil {
		t.Fatal("classical release threshold 2")
	}
}

func TestHybridRootOfNoKeys(t *testing.T) {
	if tufrepo.HybridRoot(&tuf.Signed{}) {
		t.Fatal("a root without keys is hybrid")
	}
}

// TestTerminalSecret: without a terminal the secret is a line of stdin.
func TestTerminalSecret(t *testing.T) {
	old := os.Stdin
	defer func() { os.Stdin = old }()
	for in, want := range map[string]string{"abc\nrest": "abc", "xyz": "xyz", "": ""} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.WriteString(in)
		_ = w.Close()
		os.Stdin = r
		var prompt bytes.Buffer
		got, err := tufrepo.TerminalSecret(&prompt, "Q: ")
		_ = r.Close()
		if want == "" {
			if !errors.Is(err, io.EOF) {
				t.Fatal("empty input", err)
			}
			continue
		}
		if err != nil || string(got) != want || prompt.String() != "Q: " {
			t.Fatalf("%q: %q %v %q", in, got, err, prompt.String())
		}
	}
	// A read error other than the end of the input (a closed stdin).
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	_ = r.Close()
	os.Stdin = r
	if _, err := tufrepo.TerminalSecret(io.Discard, ""); err == nil || errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

// TestSLHSignOffline: the air-gapped way (payload, ssh-keygen -Y sign and slh-sign elsewhere, add-signature -slh)
// gives the same entries as sign -pq: one SSHSIG for the classical key of root 1 and the hybrid key of root 2.
func TestSLHSignOffline(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	root2 := filepath.Join(w.r.Dir, "2.root.json")
	payload := filepath.Join(w.keys, "payload")
	write(t, payload, []byte(w.must("payload", root2)))
	write(t, filepath.Join(w.keys, "sig"), w.ssh["C-root"].Armored(tuf.NamespaceMetadata, mustRead(t, payload)))
	w.cur = w.fido["C"]
	out := w.must("slh-sign", "-dir", w.r.Dir, "-role", "root", "-key", w.key("C-root"), "-pq", payload)
	f := strings.Fields(out) // stdout and stderr (prompts) share the buffer; the hex is the last line
	write(t, filepath.Join(w.keys, "slh"), []byte(f[len(f)-1]+"\n"))
	w.must("add-signature", "-dir", w.r.Dir, "-slh", filepath.Join(w.keys, "slh"), root2, filepath.Join(w.keys, "sig"))
	b := mustRead(t, root2)
	if _, sigs, err := tuf.ParseUnverified(b, tuf.RoleRoot); err != nil || len(sigs) != 2 {
		t.Fatal(len(sigs), err)
	}
	classical := filepath.Join(w.keys, "classical.json")
	write(t, classical, tufrepo.KeyJSON(w.r.Root[0].TUFKey()))
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"role":           {[]string{"-role", "snapshot", "-key", w.key("C-root"), "-pq", payload}, 2},
		"no SLH source":  {[]string{"-role", "root", "-key", w.key("C-root"), payload}, 2},
		"classical key":  {[]string{"-role", "root", "-key", classical, "-pq", payload}, 1},
		"missing key":    {[]string{"-role", "root", "-key", w.key("none"), "-pq", payload}, 1},
		"broken key":     {[]string{"-role", "root", "-key", payload, "-pq", payload}, 1},
		"no payload":     {[]string{"-role", "root", "-key", w.key("C-root"), "-pq", w.key("none")}, 1},
		"both sources":   {[]string{"-role", "root", "-key", w.key("C-root"), "-pq", "-slh-key", "x", payload}, 2},
		"other YubiKey":  {[]string{"-role", "targets", "-key", w.key("A-targets"), "-pq", payload}, 1},
		"wrong role key": {[]string{"-role", "targets", "-key", w.key("C-root"), "-pq", payload}, 1},
	} {
		if code, out := w.run(append([]string{"slh-sign", "-dir", w.r.Dir}, tc.args...)...); code != tc.code {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	// The online key file is not the SLH key of a targets key.
	if code, out := w.run("slh-sign", "-dir", w.r.Dir, "-role", "targets", "-key", w.key("A-targets"), "-slh-key",
		filepath.Join(w.keys, tufrepo.OnlineSLHKeyFile), payload); code != 1 || !strings.Contains(out, "not the one") {
		t.Fatal(code, out)
	}
}

// TestVerifyRelease: the operators' check of downloaded files with a root from an independent source.
func TestVerifyRelease(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	w.switchRootSigned()
	assets := w.assets("1.0.0")
	w.cur = w.fido["A"]
	w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-key", "A-release", "-pq")
	root2 := filepath.Join(w.r.Dir, "2.root.json")
	out := w.must("verify-release", "-root", root2, "-assets", assets)
	if !strings.Contains(out, "SHA256SUMS.sigs: signed by the release role of root 2 (threshold 1 of 1)") ||
		!strings.Contains(out, "ssh SHA256:") || !strings.Contains(out, "ok  symbolon_linux_amd64") {
		t.Fatal(out)
	}
	// The classical root 1 checks SHA256SUMS.sig.
	root1 := filepath.Join(w.r.Dir, "1.root.json")
	if out := w.must("verify-release", "-root", root1, "-assets", assets); !strings.Contains(out, "SHA256SUMS.sig: signed") {
		t.Fatal(out)
	}
	// Only the files present are checked; none present, a changed file, a wrong signature file are refused.
	partial := t.TempDir()
	for _, n := range []string{tuf.SumsName, tuf.SigsName} {
		write(t, filepath.Join(partial, n), mustRead(t, filepath.Join(assets, n)))
	}
	if code, out := w.run("verify-release", "-root", root2, "-assets", partial); code != 1 || !strings.Contains(out, "none of the files") {
		t.Fatal(code, out)
	}
	write(t, filepath.Join(partial, "symbolon_linux_amd64"), []byte("other"))
	if code, out := w.run("verify-release", "-root", root2, "-assets", partial); code != 1 || !strings.Contains(out, "differs") {
		t.Fatal(code, out)
	}
	write(t, filepath.Join(partial, tuf.SigsName), []byte(`{"signatures":[]}`))
	if code, out := w.run("verify-release", "-root", root2, "-assets", partial); code != 1 || !strings.Contains(out, "does not meet") {
		t.Fatal(code, out)
	}
	write(t, filepath.Join(partial, tuf.SumsName), []byte("broken"))
	write(t, filepath.Join(partial, tuf.SigsName), mustRead(t, filepath.Join(assets, tuf.SigsName)))
	if code, _ := w.run("verify-release", "-root", root2, "-assets", partial); code != 1 {
		t.Fatal(code)
	}
	for name, args := range map[string][]string{
		"usage":          {},
		"no root":        {"-root", w.key("none"), "-assets", assets},
		"broken root":    {"-root", filepath.Join(assets, tuf.SumsName), "-assets", assets},
		"no SHA256SUMS":  {"-root", root2, "-assets", t.TempDir()},
		"no signatures":  {"-root", root1, "-assets", partial},
		"unreadable dir": {"-root", root2, "-assets", filepath.Join(assets, tuf.SumsName)},
	} {
		if code, _ := w.run(append([]string{"verify-release"}, args...)...); code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// switchRootSigned signs root 2 of hybridWorld with A and B (both halves).
func (w *pqWorld) switchRootSigned() {
	w.t.Helper()
	w.signRoot(filepath.Join(w.r.Dir, "2.root.json"))
}

func (w *pqWorld) signRoot(p string) {
	w.t.Helper()
	for _, n := range []string{"A", "B"} {
		w.cur = w.fido[n]
		w.must("sign", "-dir", w.r.Dir, "-key", n+"-root", "-pq", p)
	}
}

// TestSignReleaseWithSig: sign-release -sig takes the SSH half from SHA256SUMS.sig (symbolon-release: one touch
// less) and checks it like a new one.
func TestSignReleaseWithSig(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := hybridWorld(t)
	w.switchRootSigned()
	assets := w.assets("1.0.0")
	w.cur = w.fido["A"]
	sig := filepath.Join(assets, tuf.SigName)
	if out := w.must("sign-release", "-dir", w.r.Dir, "-assets", assets, "-sig", sig, "-pq"); !strings.Contains(out,
		"1 signature(s), threshold met") {
		t.Fatal(out)
	}
	for name, args := range map[string][]string{
		"neither":      {"-pq"},
		"both":         {"-key", "A-release", "-sig", sig, "-pq"},
		"missing file": {"-sig", filepath.Join(assets, "none"), "-pq"},
	} {
		if code, _ := w.run(append([]string{"sign-release", "-dir", w.r.Dir, "-assets", assets}, args...)...); code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// A signature by another key, or over other data, is refused.
	write(t, sig, w.ssh["A-targets"].Armored(tuf.NamespaceRelease, mustRead(t, filepath.Join(assets, tuf.SumsName))))
	if code, _ := w.run("sign-release", "-dir", w.r.Dir, "-assets", assets, "-sig", sig, "-pq"); code != 1 {
		t.Fatal(code)
	}
	write(t, sig, w.ssh["A-release"].Armored(tuf.NamespaceRelease, []byte("x")))
	if code, _ := w.run("sign-release", "-dir", w.r.Dir, "-assets", assets, "-sig", sig, "-pq"); code != 1 {
		t.Fatal(code)
	}
}
