// Package update checks for and installs new releases of the client binaries (spec/16 §6): the TUF client of
// core/tuf over HTTPS mirrors (untrusted), the release signature on SHA256SUMS, a download that must match its
// target, and an atomic replacement of the running binary with a self-test before and after and a rollback.
// Nothing is installed without the caller's (the user's) consent; the CLI asks, the desktop app shows a dialog.
package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/update/trust"
)

// Defaults: the metadata on GitHub Pages (custom domain), the release files as GitHub release assets. Both are
// mirrors: nothing they serve is trusted without the checks of spec/16.
const (
	DefaultMetadataURL = "https://updates.symbolon.space/metadata/"
	DefaultTargetsURL  = "https://github.com/WayneNani/symbolon/releases/download/"
)

// Errors.
var (
	ErrNotConfigured = errors.New("update: this build has no trusted update root")
	ErrDevBuild      = errors.New("update: a development build is not updated; install a release")
	ErrFlatpak       = errors.New("update: this is a Flatpak installation; update it with 'flatpak update'")
	ErrPackaged      = errors.New("update: this binary belongs to a package manager; update it with the package manager")
	ErrNoUpdate      = errors.New("update: no newer release")
	ErrSelfTest      = errors.New("update: the new binary failed its self-test; the installed one is kept")
	ErrURL           = errors.New("update: mirror URLs must be https and end with /")
	ErrTooLarge      = errors.New("update: download larger than announced")
	ErrHTTP          = errors.New("update: unexpected HTTP status")
)

// Config configures an Updater.
type Config struct {
	// MetadataURL and TargetsURL are the mirrors (default DefaultMetadataURL, DefaultTargetsURL).
	MetadataURL, TargetsURL string
	// Root is the trusted root; nil means the shipped one.
	Root []byte
	// StateDir keeps the trusted metadata between runs (rollback protection, UP-7). Several processes may use it at the
	// same time (UP-19).
	StateDir string
	// Asset is the release asset of this program and platform, for example "symbolon_linux_amd64".
	Asset string
	// Program and Current are the name and the version of the running program; the self-test of a new binary
	// expects "<Program> <version>" from "<binary> --version".
	Program, Current string
	// HTTP is the client for both mirrors (default: 60 s timeout per request, https redirects only).
	HTTP *http.Client
	// Now is the clock (default time.Now), Getenv the environment (default os.Getenv).
	Now    func() time.Time
	Getenv func(string) string
	// SelfTest runs "<path> --version" and returns its output (default: exec with a 20 s timeout).
	SelfTest func(ctx context.Context, path string) (string, error)
	// Companions are programs of the same release installed with this one (the native-messaging host
	// symbolon-nm, spec/14): each that exists at its path is updated after the program, with the same checks.
	Companions []Companion
}

// Companion is another program of the release: its asset, its name (for the self-test) and where it is installed
// (a relative path is relative to the directory of the updated program).
type Companion struct {
	Asset, Program, Path string
}

// Updater checks and applies updates.
type Updater struct {
	cfg Config
}

// New returns an Updater; ErrNotConfigured if there is no trusted root.
func New(cfg Config) (*Updater, error) {
	cfg.MetadataURL = or(cfg.MetadataURL, DefaultMetadataURL)
	cfg.TargetsURL = or(cfg.TargetsURL, DefaultTargetsURL)
	for _, u := range []string{cfg.MetadataURL, cfg.TargetsURL} {
		if !mirrorURLOK(u) {
			return nil, ErrURL
		}
	}
	if cfg.Root == nil {
		cfg.Root = trust.Root
	}
	if len(bytes.TrimSpace(cfg.Root)) == 0 {
		return nil, ErrNotConfigured
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 60 * time.Second, CheckRedirect: httpsOnly}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	if cfg.SelfTest == nil {
		cfg.SelfTest = execVersion
	}
	return &Updater{cfg: cfg}, nil
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func mirrorURLOK(u string) bool {
	if !strings.HasPrefix(u, "https://") {
		return false
	}
	return strings.HasSuffix(u, "/")
}

// httpsOnly refuses redirects to anything but https and more than 10 of them.
func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return ErrURL
	}
	if len(via) >= 10 {
		return errors.New("update: too many redirects")
	}
	return nil
}

// Status is the result of a check.
type Status struct {
	// Current is the running version ("dev" for a source build), Latest the newest release of the asset (zero if
	// there is none).
	Current string
	Latest  tuf.Version
	// Available: a release newer than the running version exists (never for a development build).
	Available bool
	// Metadata: versions of root, timestamp, snapshot, targets in use, and when the metadata expires.
	Metadata [4]int64
	Expires  time.Time
	// TargetsExpires is the expiry of the targets in use. Stale: it is less than StaleTargets away, so the targets
	// are older than the owner's renewal interval allows (UP-15): a mirror that holds the online key may be
	// withholding newer targets. The front ends warn; the check itself succeeds.
	TargetsExpires time.Time
	Stale          bool

	release tuf.Release
	repo    *tuf.Repo
}

// Check refreshes the metadata and reports whether a newer release exists. It never installs anything. The outcome is
// recorded for Overdue: as failed from the start, so that a check that is cut off (the program ends while a mirror
// keeps the connection open) counts too.
func (u *Updater) Check(ctx context.Context) (*Status, error) {
	u.record(health.failed)
	repo, err := u.refresh(ctx)
	if err != nil {
		return nil, err
	}
	u.record(health.succeeded)
	st := &Status{Current: u.cfg.Current, Metadata: repo.Versions(), Expires: repo.Expires(),
		TargetsExpires: repo.TargetsExpires(), repo: repo}
	st.Stale = st.TargetsExpires.Before(u.cfg.Now().Add(StaleTargets))
	rel, ok := repo.Latest(u.cfg.Asset)
	if !ok {
		return st, nil
	}
	st.Latest, st.release = rel.Version, rel
	cur, err := tuf.ParseVersion(u.cfg.Current)
	if err != nil {
		return st, nil
	}
	// Never older or equal (UP-10): a mirror serving old metadata to a fresh installation cannot downgrade.
	st.Available = cur.Less(rel.Version)
	return st, nil
}

// refreshTries bounds how often a check starts again because another one changed the trusted metadata (UP-19). Checks
// that run at the same time write the same newest files, so each of the four can get in the way once.
const refreshTries = 5

// openStore opens the trusted metadata for one refresh (a seam for the tests of checks at the same time).
var openStore = func(dir string) tuf.Store { return openTrusted(dir) }

// refresh runs the client workflow of core/tuf on the state directory. If another check changed the trusted metadata
// meanwhile, it starts again from the new files (ErrBusy after refreshTries): what this one fetched may be older.
func (u *Updater) refresh(ctx context.Context) (*tuf.Repo, error) {
	for range refreshTries {
		c := &tuf.Client{Remote: httpRemote{u.cfg.MetadataURL, u.cfg.HTTP}, Store: openStore(u.cfg.StateDir),
			Root: u.cfg.Root, Now: u.cfg.Now}
		repo, err := c.Refresh(ctx)
		if !errors.Is(err, errChanged) {
			return repo, err
		}
	}
	return nil, ErrBusy
}

// Apply installs the release of a check over exe (the resolved path of the running binary): download and verify
// SHA256SUMS, its signature and the binary (UP-11, UP-12), self-test the new binary, replace exe atomically
// (keeping exe.previous) and self-test again, restoring the old binary if that fails (UP-13). A binary of a package
// manager is never replaced, also not by root (`sudo symbolon update apply` over a deb's /usr/bin/symbolon).
func (u *Updater) Apply(ctx context.Context, st *Status, exe string) error {
	if u.cfg.Getenv("FLATPAK_ID") != "" {
		return ErrFlatpak
	}
	if packageManaged(exe) {
		return ErrPackaged
	}
	if _, err := tuf.ParseVersion(u.cfg.Current); err != nil {
		return ErrDevBuild
	}
	if !st.Available {
		return ErrNoUpdate
	}
	rel := st.release
	sums, err := u.fetchTarget(ctx, rel.Sums)
	if err != nil {
		return err
	}
	sig, err := u.fetchTarget(ctx, rel.Sig)
	if err != nil {
		return err
	}
	if err := st.repo.VerifyRelease(rel, sums, sig); err != nil {
		return err
	}
	if err := u.replace(ctx, rel.Asset, exe, u.cfg.Program, rel.Version); err != nil {
		return err
	}
	done := map[string]bool{exe: true}
	for _, c := range u.cfg.Companions {
		if !filepath.IsAbs(c.Path) {
			c.Path = filepath.Join(filepath.Dir(exe), c.Path)
		}
		// Like the program: the file a symlink points to is replaced, never the link (UP-13).
		p, err := filepath.EvalSymlinks(c.Path)
		if err != nil {
			continue // not installed
		}
		c.Path = p
		if done[c.Path] {
			continue
		}
		done[c.Path] = true
		if err := u.companion(ctx, st, rel, sums, sig, c); err != nil {
			return fmt.Errorf("update: %s %s is installed, but %s was not updated: %w", u.cfg.Program, rel.Version, c.Path, err)
		}
	}
	return nil
}

// companion updates a companion program (c.Path resolved) that is part of the release, unless it belongs to a
// package manager or the user cannot replace it, or it is not older than the release (UP-13).
func (u *Updater) companion(ctx context.Context, st *Status, rel tuf.Release, sums, sig []byte, c Companion) error {
	if !replaceable(c.Path) {
		return nil
	}
	t, ok := st.repo.Target("v" + rel.Version.String() + "/" + c.Asset)
	if !ok {
		return nil
	}
	if !u.older(ctx, c, rel.Version) {
		return nil
	}
	crel := rel
	crel.Asset = t
	if err := st.repo.VerifyRelease(crel, sums, sig); err != nil {
		return err
	}
	return u.replace(ctx, t, c.Path, c.Program, rel.Version)
}

// StaleTargets is how close the expiry of the targets in use may come before a check reports them stale (UP-15):
// targets are signed for 90 days and renewed at least every 30, so targets that expire within 45 days are more than
// 45 days old.
const StaleTargets = 45 * 24 * time.Hour

// packageDirs hold programs of package managers (and Flatpak, Snap, Nix, Guix), which never update in place; /usr/local
// is the administrator's own.
var packageDirs = []string{"/usr/", "/nix/", "/gnu/", "/snap/", "/var/lib/flatpak/", "/app/"}

// packageManaged reports whether a resolved path belongs to a package manager.
func packageManaged(path string) bool {
	if strings.HasPrefix(path, "/usr/local/") {
		return false
	}
	for _, d := range packageDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// replaceable reports whether a resolved companion may be replaced: not a package manager's, and the user may create
// files in its directory (where the replacement is written and renamed over it).
func replaceable(path string) bool {
	if packageManaged(path) {
		return false
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".check-*")
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(f.Name())
	return true
}

// older reports whether the installed companion reports a release version older than v. One that is newer or
// equal, a development build, or one that does not answer "<program> <version>" is left as it is.
func (u *Updater) older(ctx context.Context, c Companion, v tuf.Version) bool {
	cur, err := u.installed(ctx, c.Path, c.Program)
	return err == nil && cur.Less(v)
}

// installed returns the release version that the program at path reports.
func (u *Updater) installed(ctx context.Context, path, program string) (tuf.Version, error) {
	out, err := u.cfg.SelfTest(ctx, path)
	if err != nil {
		return tuf.Version{}, err
	}
	ver, ok := strings.CutPrefix(strings.TrimSpace(out), program+" ")
	if !ok {
		return tuf.Version{}, ErrSelfTest
	}
	return tuf.ParseVersion(ver)
}

// replace downloads a target next to path and installs it there (UP-11, UP-13).
func (u *Updater) replace(ctx context.Context, t tuf.Target, path, program string, v tuf.Version) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".update-*")
	if err != nil {
		return fmt.Errorf("update: cannot write next to %s (install it where you can write, or use your package manager): %w", path, err)
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after a successful rename
	err = u.download(ctx, t, tmp)
	if err == nil {
		err = tmp.Sync() // before the rename: a crash must not leave an empty program (UP-13)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return u.install(ctx, path, tmp.Name(), program, v)
}

// fetchTarget downloads a small release file into memory and checks it against its target.
func (u *Updater) fetchTarget(ctx context.Context, t tuf.Target) ([]byte, error) {
	var b bytes.Buffer
	if err := u.download(ctx, t, &b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// download streams a target into w, at most its length plus one byte, and checks length, SHA-256 and SHA3-256.
func (u *Updater) download(ctx context.Context, t tuf.Target, w io.Writer) error {
	body, err := open(ctx, u.cfg.HTTP, u.cfg.TargetsURL+t.Path)
	if err != nil {
		return err
	}
	defer body.Close() //nolint:errcheck // read-only
	h2, h3 := sha256.New(), sha3.New256()
	n, err := io.Copy(io.MultiWriter(w, h2, h3), io.LimitReader(body, t.Length+1))
	if err != nil {
		return err
	}
	var sum2, sum3 [32]byte
	copy(sum2[:], h2.Sum(nil))
	copy(sum3[:], h3.Sum(nil))
	return t.Check(n, sum2, sum3)
}

// install replaces exe with the verified file tmp (UP-13), unless another update put this release or a newer one there
// since the check.
func (u *Updater) install(ctx context.Context, exe, tmp, program string, v tuf.Version) error {
	if cur, err := u.installed(ctx, exe, program); err == nil && !cur.Less(v) {
		return fmt.Errorf("%w: %s is %s already", ErrNoUpdate, exe, cur)
	}
	version := v.String()
	info, err := os.Stat(exe)
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, info.Mode().Perm()|0o100); err != nil {
		return err
	}
	if err := u.selfTest(ctx, tmp, program, version); err != nil {
		return err
	}
	prev := exe + ".previous"
	if err := removeIfExists(prev); err != nil {
		return err
	}
	if err := os.Link(exe, prev); err != nil {
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		return err
	}
	syncDir(filepath.Dir(exe))
	if err := u.selfTest(ctx, exe, program, version); err != nil {
		if rerr := os.Rename(prev, exe); rerr != nil {
			return fmt.Errorf("%w; restoring %s from %s failed: %w", err, exe, prev, rerr)
		}
		return err
	}
	return nil
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (u *Updater) selfTest(ctx context.Context, path, program, version string) error {
	out, err := u.cfg.SelfTest(ctx, path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSelfTest, err)
	}
	if strings.TrimSpace(out) != program+" "+version {
		return fmt.Errorf("%w: it reports %q", ErrSelfTest, strings.TrimSpace(out))
	}
	return nil
}

func execVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = []string{}
	out, err := cmd.Output()
	return string(out), err
}

// open GETs url and returns the body of a 200 response; 404 is tuf.ErrNotFound.
func open(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp.Body, nil
	}
	resp.Body.Close() //nolint:errcheck,gosec // discarded
	if resp.StatusCode == http.StatusNotFound {
		return nil, tuf.ErrNotFound
	}
	return nil, fmt.Errorf("%w %d for %s", ErrHTTP, resp.StatusCode, url)
}

// httpRemote is a metadata mirror.
type httpRemote struct {
	base   string
	client *http.Client
}

// Fetch implements tuf.Remote.
func (h httpRemote) Fetch(ctx context.Context, name string, limit int64) ([]byte, error) {
	body, err := open(ctx, h.client, h.base+name)
	if err != nil {
		return nil, err
	}
	defer body.Close() //nolint:errcheck // read-only
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

// writeFile writes data to path through a temporary file and a rename, both synced: a crash leaves the old or the new
// content, never an empty file (the state is the rollback protection, UP-7).
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) //nolint:errcheck // gone after the rename
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir makes a rename in dir durable, as far as the system supports it (Windows does not): without it a crash
// may bring the old file back, which is intact.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the directory of a file this package just wrote
		_ = d.Sync()
		_ = d.Close()
	}
}

// Due reports whether an automatic check is due: none recorded in stateDir, the last one at least every ago, or one
// recorded in the future (the clock was wrong then): it would otherwise stop the checks until that time.
func Due(stateDir string, now time.Time, every time.Duration) bool {
	b, err := os.ReadFile(filepath.Join(stateDir, "last-check")) //nolint:gosec // G304: the state directory of the installation
	if err != nil {
		return true
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return true
	}
	return t.After(now) || now.Sub(t) >= every
}

// MarkChecked records an automatic check at now.
func MarkChecked(stateDir string, now time.Time) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	return writeFile(filepath.Join(stateDir, "last-check"), []byte(now.UTC().Format(time.RFC3339)+"\n"))
}
