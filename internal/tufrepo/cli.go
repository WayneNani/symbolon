package tufrepo

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
)

// Env is what the command line touches besides its arguments (tests replace the signer, the clock, the terminal
// and the security keys).
type Env struct {
	Stdout, Stderr io.Writer
	Now            func() time.Time
	// Signer returns the signer of a key file (default: SSHKeygen).
	Signer func(keyFile string) Signer
	// Secret reads a line without echo after showing prompt (default: the terminal on stdin).
	Secret func(prompt string) ([]byte, error)
	// Keys opens the connected security keys (default: hidraw).
	Keys ctap.Opener
	// Trusted is the root built into the program (internal/update/trust.Root): the committed files must verify
	// from it before a command builds on them (UP-17).
	Trusted []byte
}

const usage = `usage: symbolon-tuf <command> [flags]

Offline (owner, docs/release.md):
  root      -dir D -expires DUR -root K.pub... -root-threshold N -targets K.pub... [-targets-threshold N]
            -online K.pub -release-signers release/allowed_signers      write the next root (unsigned)
  release   -dir D -tag vX.Y.Z -assets DIR -expires DUR                  next targets with a release (unsigned)
  renew     -dir D -expires DUR                                          next targets, same content (unsigned)
  sign      -dir D -key KEYFILE FILE                                     sign FILE with ssh-keygen -Y sign
  payload   FILE                                                         print the bytes to sign (air-gapped)
  add-signature -dir D [-slh SLHFILE] FILE SIGFILE                       add a signature made elsewhere
  slh-sign -dir D -role R -key K.json -pq|-slh-key F PAYLOAD             the SLH-DSA half of hybrid key K over a
            payload, in hex (for add-signature -slh, next to ssh-keygen -Y sign)
Hybrid signatures (spec/16 §10; -pq: the SLH-DSA half from the YubiKey, -slh-key: from a key file):
  pq-enroll -dir D -name A [-root R.pub] [-targets T.pub] [-release L.pub] -out DIR [-new-epoch N] [-new-password]
            register the derivation credential of one YubiKey (the SSH keys of its roles on the same YubiKey),
            write its hybrid keys to DIR (offline system)
  sign      ... [-pq | -slh-key FILE]                                    also sign the SLH-DSA half
  sign-release -dir D -assets DIR -key KEYFILE|-sig SHA256SUMS.sig [-pq | -slh-key FILE]
                                                                         add a signature to SHA256SUMS.sigs
  root      ... [-release K.json...] [-release-threshold N]              hybrid release keys
  online-keygen -ssh ONLINE.pub -out DIR                                 SLH-DSA half of the online key: the
                                                                         secret (for tuf-online) and the key
Online (CI):
  publish   -dir D -out SITE -key KEYFILE [-slh-key FILE] [-snapshot-expires DUR] [-timestamp-expires DUR]
  verify    -site SITE -root FILE [-release-signers release/allowed_signers]
                                                                         client check of a site (and that the
                                                                         newest root's release keys are these)
Operators:
  verify-release -root FILE -assets DIR                                  check downloaded release files against
                                                                         SHA256SUMS and its signatures, with a
                                                                         root from an independent source
DUR is a Go duration or a number of days with "d" (e.g. 365d).
`

// Run executes one command line and returns the exit code.
func Run(ctx context.Context, args []string, e Env) int {
	if e.Signer == nil {
		e.Signer = func(k string) Signer { return SSHKeygen{KeyFile: k} }
	}
	if e.Secret == nil {
		e.Secret = func(prompt string) ([]byte, error) { return terminalSecret(e.Stderr, prompt) }
	}
	if e.Keys == nil {
		e.Keys = hidraw.System
	}
	if len(args) == 0 {
		fmt.Fprint(e.Stderr, usage)
		return 2
	}
	cmds := map[string]func(context.Context, []string, Env) error{
		"root": cmdRoot, "release": cmdRelease, "renew": cmdRenew, "sign": cmdSign, "payload": cmdPayload,
		"add-signature": cmdAddSignature, "publish": cmdPublish, "verify": cmdVerify, "pq-enroll": cmdPQEnroll,
		"sign-release": cmdSignRelease, "online-keygen": cmdOnlineKeygen, "slh-sign": cmdSLHSign,
		"verify-release": cmdVerifyRelease,
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprint(e.Stderr, usage)
		return 2
	}
	err := cmd(ctx, args[1:], e)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if errors.Is(err, errUsage) {
		fmt.Fprintf(e.Stderr, "symbolon-tuf %s: %v\n", args[0], err)
		return 2
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "symbolon-tuf %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

var errUsage = errors.New("invalid usage")

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// duration parses a Go duration or "<n>d".
type duration struct{ d time.Duration }

func (d *duration) String() string { return d.d.String() }

func (d *duration) Set(v string) error {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		var days int
		if _, err := fmt.Sscanf(n, "%d", &days); err != nil {
			return err
		}
		d.d = time.Duration(days) * 24 * time.Hour
		return nil
	}
	x, err := time.ParseDuration(v)
	d.d = x
	return err
}

func newFlags(name string, e Env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	return fs
}

// parse parses flags and requires exactly n positional arguments, every named string flag to be set and an
// "expires" flag, if the command has one, to be positive.
func parse(fs *flag.FlagSet, args []string, n int, required ...string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	if f := fs.Lookup("expires"); f != nil {
		if f.Value.(*duration).d <= 0 {
			return fmt.Errorf("%w: -expires must be positive", errUsage)
		}
	}
	if fs.NArg() != n {
		return fmt.Errorf("%w: %d arguments expected", errUsage, n)
	}
	for _, name := range required {
		if fs.Lookup(name).Value.String() == "" {
			return fmt.Errorf("%w: -%s is required", errUsage, name)
		}
	}
	return nil
}

func readKeys(files []string) ([]string, error) {
	var out []string
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a key file named by the operator
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(string(b)))
	}
	return out, nil
}

func cmdRoot(_ context.Context, args []string, e Env) error {
	fs := newFlags("root", e)
	dir := fs.String("dir", "", "repository directory (release/tuf)")
	exp := &duration{}
	fs.Var(exp, "expires", "lifetime of the root")
	var rootKeys, targetKeys, online list
	fs.Var(&rootKeys, "root", "public key file of a root key (repeat)")
	fs.Var(&targetKeys, "targets", "public key file of a targets key (repeat)")
	fs.Var(&online, "online", "public key file of the online key (snapshot, timestamp)")
	rootThreshold := fs.Int("root-threshold", 2, "signatures needed for root")
	targetsThreshold := fs.Int("targets-threshold", 1, "signatures needed for targets")
	signers := fs.String("release-signers", "", "release/allowed_signers (keys of the role release)")
	var release list
	fs.Var(&release, "release", "hybrid key file of a release key (repeat; instead of -release-signers)")
	releaseThreshold := fs.Int("release-threshold", 1, "signatures needed for a release (above 1: hybrid keys only)")
	if err := parse(fs, args, 0, "dir"); err != nil {
		return err
	}
	if (*signers == "") == (len(release) == 0) {
		return fmt.Errorf("%w: give either -release-signers or -release", errUsage)
	}
	spec := RootSpec{Expires: e.Now().Add(exp.d), RootThreshold: *rootThreshold, TargetsThreshold: *targetsThreshold,
		ReleaseThreshold: *releaseThreshold}
	var err error
	if spec.Root, err = readKeys(rootKeys); err != nil {
		return err
	}
	if spec.Targets, err = readKeys(targetKeys); err != nil {
		return err
	}
	if spec.Online, err = readKeys(online); err != nil {
		return err
	}
	if spec.Release, err = readKeys(release); err != nil {
		return err
	}
	if *signers != "" {
		b, err := os.ReadFile(*signers)
		if err != nil {
			return err
		}
		spec.Release = AllowedSigners(b)
	}
	p, err := Repo{Dir: *dir, Trusted: e.Trusted}.WriteRoot(spec)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "%s written; sign it with %d root keys (of this and the previous root)\n", p, *rootThreshold)
	return nil
}

// sha3Usage explains -sha3: clients before v0.1.2 refuse metadata with a second hash.
const sha3Usage = "also write SHA3-256 hashes (clients before v0.1.2 refuse such metadata)"

func cmdRelease(_ context.Context, args []string, e Env) error {
	fs := newFlags("release", e)
	dir := fs.String("dir", "", "repository directory")
	tag := fs.String("tag", "", "release tag vX.Y.Z")
	assets := fs.String("assets", "", "directory with the verified release assets (out/release-verify/<tag>/assets)")
	exp := &duration{}
	fs.Var(exp, "expires", "lifetime of the targets")
	sha3 := fs.Bool("sha3", false, sha3Usage)
	if err := parse(fs, args, 0, "dir", "tag", "assets"); err != nil {
		return err
	}
	r := Repo{Dir: *dir, Trusted: e.Trusted}
	root, err := r.LatestRoot()
	if err != nil {
		return err
	}
	add, err := ReleaseTargets(*tag, *assets, root, *sha3)
	if err != nil {
		return err
	}
	p, err := r.WriteTargets(e.Now().Add(exp.d), add)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "%s written with %d targets of %s; sign it with a targets key\n", p, len(add), *tag)
	return nil
}

func cmdRenew(_ context.Context, args []string, e Env) error {
	fs := newFlags("renew", e)
	dir := fs.String("dir", "", "repository directory")
	exp := &duration{}
	fs.Var(exp, "expires", "lifetime of the targets")
	if err := parse(fs, args, 0, "dir"); err != nil {
		return err
	}
	p, err := Repo{Dir: *dir, Trusted: e.Trusted}.WriteTargets(e.Now().Add(exp.d), nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "%s written; sign it with a targets key\n", p)
	return nil
}

func cmdSign(ctx context.Context, args []string, e Env) error {
	fs := newFlags("sign", e)
	dir := fs.String("dir", "", "repository directory")
	key := fs.String("key", "", "private key file for ssh-keygen -Y sign (FIDO2: the key handle)")
	pq := pqFlags(fs)
	if err := parse(fs, args, 1, "dir", "key"); err != nil {
		return err
	}
	return signWith(ctx, Repo{Dir: *dir, Trusted: e.Trusted}, fs.Arg(0), e, func(file []byte, role string, allowed []tuf.Key) ([]byte, error) {
		signer, err := pq.signer(e, *dir, role, e.Signer(*key))
		if err != nil {
			return nil, err
		}
		return Sign(ctx, file, role, signer, allowed)
	})
}

func cmdAddSignature(ctx context.Context, args []string, e Env) error {
	fs := newFlags("add-signature", e)
	dir := fs.String("dir", "", "repository directory")
	slhFile := fs.String("slh", "", "the SLH-DSA half in hex (slh-sign), for a hybrid key")
	if err := parse(fs, args, 2, "dir"); err != nil {
		return err
	}
	sig, err := os.ReadFile(fs.Arg(1))
	if err != nil {
		return err
	}
	var slh []byte
	if *slhFile != "" {
		b, err := os.ReadFile(*slhFile)
		if err != nil {
			return err
		}
		if slh, err = hex.DecodeString(strings.TrimSpace(string(b))); err != nil {
			return fmt.Errorf("%w: %s is not hex", ErrSLHKey, *slhFile)
		}
	}
	return signWith(ctx, Repo{Dir: *dir, Trusted: e.Trusted}, fs.Arg(0), e, func(file []byte, role string, allowed []tuf.Key) ([]byte, error) {
		return AddHybridSignature(file, role, sig, slh, allowed)
	})
}

func signWith(_ context.Context, r Repo, path string, e Env,
	add func(file []byte, role string, allowed []tuf.Key) ([]byte, error)) error {
	role, err := RoleOf(path)
	if err != nil {
		return err
	}
	file, err := os.ReadFile(path) //nolint:gosec // G304: a metadata file named by the operator
	if err != nil {
		return err
	}
	allowed, err := r.AllowedKeys(path, role, file)
	if err != nil {
		return err
	}
	if err := r.showChanges(e.Stdout, path, role, file); err != nil {
		return err
	}
	out, err := add(file, role, allowed)
	if err != nil {
		return err
	}
	if err := writeAtomic(path, out); err != nil {
		return err
	}
	_, sigs, _ := tuf.ParseUnverified(out, role)
	fmt.Fprintf(e.Stdout, "%s: %d signature(s)\n", path, len(sigs))
	return nil
}

func cmdPayload(_ context.Context, args []string, e Env) error {
	fs := newFlags("payload", e)
	if err := parse(fs, args, 1); err != nil {
		return err
	}
	role, err := RoleOf(fs.Arg(0))
	if err != nil {
		return err
	}
	file, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	s, _, err := tuf.ParseUnverified(file, role)
	if err != nil {
		return err
	}
	_, err = e.Stdout.Write(s.Canonical())
	return err
}

func cmdPublish(ctx context.Context, args []string, e Env) error {
	fs := newFlags("publish", e)
	dir := fs.String("dir", "", "repository directory")
	out := fs.String("out", "", "site directory")
	key := fs.String("key", "", "online private key file")
	snap := &duration{SnapshotLifetime}
	ts := &duration{TimestampLifetime}
	fs.Var(snap, "snapshot-expires", "lifetime of the snapshot")
	fs.Var(ts, "timestamp-expires", "lifetime of the timestamp")
	sha3 := fs.Bool("sha3", false, sha3Usage)
	slhKey := fs.String("slh-key", "", "SLH-DSA private key file of the online key (hybrid root)")
	if err := parse(fs, args, 0, "dir", "out", "key"); err != nil {
		return err
	}
	online := e.Signer(*key)
	if *slhKey != "" {
		online = Hybrid{SSH: online, SLH: SLHKeyFile(*slhKey)}
	}
	if err := Publish(ctx, Repo{Dir: *dir, SHA3: *sha3, Trusted: e.Trusted}, *out, online, e.Now(), snap.d, ts.d); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "%s published and verified\n", *out)
	return nil
}

func cmdVerify(ctx context.Context, args []string, e Env) error {
	fs := newFlags("verify", e)
	site := fs.String("site", "", "site directory")
	rootFile := fs.String("root", "", "trusted root (for example 1.root.json)")
	signers := fs.String("release-signers", "", "also require the newest root's release keys to be exactly these")
	if err := parse(fs, args, 0, "site", "root"); err != nil {
		return err
	}
	root, err := os.ReadFile(*rootFile)
	if err != nil {
		return err
	}
	r, err := Verify(ctx, *site, root, e.Now())
	if err != nil {
		return err
	}
	if *signers != "" {
		if err := sameReleaseKeys(*site, r.Versions()[0], *signers); err != nil {
			return err
		}
	}
	v := r.Versions()
	fmt.Fprintf(e.Stdout, "verified: root %d, timestamp %d, snapshot %d, targets %d; valid until %s\n",
		v[0], v[1], v[2], v[3], r.Expires().Format(time.RFC3339))
	return nil
}

// sameReleaseKeys requires the release role of root version v in site to list exactly the keys of the allowed
// signers file (release/allowed_signers and the root must change together, spec/16 §2).
func sameReleaseKeys(site string, v int64, signers string) error {
	b, err := os.ReadFile(signers) //nolint:gosec // G304: the allowed-signers file named by the operator
	if err != nil {
		return err
	}
	// allowed_signers lists the SSH keys (operators check SHA256SUMS.sig with ssh-keygen); under a hybrid root they
	// are the ssh halves of the release keys.
	want := map[string]bool{}
	for _, line := range AllowedSigners(b) {
		k, _ := tuf.KeyFromSSH(line) // AllowedSigners returns keys that parse
		want[string(k.SSHBlob())] = true
	}
	rootFile, err := os.ReadFile(Repo{Dir: site}.Path(v, tuf.RoleRoot))
	if err != nil {
		return err
	}
	root, _, err := tuf.ParseUnverified(rootFile, tuf.RoleRoot)
	if err != nil {
		return err
	}
	got := RoleKeys(root, tuf.RoleRelease)
	if len(got) != len(want) {
		return fmt.Errorf("%w: root %d lists %d release keys, %s has %d", ErrRelease, v, len(got), signers, len(want))
	}
	for _, k := range got {
		if !want[string(k.SSHBlob())] {
			return fmt.Errorf("%w: root %d lists a release key that %s does not", ErrRelease, v, signers)
		}
	}
	return nil
}
