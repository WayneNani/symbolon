package tufrepo

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/term"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/core/tufpq"
	"github.com/WayneNani/symbolon/internal/atomicfile"
	"github.com/WayneNani/symbolon/internal/ctap"
)

// pqOpts are the flags that choose the SLH-DSA half of a signature: -pq (the YubiKey, PQ-1) or -slh-key (a key
// file: the online key).
type pqOpts struct {
	pq     *bool
	slhKey *string
}

func pqFlags(fs *flag.FlagSet) *pqOpts {
	return &pqOpts{pq: fs.Bool("pq", false, "derive the SLH-DSA half from the YubiKey (hybrid keys, spec/16 PQ-1)"),
		slhKey: fs.String("slh-key", "", "SLH-DSA private key file (the online key of a hybrid root)")}
}

// signer returns ssh, with the SLH-DSA half the flags choose (none: ssh alone, which signs for classical keys).
func (o *pqOpts) signer(e Env, dir, role string, ssh Signer) (Signer, error) {
	slh, err := o.slhSigner(e, dir, role)
	if err != nil {
		return nil, err
	}
	if slh == nil {
		return ssh, nil
	}
	return Hybrid{SSH: ssh, SLH: slh}, nil
}

// slhSigner returns the SLH-DSA signer the flags choose, nil for none.
func (o *pqOpts) slhSigner(e Env, dir, role string) (SLHSigner, error) {
	if *o.pq && *o.slhKey != "" {
		return nil, fmt.Errorf("%w: -pq and -slh-key exclude each other", errUsage)
	}
	if *o.slhKey != "" {
		return SLHKeyFile(*o.slhKey), nil
	}
	if !*o.pq {
		return nil, nil
	}
	creds, err := loadAllCredentials(dir)
	if err != nil {
		return nil, err
	}
	y := YubiKeySLH{Keys: e.Keys, Prompt: keyPrompt{e}, Creds: creds, Role: role}
	if role == tuf.RoleRoot {
		y.Password = func(epoch uint32) (tufpq.Password, error) {
			return askPassword(e, fmt.Sprintf("Root password of epoch %d: ", epoch))
		}
	}
	return y, nil
}

// cmdSLHSign prints the SLH-DSA half of a hybrid key over a payload (symbolon-tuf payload) in hex: the SLH
// counterpart of ssh-keygen -Y sign for add-signature -slh. SLH-DSA signing verifies the half (PQ-8).
func cmdSLHSign(ctx context.Context, args []string, e Env) error {
	fs := newFlags("slh-sign", e)
	dir := fs.String("dir", "", "repository directory (pq-credentials.json for -pq)")
	role := fs.String("role", "", "role of the key: root or targets")
	keyFile := fs.String("key", "", "the hybrid public key (JSON, from pq-enroll)")
	pq := pqFlags(fs)
	if err := parse(fs, args, 1, "dir", "role", "key"); err != nil {
		return err
	}
	if *role != tuf.RoleRoot && *role != tuf.RoleTargets {
		return fmt.Errorf("%w: -role is root or targets", errUsage)
	}
	b, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := ParseKey(string(b))
	if err != nil {
		return err
	}
	if !key.IsHybrid() {
		return fmt.Errorf("%w: %s is not a hybrid key", ErrSLHKey, *keyFile)
	}
	payload, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	slh, err := pq.slhSigner(e, *dir, *role)
	if err != nil {
		return err
	}
	if slh == nil {
		return fmt.Errorf("%w: give -pq or -slh-key", errUsage)
	}
	// The signers check that the private key is the SLH half of key; SLH-DSA signing verifies its result (PQ-8).
	sig, err := slh.SignSLH(ctx, tuf.NamespaceMetadata, payload, key)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(e.Stdout, hex.EncodeToString(sig))
	return err
}

// credentialsPath is pq-credentials.json in the repository directory.
func credentialsPath(dir string) string {
	return filepath.Join(dir, filepath.Base(tufpq.CredentialsFile))
}

func loadCredentials(dir string) (*tufpq.Credentials, error) {
	return readCredentials(credentialsPath(dir))
}

func readCredentials(path string) (*tufpq.Credentials, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file of the operator's repository directory
	if err != nil {
		return nil, err
	}
	c, err := tufpq.ParseCredentials(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// loadAllCredentials loads pq-credentials.json and the archived epochs (pq-credentials-N.json), newest first.
func loadAllCredentials(dir string) ([]*tufpq.Credentials, error) {
	cur, err := loadCredentials(dir)
	if err != nil {
		return nil, err
	}
	all := []*tufpq.Credentials{cur}
	for e := cur.Epoch - 1; e > 0; e-- {
		c, err := readCredentials(filepath.Join(dir, tufpq.ArchiveFile(e)))
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		if c.Epoch != e {
			return nil, fmt.Errorf("%w: %s has epoch %d", tufpq.ErrCredentials, tufpq.ArchiveFile(e), c.Epoch)
		}
		all = append(all, c)
	}
	return all, nil
}

// askPassword reads the root password without echo (PQ-1c: format errors before the YubiKey is touched).
func askPassword(e Env, prompt string) (tufpq.Password, error) {
	b, err := e.Secret(prompt)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return tufpq.ParsePassword(b)
}

// keyPrompt asks for the PIN without echo and for the touch.
type keyPrompt struct{ e Env }

func (p keyPrompt) PIN(retries int) ([]byte, error) {
	q := "PIN of the security key: "
	if retries >= 0 {
		q = "PIN of the security key (" + strconv.Itoa(retries) + " attempts left): "
	}
	return p.e.Secret(q)
}

func (p keyPrompt) Touch() { fmt.Fprintln(p.e.Stderr, "Touch the security key.") }

// terminalSecret shows prompt on w and reads a line from stdin, without echo on a terminal.
func terminalSecret(w io.Writer, prompt string) ([]byte, error) {
	fmt.Fprint(w, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(w)
		return b, err
	}
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(buf)
		if n == 1 && buf[0] == '\n' {
			return line, nil
		}
		line = append(line, buf[:n]...)
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return line, nil
		}
		return nil, err
	}
}

// ErrPasswordReadBack: a copy of the root password typed back differs from the generated one (PQ-1c).
var ErrPasswordReadBack = errors.New("tufrepo: the root password typed back differs")

func cmdPQEnroll(ctx context.Context, args []string, e Env) error {
	fs := newFlags("pq-enroll", e)
	dir := fs.String("dir", "", "repository directory (pq-credentials.json)")
	name := fs.String("name", "", "name of the YubiKey (A, B, C)")
	sshFiles := map[string]*string{}
	for _, role := range tufpq.Roles {
		sshFiles[role] = fs.String(role, "", "public key file of the "+role+" SSH key on the same YubiKey")
	}
	out := fs.String("out", "", "directory for the hybrid public keys (one JSON file per role)")
	epoch := fs.Uint("new-epoch", 0, "start epoch N with a new nonce (the first hybrid root: 1)")
	newPassword := fs.Bool("new-password", false, "generate the root password (the first key of an epoch)")
	if err := parse(fs, args, 0, "dir", "name", "out"); err != nil {
		return err
	}
	spec := EnrollSpec{Name: *name, SSH: map[string][]byte{}}
	var roles []string
	for _, role := range tufpq.Roles {
		if *sshFiles[role] == "" {
			continue
		}
		ssh, err := readSSHKey(*sshFiles[role])
		if err != nil {
			return err
		}
		spec.SSH[role] = ssh
		roles = append(roles, role)
	}
	if len(roles) == 0 {
		return fmt.Errorf("%w: give the SSH key of at least one role (-root, -targets, -release)", errUsage)
	}
	creds, archive, err := enrollCredentials(*dir, *epoch)
	if err != nil {
		return err
	}
	switch {
	case spec.SSH[tuf.RoleRoot] == nil && *newPassword:
		return fmt.Errorf("%w: -new-password needs a root key (-root)", errUsage)
	case spec.SSH[tuf.RoleRoot] != nil && *newPassword && creds.Password != "":
		return fmt.Errorf("%w: epoch %d has a root password already", errUsage, creds.Epoch)
	case spec.SSH[tuf.RoleRoot] != nil && !*newPassword && creds.Password == "":
		return fmt.Errorf("%w: the first root key of epoch %d generates the root password: -new-password", errUsage,
			creds.Epoch)
	}
	if spec.SSH[tuf.RoleRoot] != nil {
		if spec.Password, err = enrollPassword(e, *newPassword); err != nil {
			return err
		}
		defer spec.Password.Wipe()
		spec.NewPassword = *newPassword
	}
	auths, err := ctap.OpenAll(ctx, e.Keys)
	if err != nil {
		return err
	}
	defer ctap.CloseAll(auths)
	fmt.Fprintf(e.Stderr, "Enrolling YubiKey %s for %s (epoch %d): several touches follow.\n", *name,
		strings.Join(roles, ", "), creds.Epoch)
	keys, err := Enroll(ctx, auths, keyPrompt{e}, creds, spec)
	if err != nil {
		return err
	}
	// The public keys first: a credentials entry always has its keys written.
	for _, role := range roles {
		p := filepath.Join(*out, *name+"-"+role+".json")
		if err := writeAtomic(p, KeyJSON(keys[role])); err != nil {
			return err
		}
		fmt.Fprintf(e.Stdout, "%s: key id %s\n", p, keys[role].ID())
	}
	return writeCredentials(*dir, creds, archive)
}

// writeCredentials replaces pq-credentials.json with creds; with archive the old file is kept there (the renewal
// root of the new epoch is signed by the old root keys too, UP-6). The new file is written aside first, so a
// failure leaves the old one in place.
func writeCredentials(dir string, creds *tufpq.Credentials, archive string) error {
	path := credentialsPath(dir)
	tmp := path + ".new"
	if err := writeAtomic(tmp, creds.Marshal()); err != nil {
		return err
	}
	// A hard link never replaces an existing archive; the rename then gives the name to the new file and leaves
	// the old one under the archive name.
	if archive != "" {
		if err := os.Link(path, archive); err != nil {
			return errors.Join(err, os.Remove(tmp))
		}
	}
	return atomicfile.Rename(tmp, path)
}

// enrollCredentials loads pq-credentials.json, or starts epoch n with a new nonce: n must follow the epoch of the
// file (or be 1 without one), and the file is then kept as the archive path returned (tufpq.ArchiveFile), which
// must not exist yet.
func enrollCredentials(dir string, n uint) (*tufpq.Credentials, string, error) {
	creds, err := loadCredentials(dir)
	if n == 0 {
		return creds, "", err
	}
	if n > 1<<32-1 {
		return nil, "", fmt.Errorf("%w: -new-epoch too large", errUsage)
	}
	archive := ""
	switch {
	case errors.Is(err, os.ErrNotExist):
		if n != 1 {
			return nil, "", fmt.Errorf("%w: no %s, the first epoch is 1", errUsage, credentialsPath(dir))
		}
	case err != nil:
		return nil, "", err
	case uint(creds.Epoch)+1 != n:
		return nil, "", fmt.Errorf("%w: %s has epoch %d, the next is %d", errUsage, credentialsPath(dir), creds.Epoch,
			creds.Epoch+1)
	default:
		archive = filepath.Join(dir, tufpq.ArchiveFile(creds.Epoch))
		if _, err := os.Lstat(archive); !errors.Is(err, os.ErrNotExist) {
			return nil, "", fmt.Errorf("%w: %s exists", errUsage, archive)
		}
	}
	c, err := tufpq.NewCredentials(uint32(n), random32())
	return c, archive, err
}

// enrollPassword generates the root password and has it typed back from both paper copies, or reads it once (Enroll
// checks it against the check value of the epoch; PQ-1c).
func enrollPassword(e Env, generate bool) (tufpq.Password, error) {
	prompts := []string{"Root password: "}
	var p tufpq.Password
	if generate {
		p = tufpq.GeneratePassword()
		fmt.Fprintf(e.Stdout, "New root password (write it on two sheets of paper, keep them in two places):\n\n    %s\n\n",
			p.Groups())
		prompts = []string{"Type the password from the first copy: ", "Type the password from the second copy: "}
	}
	for _, q := range prompts {
		got, err := askPassword(e, q)
		if err != nil {
			p.Wipe()
			return nil, err
		}
		if p == nil {
			p = got
			continue
		}
		same := bytes.Equal(got, p)
		got.Wipe()
		if !same {
			p.Wipe()
			return nil, ErrPasswordReadBack
		}
	}
	return p, nil
}

func cmdSignRelease(ctx context.Context, args []string, e Env) error {
	fs := newFlags("sign-release", e)
	dir := fs.String("dir", "", "repository directory (the newest root names the release keys)")
	assets := fs.String("assets", "", "release assets directory with SHA256SUMS")
	key := fs.String("key", "", "private key file of a release key for ssh-keygen -Y sign")
	sigFile := fs.String("sig", "", "use this SHA256SUMS.sig as the SSH half instead of signing again (one touch less)")
	pq := pqFlags(fs)
	if err := parse(fs, args, 0, "dir", "assets"); err != nil {
		return err
	}
	if (*key == "") == (*sigFile == "") {
		return fmt.Errorf("%w: give -key or -sig", errUsage)
	}
	ssh := Signer(SignatureFile(*sigFile))
	if *key != "" {
		ssh = e.Signer(*key)
	}
	root, err := Repo{Dir: *dir, Trusted: e.Trusted}.LatestRoot()
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(filepath.Join(*assets, tuf.SumsName))
	if err != nil {
		return err
	}
	path := filepath.Join(*assets, tuf.SigsName)
	existing, err := os.ReadFile(path) //nolint:gosec // G304: the release assets directory named by the operator
	if errors.Is(err, os.ErrNotExist) {
		existing, err = nil, nil
	}
	if err != nil {
		return err
	}
	signer, err := pq.signer(e, *dir, tuf.RoleRelease, ssh)
	if err != nil {
		return err
	}
	out, err := SignRelease(ctx, root, sums, existing, signer)
	if err != nil {
		return err
	}
	if err := writeAtomic(path, out); err != nil {
		return err
	}
	state := "below the threshold"
	if verifyRelease(root, sums, out) == nil {
		state = "threshold met"
	}
	fmt.Fprintf(e.Stdout, "%s: %d signature(s), %s\n", path, len(tuf.ParseReleaseSignatures(out)), state)
	return nil
}

// Files of online-keygen.
const (
	OnlineSLHKeyFile = "online-slh.key"
	OnlineKeyFile    = "online.json"
)

// cmdOnlineKeygen generates the SLH-DSA half of the online key from the CSPRNG (spec/16 §10.2): DIR/online-slh.key,
// the private key in hex for the secret of the environment tuf-online, and DIR/online.json, the hybrid key with the
// ssh half of the online SSH key.
func cmdOnlineKeygen(_ context.Context, args []string, e Env) error {
	fs := newFlags("online-keygen", e)
	sshFile := fs.String("ssh", "", "public key file of the online SSH key")
	out := fs.String("out", "", "output directory")
	if err := parse(fs, args, 0, "ssh", "out"); err != nil {
		return err
	}
	ssh, err := readSSHKey(*sshFile)
	if err != nil {
		return err
	}
	// A 48-byte seed always gives a key pair, and readSSHKey checked the SSH half.
	seed := append(random32(), random32()[:crypto.SLHSeedSize-32]...)
	pub, priv, _ := crypto.SLHKeyFromSeed(seed)
	clear(seed)
	defer priv.Wipe()
	key, _ := tuf.HybridKey(ssh, pub)
	text := make([]byte, hex.EncodedLen(len(priv))+1)
	hex.Encode(text, priv)
	text[len(text)-1] = '\n'
	defer clear(text)
	keyPath := filepath.Join(*out, OnlineSLHKeyFile)
	if err := writeNew(keyPath, text); err != nil {
		return err
	}
	p := filepath.Join(*out, OnlineKeyFile)
	if err := writeAtomic(p, KeyJSON(key)); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "%s: secret for tuf-online (delete it here once stored); %s: key id %s\n", keyPath, p, key.ID())
	return nil
}

// writeNew writes a new file readable by its owner only; an existing file is an error.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator's output directory
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Close())
}

// readSSHKey reads an SSH public key file (authorized_keys form) and returns the key's wire encoding.
func readSSHKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a key file named by the operator
	if err != nil {
		return nil, err
	}
	k, err := tuf.KeyFromSSH(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k.SSHBlob(), nil
}
