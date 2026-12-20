package tufrepo

import (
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
	if *o.pq && *o.slhKey != "" {
		return nil, fmt.Errorf("%w: -pq and -slh-key exclude each other", errUsage)
	}
	if *o.slhKey != "" {
		return Hybrid{SSH: ssh, SLH: SLHKeyFile(*o.slhKey)}, nil
	}
	if !*o.pq {
		return ssh, nil
	}
	creds, err := loadCredentials(dir)
	if err != nil {
		return nil, err
	}
	y := YubiKeySLH{Keys: e.Keys, Prompt: keyPrompt{e}, Creds: creds, Role: role}
	if role == tuf.RoleRoot {
		if y.Password, err = askPassword(e, "Root password: "); err != nil {
			return nil, err
		}
	}
	return Hybrid{SSH: ssh, SLH: y}, nil
}

// credentialsPath is pq-credentials.json in the repository directory.
func credentialsPath(dir string) string {
	return filepath.Join(dir, filepath.Base(tufpq.CredentialsFile))
}

func loadCredentials(dir string) (*tufpq.Credentials, error) {
	b, err := os.ReadFile(credentialsPath(dir))
	if err != nil {
		return nil, err
	}
	return tufpq.ParseCredentials(b)
}

// askPassword reads the root password without echo (PQ-1c: format errors before the YubiKey is touched).
func askPassword(e Env, prompt string) (tufpq.Password, error) {
	b, err := e.Secret(prompt)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return tufpq.ParsePassword(string(b))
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
	creds, err := enrollCredentials(*dir, *epoch)
	if err != nil {
		return err
	}
	if spec.SSH[tuf.RoleRoot] != nil {
		if spec.Password, err = enrollPassword(e, *newPassword); err != nil {
			return err
		}
		defer spec.Password.Wipe()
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
	if err := os.WriteFile(credentialsPath(*dir), creds.Marshal(), 0o644); err != nil { //nolint:gosec // G306: public credential ids
		return err
	}
	for _, role := range roles {
		p := filepath.Join(*out, *name+"-"+role+".json")
		if err := os.WriteFile(p, KeyJSON(keys[role]), 0o644); err != nil { //nolint:gosec // G306: a public key
			return err
		}
		fmt.Fprintf(e.Stdout, "%s: key id %s\n", p, keys[role].ID())
	}
	return nil
}

// enrollCredentials loads pq-credentials.json, or starts epoch n with a new nonce (refused if the file has epoch n
// or a later one).
func enrollCredentials(dir string, n uint) (*tufpq.Credentials, error) {
	creds, err := loadCredentials(dir)
	if n == 0 {
		return creds, err
	}
	if err == nil && uint(creds.Epoch) >= n {
		return nil, fmt.Errorf("%w: %s already has epoch %d", errUsage, credentialsPath(dir), creds.Epoch)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if n > 1<<32-1 {
		return nil, fmt.Errorf("%w: -new-epoch too large", errUsage)
	}
	return tufpq.NewCredentials(uint32(n), random32())
}

// enrollPassword generates the root password and has it typed back from both paper copies, or reads it twice
// (PQ-1c).
func enrollPassword(e Env, generate bool) (tufpq.Password, error) {
	prompts := []string{"Root password: ", "Root password again: "}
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
		same := string(got) == string(p)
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
	pq := pqFlags(fs)
	if err := parse(fs, args, 0, "dir", "assets", "key"); err != nil {
		return err
	}
	root, err := Repo{Dir: *dir}.LatestRoot()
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
	signer, err := pq.signer(e, *dir, tuf.RoleRelease, e.Signer(*key))
	if err != nil {
		return err
	}
	out, err := SignRelease(ctx, root, sums, existing, signer)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0o644); err != nil { //nolint:gosec // G306: a public release file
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
	text := []byte(hex.EncodeToString(priv) + "\n")
	defer clear(text)
	keyPath := filepath.Join(*out, OnlineSLHKeyFile)
	if err := writeNew(keyPath, text); err != nil {
		return err
	}
	p := filepath.Join(*out, OnlineKeyFile)
	if err := os.WriteFile(p, KeyJSON(key), 0o644); err != nil { //nolint:gosec // G306: a public key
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
