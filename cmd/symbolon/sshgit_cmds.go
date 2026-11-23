package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Git commit signing with a vault key (spec/09 SA-22, AP 2.11c): symbolon ssh git-setup.

// gitNamespace is the SSHSIG namespace of Git signatures.
const gitNamespace = "git"

// cmdSSH dispatches the ssh subcommands.
func cmdSSH(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("ssh git-setup")
	}
	if args[0] == "git-setup" {
		return sshGitSetup(ctx, e, args[1:])
	}
	return usageErr("ssh git-setup")
}

// gitChange is one Git setting git-setup writes.
type gitChange struct {
	key, value, old string
}

// sshGitSetup configures Git to sign commits with the key of an item through the agent (SA-22).
func sshGitSetup(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh git-setup", "<item> [--vault V] [--repo] [--yes]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	repo := fs.Bool("repo", false, "configure the Git repository in the current directory instead of the user (--global)")
	ok := fs.Bool("yes", false, "overwrite existing different settings without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	scope := "--global"
	if *repo {
		scope = "--local"
	}
	dir, err := gitConfigDir(e)
	if err != nil {
		return err
	}
	x, vault, id, p, err := openItem(ctx, e, *vaultName, pos)
	if err != nil {
		return err
	}
	k, err := p.SSHKey()
	if err != nil {
		return err
	}
	email, err := gitGet(ctx, e, scope, "user.email")
	if err != nil {
		return err
	}
	if email == "" {
		return cliError("git has no user.email; set it first (git config " + scope + " user.email you@example.org)")
	}
	pub := filepath.Join(dir, shortID(id)+".pub")
	allowed := filepath.Join(dir, "allowed_signers")
	changes := []gitChange{{key: "gpg.format", value: "ssh"}, {key: "user.signingKey", value: pub},
		{key: "gpg.ssh.allowedSignersFile", value: allowed}}
	overwrite := false
	for i := range changes {
		old, err := gitGet(ctx, e, scope, changes[i].key)
		if err != nil {
			return err
		}
		changes[i].old = old
		if old == "" {
			continue
		}
		if old != changes[i].value {
			overwrite = true
		}
	}
	printChanges(e, scope, changes, email, allowed)
	if overwrite {
		if !*ok {
			if !yes(e, "Overwrite the existing settings? [y/N] ") {
				return cliError("nothing changed")
			}
		}
	}
	if err := x.allowNamespace(vault, id, k, gitNamespace); err != nil {
		return err
	}
	line := k.Key.AuthorizedKey(k.Comment)
	if err := writeSigningFiles(pub, allowed, line, email); err != nil {
		return err
	}
	for _, c := range changes {
		if err := gitSet(ctx, e, scope, c.key, c.value); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.stdout, "Git signs with %q (%s) through the agent; namespace \"git\" is allowed for it on this "+
		"device. Sign with 'git commit -S' (or git config %s commit.gpgSign true) while 'symbolon ssh-agent' runs.\n",
		p.Title, k.Key.Fingerprint(), scope)
	return nil
}

// gitConfigDir returns the directory of the files git-setup writes: $XDG_CONFIG_HOME/symbolon/ssh, else
// ~/.config/symbolon/ssh.
func gitConfigDir(e *env) (string, error) {
	if d := e.getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "symbolon", "ssh"), nil
	}
	h := e.getenv("HOME")
	if h == "" {
		return "", cliError("neither XDG_CONFIG_HOME nor HOME is set")
	}
	return filepath.Join(h, ".config", "symbolon", "ssh"), nil
}

// printChanges shows what git-setup changes.
func printChanges(e *env, scope string, changes []gitChange, email, allowed string) {
	fmt.Fprintf(e.stdout, "git config %s:\n", scope)
	for _, c := range changes {
		switch c.old {
		case "":
			fmt.Fprintf(e.stdout, "  %s = %s\n", c.key, c.value)
		case c.value:
			fmt.Fprintf(e.stdout, "  %s = %s (unchanged)\n", c.key, c.value)
		default:
			fmt.Fprintf(e.stdout, "  %s = %s (now %s)\n", c.key, c.value, c.old)
		}
	}
	fmt.Fprintf(e.stdout, "%s: %s namespaces=\"git\" <key>\n", allowed, email)
}

// writeSigningFiles writes the public key file and adds the key to the allowed signers (once).
func writeSigningFiles(pub, allowed, line, email string) error {
	if err := os.MkdirAll(filepath.Dir(pub), 0o700); err != nil { //nolint:gosec // G703: the user's own config directory
		return err
	}
	if err := checkTarget(pub); err != nil {
		return err
	}
	if err := os.WriteFile(pub, []byte(line+"\n"), 0o644); err != nil { //nolint:gosec // G306: a public key file
		return err
	}
	if err := checkTarget(allowed); err != nil {
		return err
	}
	b, err := os.ReadFile(allowed) //nolint:gosec // G304: our own file
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	entry := email + ` namespaces="git" ` + line
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if slices.Contains(lines, entry) {
		return nil
	}
	b = append(b, []byte(entry+"\n")...)
	return os.WriteFile(allowed, b, 0o644) //nolint:gosec // G306: public keys
}

// gitGet reads a Git setting ("" if it is not set).
func gitGet(ctx context.Context, e *env, scope, key string) (string, error) {
	var out bytes.Buffer
	q := *e
	q.stdin, q.stdout = strings.NewReader(""), &out
	code, err := e.exec(ctx, &q, "git", []string{"config", scope, "--get", key}, e.environ())
	if err != nil {
		return "", err
	}
	switch code {
	case 0:
		return strings.TrimSpace(out.String()), nil
	case 1:
		return "", nil
	}
	return "", cliError(fmt.Sprintf("git config %s --get %s failed (exit status %d)", scope, key, code))
}

// gitSet writes a Git setting.
func gitSet(ctx context.Context, e *env, scope, key, value string) error {
	q := *e
	q.stdin = strings.NewReader("")
	code, err := e.exec(ctx, &q, "git", []string{"config", scope, key, value}, e.environ())
	if err != nil {
		return err
	}
	if code != 0 {
		return cliError(fmt.Sprintf("git config %s %s failed (exit status %d)", scope, key, code))
	}
	return nil
}

// allowNamespace adds a namespace to the device setting of a key, loading the key with the default rules if it is
// not loaded yet (SA-7, SA-22).
func (x *device) allowNamespace(vault, item logs.ID, k *items.SSHItemKey, ns string) error {
	s, err := x.settings()
	if err != nil {
		return err
	}
	i := s.setting(vault, item)
	if i < 0 {
		s.Keys = append(s.Keys, keySetting{Vault: vault, Item: item})
		i = len(s.Keys) - 1
	}
	ks := &s.Keys[i]
	ks.Fingerprint = k.Key.Fingerprint()
	if !slices.Contains(ks.Namespaces, ns) {
		ks.Namespaces = append(ks.Namespaces, ns)
	}
	return x.saveSettings(s)
}
