package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
)

// SSH keys in the vault (spec/09, AP 2.11a): symbolon ssh-key generate|import|export|public|list.

const sshKeyUsage = "ssh-key generate|import|export|public|list|load|unload|log"

// rsaWarnBits is the RSA size below which import warns (SA-2).
const rsaWarnBits = 3072

// cmdSSHKey dispatches the ssh-key subcommands.
func cmdSSHKey(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(sshKeyUsage)
	}
	sub := map[string]func(context.Context, *env, []string) error{
		"generate": sshKeyGenerate, "import": sshKeyImport, "export": sshKeyExport, "public": sshKeyPublic,
		"list": sshKeyList, "load": sshKeyLoad, "unload": sshKeyUnload, "log": sshKeyLog,
	}
	if f, ok := sub[args[0]]; ok {
		return f(ctx, e, args[1:])
	}
	return usageErr(sshKeyUsage)
}

// sshKeyGenerate creates a key (Ed25519 by default) and stores it as a new ssh-key item.
func sshKeyGenerate(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key generate", "--title TITLE [--type ed25519|ecdsa|rsa] [--comment C] [--passphrase] [--vault V]")
	title := fs.String("title", "", "title of the new item")
	kind := fs.String("type", crypto.SSHKindEd25519, "key type: ed25519, ecdsa (P-256) or rsa (4096 bits)")
	comment := fs.String("comment", "", "key comment (shown by ssh-add -l; default: none)")
	withPass := fs.Bool("passphrase", false, "protect the stored key with a passphrase (asked at a hidden prompt)")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *title == "" {
		return usageErr("ssh-key generate needs --title")
	}
	k, err := crypto.GenerateSSHKey(*kind)
	if err != nil {
		return usageErr("unknown key type %q (ed25519, ecdsa, rsa)", *kind)
	}
	if err := commentOK(*comment); err != nil {
		return err
	}
	pass, err := askPassphrase(e, *withPass)
	if err != nil {
		return err
	}
	p := sshPlain(*title, k.MarshalOpenSSH(*comment, []byte(pass)), k.AuthorizedKey(*comment), pass)
	return storeSSHKey(ctx, e, *vaultName, p, k, "Generated")
}

// sshKeyImport stores an existing private key file as a new ssh-key item, as it is (SA-4).
func sshKeyImport(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key import", "<key file> --title TITLE [--comment C] [--vault V]")
	title := fs.String("title", "", "title of the new item")
	comment := fs.String("comment", "", "key comment (default: the comment of <key file>.pub, if it matches)")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name exactly one key file")
	}
	if *title == "" {
		return usageErr("ssh-key import needs --title")
	}
	if err := commentOK(*comment); err != nil {
		return err
	}
	data, err := readKeyFile(pos[0])
	if err != nil {
		return err
	}
	k, pass, err := parseWithPrompt(e, data, "")
	if err != nil {
		return err
	}
	c := *comment
	if c == "" {
		c = pubFileComment(pos[0], k)
	}
	warnRSA(e, k.RSABits())
	p := sshPlain(*title, norm.NFC.String(strings.TrimRight(string(data), "\n")), k.AuthorizedKey(c), pass)
	return storeSSHKey(ctx, e, *vaultName, p, k, "Imported")
}

// warnRSA warns about an RSA key below 3072 bits (bits is 0 for other key types).
func warnRSA(e *env, bits int) {
	if bits == 0 {
		return
	}
	if bits < rsaWarnBits {
		fmt.Fprintf(e.stderr, "symbolon: warning: RSA key of %d bits; 3072 or more (or Ed25519) is recommended\n", bits)
	}
}

// readKeyFile reads a key file of at most crypto.MaxSSHKeyData bytes.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user's key file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, crypto.MaxSSHKeyData+1))
	if err != nil {
		return nil, err
	}
	if len(data) > crypto.MaxSSHKeyData {
		return nil, crypto.ErrSSHKeyLimit
	}
	return data, nil
}

// pubFileComment returns the comment of <path>.pub if that file is the authorized_keys line of k, else "".
func pubFileComment(path string, k *crypto.SSHKey) string {
	b, err := readKeyFile(path + ".pub")
	if err != nil {
		return ""
	}
	blob, c, err := crypto.ParseSSHAuthorizedKey(string(b))
	if err != nil {
		return ""
	}
	if string(blob) != string(k.PublicBlob()) {
		return ""
	}
	if commentOK(c) != nil {
		return ""
	}
	return c
}

// commentOK accepts a key comment the agent will show (SA-16): printable ASCII of at most 128 bytes.
func commentOK(c string) error {
	if !sshagent.CommentOK(c) {
		return usageErr("the comment must be printable ASCII of at most %d characters", sshagent.MaxComment)
	}
	return nil
}

// askPassphrase asks twice for a new passphrase when on is set.
func askPassphrase(e *env, on bool) (string, error) {
	if !on {
		return "", nil
	}
	a, err := e.secret("New passphrase for the key: ")
	if err != nil {
		return "", err
	}
	b, err := e.secret("Repeat the passphrase: ")
	if err != nil {
		return "", err
	}
	if a != b {
		return "", cliError("the passphrases differ")
	}
	if a == "" {
		return "", usageErr("empty passphrase; leave out --passphrase for a key without one")
	}
	return norm.NFC.String(a), nil
}

// parseWithPrompt parses key data with the given passphrase; a key that needs one and has none asks for it at a
// hidden prompt. It returns the passphrase that opened the key.
func parseWithPrompt(e *env, data []byte, pass string) (*crypto.SSHKey, string, error) {
	k, err := crypto.ParseSSHPrivateKey(data, []byte(pass))
	if !errors.Is(err, crypto.ErrSSHPassphraseNeeded) {
		return k, pass, err
	}
	pass, err = e.secret("Passphrase of the key: ")
	if err != nil {
		return nil, "", err
	}
	k, err = crypto.ParseSSHPrivateKey(data, []byte(pass))
	return k, pass, err
}

// sshPlain builds an ssh-key item.
func sshPlain(title, private, public, pass string) *items.Plain {
	p := &items.Plain{Type: items.TypeSSHKey, Title: norm.NFC.String(title), Fields: []items.Field{
		{Kind: items.KindSSHPrivateKey, Value: private}, {Kind: items.KindSSHPublicKey, Value: public}}}
	if pass != "" {
		p.Fields = append(p.Fields, items.Field{Kind: items.KindPassphrase, Value: pass})
	}
	return p
}

// storeSSHKey writes a new ssh-key item unless the vault has an item of that title or a key with that fingerprint.
func storeSSHKey(ctx context.Context, e *env, vaultName string, p *items.Plain, k *crypto.SSHKey, verb string) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vault, err := x.resolveVault(vaultName)
	if err != nil {
		return err
	}
	if _, _, err := x.findItem(vault, p.Title); err == nil {
		return cliError("an item titled " + p.Title + " exists")
	}
	keys, err := x.sshItems(vault)
	if err != nil {
		return err
	}
	for _, s := range keys {
		if s.err != nil {
			continue
		}
		if s.key.Key.Fingerprint() == k.Fingerprint() {
			return cliError("this key is already stored in " + s.title)
		}
	}
	id := logs.NewID()
	if err := x.writeItem(ctx, vault, id, p); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "%s %s key %q (%s).\n%s\n%s\n", verb, k.Type(), p.Title, shortID(id),
		k.Fingerprint(), fieldValueOf(p, items.KindSSHPublicKey))
	return nil
}

// fieldValueOf returns the value of the first field of a kind.
func fieldValueOf(p *items.Plain, kind string) string {
	for _, f := range p.Fields {
		if f.Kind == kind {
			return f.Value
		}
	}
	return ""
}

// sshEntry is an ssh-key item of a vault with its key, or the reason it cannot be used.
type sshEntry struct {
	id    logs.ID
	title string
	plain *items.Plain
	key   *items.SSHItemKey
	err   error
}

// sshItems returns the live ssh-key items of a vault (not in the trash), each parsed and checked (SA-3, SA-5).
func (x *device) sshItems(vault logs.ID) ([]sshEntry, error) {
	es, err := x.entries(vault)
	if err != nil {
		return nil, err
	}
	var out []sshEntry
	for _, en := range es {
		if en.plain == nil {
			continue
		}
		if en.plain.Type != items.TypeSSHKey {
			continue
		}
		if en.plain.InTrash() {
			continue
		}
		k, err := en.plain.SSHKey()
		out = append(out, sshEntry{id: en.id, title: en.plain.Title, plain: en.plain, key: k, err: err})
	}
	return out, nil
}

func sshKeyList(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key list", "[--vault V]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vault, err := x.resolveVault(*vaultName)
	if err != nil {
		return err
	}
	keys, err := x.sshItems(vault)
	if err != nil {
		return err
	}
	for _, s := range keys {
		if s.err != nil {
			fmt.Fprintf(e.stdout, "%s  %-20s  %s  (not usable: %s)\n", shortID(s.id), "-", s.title, s.err)
			continue
		}
		fmt.Fprintf(e.stdout, "%s  %-20s  %s  %s\n", shortID(s.id), s.key.Key.Type(), s.title, s.key.Key.Fingerprint())
	}
	return nil
}

// openSSHItem opens the device and loads the key of a named ssh-key item, asking for a passphrase the item does not
// store. It returns the item, the key and the passphrase that opened it ("" for an unencrypted key).
func openSSHItem(ctx context.Context, e *env, vaultName string, pos []string) (*items.Plain, *items.SSHItemKey,
	string, error) {
	_, _, _, p, err := openItem(ctx, e, vaultName, pos)
	if err != nil {
		return nil, nil, "", err
	}
	k, err := p.SSHKey()
	if !errors.Is(err, crypto.ErrSSHPassphraseNeeded) {
		return p, k, fieldValueOf(p, items.KindPassphrase), err
	}
	pass, err := e.secret("Passphrase of the key: ")
	if err != nil {
		return nil, nil, "", err
	}
	q := *p
	q.Fields = append(append([]items.Field{}, p.Fields...), items.Field{Kind: items.KindPassphrase, Value: pass})
	k, err = q.SSHKey()
	return p, k, pass, err
}

// sshKeyPublic prints the authorized_keys line of a key, derived from the private key (SA-5), or writes it as a
// .pub file.
func sshKeyPublic(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key public", "<item> [--vault V] [--out FILE.pub]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	out := fs.String("out", "", "write the line to this file (0644) instead of printing it")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	_, k, _, err := openSSHItem(ctx, e, *vaultName, pos)
	if err != nil {
		return err
	}
	line := k.Key.AuthorizedKey(k.Comment) + "\n"
	if *out == "" {
		fmt.Fprintf(e.stdout, "%s", line)
		return nil
	}
	if err := checkTarget(*out); err != nil {
		return err
	}
	return os.WriteFile(*out, []byte(line), 0o644) //nolint:gosec // G306: a public key file
}

// sshKeyExport writes the private key in the OpenSSH format (with the item's passphrase, if any) after a
// confirmation (SA-17).
func sshKeyExport(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key export", "<item> [--vault V] [--out FILE] [--yes]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	out := fs.String("out", "", "write the key to this file (0600) instead of printing it")
	ok := fs.Bool("yes", false, "do not ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	p, k, pass, err := openSSHItem(ctx, e, *vaultName, pos)
	if err != nil {
		return err
	}
	if err := confirmExport(e, *ok, p.Title); err != nil {
		return err
	}
	text := k.Key.MarshalOpenSSH(k.Comment, []byte(pass))
	if *out == "" {
		fmt.Fprintf(e.stdout, "%s", text)
		return nil
	}
	if err := checkTarget(*out); err != nil {
		return err
	}
	return writeSecretFile(*out, []byte(text))
}

// confirmExport asks before a private key leaves the vault, unless --yes was given.
func confirmExport(e *env, ok bool, title string) error {
	if ok {
		return nil
	}
	if yes(e, fmt.Sprintf("Export the private key of %q? Whoever has the copy can use the key, and removing it "+
		"from the vault does not take it back. [y/N] ", title)) {
		return nil
	}
	return cliError("not exported")
}

// allowPrivateKeyFlag is the flag with which a script lets an SSH private key leave the vault without a question.
const allowPrivateKeyFlag = "allow-private-key"

// allowPrivateKeyUsage documents the flag as dangerous (docs/cli.md).
const allowPrivateKeyUsage = "DANGEROUS: print or hand out an SSH private key without asking (only for scripts " +
	"that need the key itself; the agent never needs it)"

// confirmPrivateKey asks before an SSH private key leaves the vault on another path than ssh-key export (S19,
// SA-17): item get --reveal, item diff --reveal, read, inject, run and share-link create. allowed is
// --allow-private-key. Without a terminal the question has no answer and the key is not handed out.
func confirmPrivateKey(e *env, allowed bool, what string) error {
	if allowed {
		return nil
	}
	if yes(e, fmt.Sprintf("%s contains an SSH private key. Whoever has a copy can use the key, and removing it "+
		"from the vault does not take it back. Hand it out? [y/N] ", what)) {
		return nil
	}
	return cliError("SSH private key not handed out (confirm at the prompt; scripts: --" + allowPrivateKeyFlag + ")")
}

// privateKeyAmong reports whether one of values is the value of an ssh-private-key field (S19): a value is checked,
// not a field name, so a label, a kind or a "value" label that selects the key counts as well. Field values are
// never empty (items refuses them), so an empty value in values matches nothing.
func privateKeyAmong(fields []items.Field, values ...string) bool {
	for _, f := range fields {
		if f.Kind != items.KindSSHPrivateKey {
			continue
		}
		if slices.Contains(values, f.Value) {
			return true
		}
	}
	return false
}
