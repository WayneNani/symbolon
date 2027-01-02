package main

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// itemTypes are the types `item add` creates in phase 1.
var itemTypes = []string{items.TypeLogin, items.TypeNote, items.TypeAPIKey, items.TypeSSHKey}

// itemFlags are the content flags of item add and item edit. Secret values are never flags: --password, --key,
// --secret, --passphrase and --totp only ask for the value at a hidden prompt.
type itemFlags struct {
	vault, title, username, privateKey, publicKey  string
	urls, tags                                     multi
	password, key, secret, passphrase, totp, notes bool
	generate                                       int
	signIn                                         []items.SignIn
}

func (f *itemFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.vault, "vault", "", "vault name (default: the personal vault)")
	fs.StringVar(&f.title, "title", "", "title (for secrets vaults: the secret's name, e.g. DB_PASSWORD)")
	fs.StringVar(&f.username, "username", "", "user name")
	fs.StringVar(&f.privateKey, "private-key", "", "file with the SSH private key (ssh-key)")
	fs.StringVar(&f.publicKey, "public-key", "", "file with the SSH public key (ssh-key)")
	fs.Var(&f.urls, "url", "URL (repeatable; edit replaces all)")
	fs.Func("tag", "tag (repeatable; edit replaces all)", func(s string) error {
		if strings.HasPrefix(strings.TrimSpace(s), items.RecordTag) {
			return errRecordTag
		}
		return f.tags.Set(s)
	})
	fs.Func("signin", "way to sign in outside the item, KIND or KIND=PLACE, e.g. security-key=\"YubiKey A\" (repeatable; edit replaces "+
		"all; kinds: "+strings.Join(items.SignInKinds, ", ")+")", f.addSignIn)
	fs.BoolVar(&f.password, "password", false, "ask for a password at a hidden prompt")
	fs.BoolVar(&f.key, "key", false, "ask for the API key at a hidden prompt (api-key)")
	fs.BoolVar(&f.secret, "secret", false, "ask for the API secret at a hidden prompt (api-key)")
	fs.BoolVar(&f.passphrase, "passphrase", false, "ask for the key passphrase at a hidden prompt (ssh-key)")
	fs.BoolVar(&f.totp, "totp", false, "ask for a TOTP secret (base32) at a hidden prompt")
	fs.BoolVar(&f.notes, "notes", false, "read the notes from stdin until end of input")
	fs.IntVar(&f.generate, "generate", 0, "generate a random password of this length instead of asking")
}

// addSignIn reads a --signin flag.
func (f *itemFlags) addSignIn(s string) error {
	kind, where, _ := strings.Cut(s, "=")
	if !slices.Contains(items.SignInKinds, kind) {
		return usageErr("unknown way to sign in %q (%s)", kind, strings.Join(items.SignInKinds, ", "))
	}
	f.signIn = append(f.signIn, items.SignIn{Kind: kind, Where: norm.NFC.String(strings.TrimSpace(where))})
	return nil
}

// errRecordTag refuses a tag that would turn an item into a directory record: lists and the export would hide it, and
// this CLI could take it for a vault, org, group or contact (04 IT-15).
const errRecordTag cliError = "tags that begin with " + items.RecordTag + " are reserved for Symbolon's own records"

// itemUsage lists the item subcommands.
const itemUsage = "item add|get|list|edit|rm|attach|detach|attachments|download|history|diff|restore"

// cmdItem dispatches the item subcommands.
func cmdItem(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(itemUsage)
	}
	switch args[0] {
	case "add":
		return itemAdd(ctx, e, args[1:])
	case "get":
		return itemGet(ctx, e, args[1:])
	case "list":
		return itemList(ctx, e, args[1:])
	case "edit":
		return itemEdit(ctx, e, args[1:])
	case "rm":
		return itemRm(ctx, e, args[1:])
	case "attach":
		return itemAttach(ctx, e, args[1:])
	case "detach":
		return itemDetach(ctx, e, args[1:])
	case "attachments":
		return itemAttachments(ctx, e, args[1:])
	case "download":
		return itemDownload(ctx, e, args[1:])
	case "history":
		return itemHistory(ctx, e, args[1:])
	case "diff":
		return itemDiff(ctx, e, args[1:])
	case "restore":
		return itemRestore(ctx, e, args[1:])
	}
	return usageErr(itemUsage)
}

func itemAdd(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item add", "--type login|note|api-key|ssh-key --title TITLE [flags]")
	typ := fs.String("type", items.TypeLogin, "item type: login, note, api-key, ssh-key")
	var f itemFlags
	f.register(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if !slices.Contains(itemTypes, *typ) {
		return usageErr("unknown item type %q (login, note, api-key, ssh-key)", *typ)
	}
	if f.title == "" {
		return usageErr("item add needs --title")
	}
	p := &items.Plain{Type: *typ}
	if err := f.apply(e, p); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vault, err := x.resolveVault(f.vault)
	if err != nil {
		return err
	}
	if _, _, err := x.findItem(vault, p.Title); err == nil {
		return cliError("an item titled " + p.Title + " exists; use 'item edit'")
	}
	p.StampPassword(nil, e.clock())
	id := logs.NewID()
	if err := x.writeItem(ctx, vault, id, p); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Added %s %q (%s).\n", p.Type, p.Title, shortID(id))
	return nil
}

// apply sets the plaintext fields given by the flags (prompting for secrets). Field values replace existing fields
// of the same kind.
func (f *itemFlags) apply(e *env, p *items.Plain) error {
	if f.title != "" {
		p.Title = norm.NFC.String(f.title)
	}
	if len(f.urls) > 0 {
		p.URLs = nfcAll(f.urls)
	}
	if len(f.tags) > 0 {
		p.Tags = nfcAll(f.tags)
	}
	if len(f.signIn) > 0 {
		if p.Type != items.TypeLogin {
			return usageErr("--signin is for logins")
		}
		p.SignIn = f.signIn
	}
	if f.username != "" {
		setField(p, items.KindUsername, norm.NFC.String(f.username))
	}
	if err := f.applySecrets(e, p); err != nil {
		return err
	}
	if err := f.applyFiles(p); err != nil {
		return err
	}
	if f.notes {
		var b []byte
		err := e.unlocked(func() (err error) {
			b, err = io.ReadAll(io.LimitReader(e.reader(), items.MaxPadded))
			return err
		})
		if err != nil {
			return err
		}
		p.Notes = norm.NFC.String(strings.TrimRight(string(b), "\n"))
	}
	return nil
}

func (f *itemFlags) applySecrets(e *env, p *items.Plain) error {
	if f.generate > 0 {
		pw, err := generatePassword(f.generate)
		if err != nil {
			return err
		}
		setField(p, items.KindPassword, pw)
	}
	prompts := []struct {
		on    bool
		kind  string
		label string
	}{
		{f.password && f.generate == 0, items.KindPassword, "Password: "},
		{f.key, items.KindAPIKey, "API key: "},
		{f.secret, items.KindAPISecret, "API secret: "},
		{f.passphrase, items.KindPassphrase, "Passphrase: "},
	}
	for _, q := range prompts {
		if !q.on {
			continue
		}
		v, err := e.secret(q.label)
		if err != nil {
			return err
		}
		setField(p, q.kind, norm.NFC.String(v))
	}
	if f.totp {
		v, err := e.secret("TOTP secret (base32): ")
		if err != nil {
			return err
		}
		s := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(v))
		b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(s, "="))
		if err != nil || len(b) == 0 {
			return usageErr("the TOTP secret is not valid base32")
		}
		p.TOTP = &items.TOTP{Secret: b}
	}
	return nil
}

func (f *itemFlags) applyFiles(p *items.Plain) error {
	files := []struct{ path, kind string }{{f.privateKey, items.KindSSHPrivateKey}, {f.publicKey, items.KindSSHPublicKey}}
	for _, fl := range files {
		if fl.path == "" {
			continue
		}
		b, err := os.ReadFile(fl.path)
		if err != nil {
			return err
		}
		setField(p, fl.kind, norm.NFC.String(strings.TrimRight(string(b), "\n")))
	}
	return nil
}

func nfcAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, norm.NFC.String(s))
	}
	return out
}

// setField replaces the first field of a kind or appends one.
func setField(p *items.Plain, kind, value string) {
	for i := range p.Fields {
		if p.Fields[i].Kind == kind {
			p.Fields[i].Value = value
			return
		}
	}
	p.Fields = append(p.Fields, items.Field{Kind: kind, Value: value})
}

// passwordAlphabet is the generator alphabet (letters, digits, symbols without quotes and backslash).
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&()*+,-./:;<=>?@[]^_{|}~"

// generatePassword returns a uniformly random password of n characters (crypto/rand).
func generatePassword(n int) (string, error) {
	if n < 8 || n > 256 {
		return "", usageErr("--generate takes a length between 8 and 256")
	}
	var b strings.Builder
	max := big.NewInt(int64(len(passwordAlphabet)))
	for range n {
		i, _ := rand.Int(rand.Reader, max) // crypto/rand never fails (Go >= 1.24) and max > 0
		b.WriteByte(passwordAlphabet[i.Int64()])
	}
	return b.String(), nil
}

// findItem finds a live item of a vault by exact title or by an id prefix of at least 4 hex digits.
func (x *device) findItem(vault logs.ID, name string) (logs.ID, *items.Plain, error) {
	es, err := x.entries(vault)
	if err != nil {
		return logs.ID{}, nil, err
	}
	var hits []entry
	for _, en := range es {
		if !listed(en.plain) {
			continue
		}
		if en.plain.Title == name {
			hits = append(hits, en)
		}
	}
	if len(hits) == 0 && len(name) >= 4 {
		for _, en := range es {
			if !listed(en.plain) {
				continue
			}
			if strings.HasPrefix(en.id.String(), strings.ToLower(name)) {
				hits = append(hits, en)
			}
		}
	}
	switch len(hits) {
	case 0:
		return logs.ID{}, nil, cliError("no item " + name)
	case 1:
		return hits[0].id, hits[0].plain, nil
	}
	return logs.ID{}, nil, usageErr("%q matches %d items; use the id", name, len(hits))
}

// openItem opens the device and finds an item named by the first positional argument.
func openItem(ctx context.Context, e *env, vaultName string, pos []string) (*device, logs.ID, logs.ID, *items.Plain,
	error) {
	if len(pos) != 1 {
		return nil, logs.ID{}, logs.ID{}, nil, usageErr("name exactly one item (title or id)")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return nil, logs.ID{}, logs.ID{}, nil, err
	}
	vault, err := x.resolveVault(vaultName)
	if err != nil {
		return nil, logs.ID{}, logs.ID{}, nil, err
	}
	id, p, err := x.findItem(vault, pos[0])
	if err != nil {
		return nil, logs.ID{}, logs.ID{}, nil, err
	}
	return x, vault, id, p, nil
}

func itemGet(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item get", "<item> [--vault V] [--reveal [--"+allowPrivateKeyFlag+"]] [--field NAME]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	reveal := fs.Bool("reveal", false, "show secret values (an SSH private key only after a confirmation)")
	allowKey := fs.Bool(allowPrivateKeyFlag, false, allowPrivateKeyUsage)
	field := fs.String("field", "", "print only this field's value (label, kind, 'username', 'url', 'notes'); needs --reveal for secrets")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	_, _, id, p, err := openItem(ctx, e, *vault, pos)
	if err != nil {
		return err
	}
	if *field != "" {
		v, secret, ok := fieldValue(p, *field)
		if !ok {
			return cliError("the item has no field " + *field)
		}
		if secret && !*reveal {
			return usageErr("field %q is secret; add --reveal to print it", *field)
		}
		if err := revealKey(e, *allowKey, p, v); err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, v)
		return nil
	}
	if *reveal {
		if err := revealKey(e, *allowKey, p, fieldValues(p)...); err != nil {
			return err
		}
	}
	printItem(e.stdout, id, p, *reveal)
	return nil
}

// revealKey asks before one of values, which are about to be printed, is an SSH private key of p (S19).
func revealKey(e *env, allowed bool, p *items.Plain, values ...string) error {
	if !privateKeyAmong(p.Fields, values...) {
		return nil
	}
	return confirmPrivateKey(e, allowed, fmt.Sprintf("%q", p.Title))
}

// fieldValues returns the values of all fields of p.
func fieldValues(p *items.Plain) []string {
	out := make([]string, 0, len(p.Fields))
	for _, f := range p.Fields {
		out = append(out, f.Value)
	}
	return out
}

// fieldValue returns a named value of an item and whether it is secret.
func fieldValue(p *items.Plain, name string) (string, bool, bool) {
	switch name {
	case "title":
		return p.Title, false, true
	case "url":
		if len(p.URLs) == 0 {
			return "", false, false
		}
		return p.URLs[0], false, true
	case "notes":
		return p.Notes, true, p.Notes != ""
	}
	for _, f := range p.Fields {
		if f.Label == name {
			return f.Value, items.SecretKind(f.Kind), true
		}
	}
	for _, f := range p.Fields {
		if f.Kind == name {
			return f.Value, items.SecretKind(f.Kind), true
		}
	}
	return "", false, false
}

const masked = "********"

func printItem(w io.Writer, id logs.ID, p *items.Plain, reveal bool) {
	fmt.Fprintf(w, "Title:    %s\nType:     %s\nID:       %s\n", oneLine(p.Title), oneLine(p.Type), id)
	for _, u := range p.URLs {
		fmt.Fprintf(w, "URL:      %s\n", oneLine(u))
	}
	for _, f := range p.Fields {
		name := f.Kind
		if f.Label != "" {
			name = f.Label
		}
		v := f.Value
		if items.SecretKind(f.Kind) && !reveal {
			v = masked
		}
		if strings.Contains(v, "\n") {
			v = "\n" + v
		}
		fmt.Fprintf(w, "%-9s %s\n", oneLine(name)+":", text.Display(v))
	}
	if p.TOTP != nil {
		fmt.Fprintln(w, "TOTP:     configured (symbolon totp)")
	}
	for _, s := range p.SignIn {
		fmt.Fprintf(w, "Sign-in:  %s\n", oneLine(strings.TrimSuffix(s.Kind+", "+s.Where, ", ")))
	}
	if len(p.Tags) > 0 {
		fmt.Fprintf(w, "Tags:     %s\n", oneLine(strings.Join(p.Tags, ", ")))
	}
	if p.Notes != "" {
		if reveal {
			fmt.Fprintf(w, "Notes:\n%s\n", text.Display(p.Notes))
		} else {
			fmt.Fprintf(w, "Notes:    %d lines (--reveal to show)\n", strings.Count(p.Notes, "\n")+1)
		}
	}
	if !reveal {
		fmt.Fprintln(w, "(secret values hidden; add --reveal to show them)")
	}
}

func itemList(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item list", "[--vault V] [--tag T] [--place P]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	tag := fs.String("tag", "", "only items with this tag; without --vault of every vault")
	place := fs.String("place", "", "only logins with a way to sign in at this place, e.g. a security key; without --vault of every vault")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	*tag, *place = norm.NFC.String(*tag), norm.NFC.String(*place)
	if *vaultName == "" && *tag+*place != "" {
		return x.findItems(*tag, *place)
	}
	vault, err := x.resolveVault(*vaultName)
	if err != nil {
		return err
	}
	es, err := x.entries(vault)
	if err != nil {
		return err
	}
	x.printItems(es, *tag, *place, "")
	return nil
}

// findItems lists the items of every vault with a tag or a place, each with the name of its vault.
func (x *device) findItems(tag, place string) error {
	ids, err := x.everyVault("list")
	if err != nil {
		return err
	}
	for _, v := range ids {
		es, err := x.entries(v)
		if policyRefused(err) {
			continue // as in the health report
		}
		if err != nil {
			return err
		}
		x.printItems(es, tag, place, "  ("+x.vaultName(v)+")")
	}
	return x.complete()
}

// printItems lists the items that have the tag and the place, if any; vault ends each line.
func (x *device) printItems(es []entry, tag, place, vault string) {
	line := func(en entry, typ, title string) {
		fmt.Fprintf(x.e.stdout, "%s  %-10s  %s%s\n", shortID(en.id), oneLine(typ), oneLine(title), vault)
	}
	for _, en := range es {
		switch {
		case !hasTagAndPlace(en.plain, tag, place):
		case en.plain == nil:
			line(en, "?", "(unsupported item)")
		case en.plain.IsTombstone(), devicelayer.IsRecord(en.plain), en.plain.InTrash():
		case !en.plain.Supported():
			line(en, en.plain.Type, "(unsupported item)")
		default:
			line(en, en.plain.Type, en.plain.Title)
		}
	}
}

func hasTagAndPlace(p *items.Plain, tag, place string) bool {
	if tag+place == "" {
		return true
	}
	if p == nil {
		return false
	}
	if tag != "" && !slices.Contains(p.Tags, tag) {
		return false
	}
	return place == "" || slices.ContainsFunc(p.SignIn, func(w items.SignIn) bool { return items.SamePlace(w.Where, place) })
}

func itemEdit(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item edit", "<item> [--vault V] [content flags]")
	var f itemFlags
	f.register(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	x, vault, id, p, err := openItem(ctx, e, f.vault, pos)
	if err != nil {
		return err
	}
	mine := *p
	mine.Fields = slices.Clone(p.Fields) // apply sets values in place
	if err := f.apply(e, &mine); err != nil {
		return err
	}
	now := e.clock()
	seen, _ := x.eng.VaultState(vault).Lookup(items.ID(id)) // p is its content
	var title string
	err = x.writeChecked(ctx, vault, id, seen, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := currentPlain(cur)
		if err != nil {
			return nil, err
		}
		q, err := mergeEdit(p, &mine, cp, f.parts())
		if err != nil {
			return nil, err
		}
		q.StampPassword(cp, now)
		q.Unchecked = false // the edit is the check of what the user saw (04 IT-18)
		title = q.Title
		return carryAttachments(k, cur, q)
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Updated %q (%s).\n", title, shortID(id))
	return nil
}

func itemRm(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item rm", "<item> [--vault V] [--purge] [--yes]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	purge := fs.Bool("purge", false, "delete for good instead of moving to the trash (cannot be undone)")
	ok := fs.Bool("yes", false, "do not ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	x, v, id, p, err := openItem(ctx, e, *vault, pos)
	if err != nil {
		return err
	}
	if *purge {
		return x.purgeItem(ctx, v, id, p, *ok)
	}
	return x.trashItem(ctx, v, id, p)
}

// cmdTOTP prints the current TOTP code of an item (RFC 6238).
func cmdTOTP(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "totp", "<item> [--vault V]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	_, _, _, p, err := openItem(ctx, e, *vault, pos)
	if err != nil {
		return err
	}
	if p.TOTP == nil {
		return cliError("the item has no TOTP configuration")
	}
	t := p.TOTP
	now := e.clock()
	code, err := crypto.TOTP(t.Secret, t.Algorithm, t.Digits, t.Period, now)
	if err != nil {
		return err
	}
	period := t.Period
	if period == 0 {
		period = 30
	}
	fmt.Fprintln(e.stdout, code)
	fmt.Fprintf(e.stderr, "valid for %d more seconds\n", period-now%period)
	return nil
}
