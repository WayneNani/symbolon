package main

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
)

// Share links to people outside the instance (spec/08, docs/cli.md): create encrypts a copy of an item's fields or
// of a text, uploads meta, ciphertext and verifier and prints the link once; list and revoke manage the account's
// shares at the server. The link key and the password are never stored.

// shareLinkDefaults: 7 days, one view (konzept 7.8).
const (
	defaultShareLifetime = "7d"
	defaultShareViews    = 1
	// minSharePassword is the length below which create warns (spec/08 §3); the format enforces no strength.
	minSharePassword = 10
)

func cmdShareLink(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("share-link create|list|revoke")
	}
	switch args[0] {
	case "create":
		return shareLinkCreate(ctx, e, args[1:])
	case "list":
		return shareLinkList(ctx, e, args[1:])
	case "revoke":
		return shareLinkRevoke(ctx, e, args[1:])
	}
	return usageErr("share-link create|list|revoke")
}

// parseLifetime parses 90m, 72h or 7d; the result is 1 minute … 30 days.
func parseLifetime(s string) (uint64, error) {
	text := s
	days := false
	if d, ok := strings.CutSuffix(s, "d"); ok {
		text, days = d+"h", true
	}
	dur, err := time.ParseDuration(text)
	if err != nil {
		return 0, usageErr("invalid --expires %q (e.g. 2h, 7d)", s)
	}
	if days {
		dur *= 24
	}
	if dur < time.Minute {
		return 0, usageErr("--expires must be between 1m and 30d")
	}
	if dur > sharelink.MaxLifetime*time.Second {
		return 0, usageErr("--expires must be between 1m and 30d")
	}
	return uint64(dur / time.Second), nil
}

func shareLinkCreate(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "share-link create", "(<item> [--vault V] [--field NAME]... | --text) [--title T] [--expires 7d] "+
		"[--views 1] [--password] [--email ADDRESS] [--"+allowPrivateKeyFlag+"]")
	vault := fs.String("vault", "", "vault of the item (default: the personal vault)")
	var only multi
	fs.Var(&only, "field", "share only this field of the item (repeatable; 'totp' shares the TOTP secret)")
	text := fs.Bool("text", false, "share a text read from stdin instead of an item")
	title := fs.String("title", "", "title shown to the recipient (default: the item's title, or \"Text\")")
	expires := fs.String("expires", defaultShareLifetime, "lifetime: 1m to 30d (e.g. 2h, 7d)")
	views := fs.Uint64("views", defaultShareViews, "how often the link may be opened (1 to 100)")
	password := fs.Bool("password", false, "ask for a password the recipient needs as well (send it on another channel)")
	email := fs.String("email", "", "the recipient confirms this address with a mailed code (server-enforced, spec/18 §10)")
	allowKey := fs.Bool(allowPrivateKeyFlag, false, allowPrivateKeyUsage)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	lifetime, err := parseLifetime(*expires)
	if err != nil {
		return err
	}
	if *views < 1 {
		return usageErr("--views must be between 1 and %d", sharelink.MaxViews)
	}
	if *views > sharelink.MaxViews {
		return usageErr("--views must be between 1 and %d", sharelink.MaxViews)
	}
	if len(pos) > 1 {
		return usageErr("name exactly one item, or use --text")
	}
	hasItem := len(pos) == 1
	if *text == hasItem {
		return usageErr("name exactly one item, or use --text")
	}
	if *text && len(only) > 0 {
		return usageErr("--field applies to items only")
	}
	address, err := linkEmail(*email)
	if err != nil {
		return err
	}
	pw, err := sharePassword(e, *password)
	if err != nil {
		return err
	}
	var c sharelink.Content
	var x *device
	var vaultID logs.ID
	if *text {
		if c, err = textContent(e, *title); err != nil {
			return err
		}
		if x, err = openDevice(ctx, e); err != nil {
			return err
		}
	} else {
		var p *items.Plain
		if x, vaultID, _, p, err = openItem(ctx, e, *vault, pos); err != nil {
			return err
		}
		if err := x.shareLinkPolicy(vaultID, pw != "", lifetime, *views); err != nil {
			return err // 13 PO-6
		}
		if c, err = itemContent(p, *title, only); err != nil {
			return err
		}
		if err := revealKey(e, *allowKey, p, linkValues(c)...); err != nil {
			return err
		}
	}
	if err := x.writable(); err != nil {
		return err
	}
	now := e.clock()
	s, err := sharelink.Create(c, sharelink.Options{Password: pw, Created: now, Expires: now + lifetime, MaxViews: *views,
		Email: address})
	if err != nil {
		return err
	}
	if err := x.conn.CreateShareLink(ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], s.Mail); err != nil {
		return mailRefused(err, address)
	}
	fmt.Fprintln(e.stdout, s.Link.URL(strings.TrimSuffix(x.f.Server, "/")))
	note := ""
	if pw != "" {
		note = "; the recipient also needs the password: send it on another channel (call, SMS)"
	}
	note += emailNote(address, "recipient")
	fmt.Fprintf(e.stderr, "Share link %s: valid until %s, at most %d view(s)%s. The link is shown only now.\n",
		shortID(s.Link.ID), time.Unix(int64(now+lifetime), 0).UTC().Format(time.RFC3339), *views, note) //nolint:gosec // G115: Unix seconds
	return nil
}

// sharePassword asks twice for the link password when wanted.
func sharePassword(e *env, wanted bool) (string, error) {
	if !wanted {
		return "", nil
	}
	pw, err := e.secret("Link password: ")
	if err != nil {
		return "", err
	}
	if pw == "" {
		return "", usageErr("the password is empty")
	}
	again, err := e.secret("Repeat the link password: ")
	if err != nil {
		return "", err
	}
	if again != pw {
		return "", cliError("the passwords differ")
	}
	if utf8.RuneCountInString(pw) < minSharePassword {
		fmt.Fprintf(e.stderr, "warning: a password shorter than %d characters can be guessed by whoever has the link "+
			"and the server's data\n", minSharePassword)
	}
	return pw, nil
}

// textContent reads the text to share from stdin (one concealed field).
func textContent(e *env, title string) (sharelink.Content, error) {
	b, err := io.ReadAll(io.LimitReader(e.reader(), sharelink.MaxValue+1))
	if err != nil {
		return sharelink.Content{}, err
	}
	if len(b) > sharelink.MaxValue {
		return sharelink.Content{}, cliError(fmt.Sprintf("the text is longer than %d bytes", sharelink.MaxValue))
	}
	if !utf8.Valid(b) {
		return sharelink.Content{}, cliError("the text is not valid UTF-8")
	}
	if title == "" {
		title = "Text"
	}
	value := norm.NFC.String(strings.TrimSuffix(string(b), "\n"))
	return sharelink.Content{Title: norm.NFC.String(title),
		Fields: []sharelink.Field{{Name: "Text", Value: value, Concealed: true}}}, nil
}

// itemContent copies an item's fields: URLs, fields (secret kinds concealed) and notes; the TOTP secret only when
// asked for with --field totp. only selects fields by name (case-insensitive).
func itemContent(p *items.Plain, title string, only []string) (sharelink.Content, error) {
	var all []sharelink.Field
	for _, u := range p.URLs {
		all = append(all, sharelink.Field{Name: "URL", Value: u})
	}
	for _, f := range p.Fields {
		name := f.Label
		if name == "" {
			name = f.Kind
		}
		all = append(all, sharelink.Field{Name: name, Value: f.Value, Concealed: items.SecretKind(f.Kind)})
	}
	if p.Notes != "" {
		all = append(all, sharelink.Field{Name: "Notes", Value: p.Notes, Concealed: true})
	}
	totp := sharelink.Field{}
	if p.TOTP != nil {
		totp = sharelink.Field{Name: "TOTP", Value: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(p.TOTP.Secret),
			Concealed: true}
	}
	fields := all
	if len(only) > 0 {
		fields = nil
		for _, name := range only {
			f, ok := pickField(append(all, totp), name)
			if !ok {
				return sharelink.Content{}, cliError("the item has no field " + name)
			}
			fields = append(fields, f)
		}
	}
	if len(fields) == 0 {
		return sharelink.Content{}, cliError("the item has no fields to share")
	}
	if title == "" {
		title = p.Title
	}
	return sharelink.Content{Title: norm.NFC.String(title), Fields: fields}, nil
}

func pickField(fields []sharelink.Field, name string) (sharelink.Field, bool) {
	for _, f := range fields {
		if f.Name != "" && strings.EqualFold(f.Name, name) {
			return f, true
		}
	}
	return sharelink.Field{}, false
}

func shareLinkList(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "share-link list", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("share-link list takes no arguments")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	links, err := x.conn.ListShareLinks(ctx)
	if err != nil {
		return err
	}
	if len(links) == 0 {
		fmt.Fprintln(e.stdout, "No share links.")
		return nil
	}
	fmt.Fprintf(e.stdout, "%-12s  %-8s  %-6s  %-6s  %-20s  %-20s  %s\n", "ID", "STATE", "VIEWS", "FAILED", "EXPIRES",
		"LAST VIEW", "EMAIL")
	for _, l := range links {
		last := "-"
		if n := len(l.Views); n > 0 {
			last = l.Views[n-1].UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(e.stdout, "%-12s  %-8s  %-6s  %-6d  %-20s  %-20s  %s\n", l.ID.String()[:12], l.State,
			fmt.Sprintf("%d/%d", len(l.Views), l.MaxViews), l.Failed, l.Expires.UTC().Format(time.RFC3339), last,
			emailColumn(l.Email, l.CodesSent, l.CodeFailures))
	}
	return nil
}

func shareLinkRevoke(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "share-link revoke", "<id>")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name one share link by at least 8 hex digits of its id (share-link list)")
	}
	if len(pos[0]) < 8 {
		return usageErr("name one share link by at least 8 hex digits of its id (share-link list)")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	links, err := x.conn.ListShareLinks(ctx)
	if err != nil {
		return err
	}
	prefix := strings.ToLower(pos[0])
	var found []logs.ID
	for _, l := range links {
		if strings.HasPrefix(l.ID.String(), prefix) {
			found = append(found, l.ID)
		}
	}
	switch len(found) {
	case 0:
		return cliError("no share link " + pos[0])
	case 1:
	default:
		return cliError("the id prefix " + pos[0] + " is ambiguous")
	}
	if err := x.conn.RevokeShareLink(ctx, found[0]); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Revoked share link %s. (A server that keeps copies cannot be stopped by this; the link "+
		"key never left your device.)\n", shortID(found[0]))
	return nil
}

// linkEmail checks the address of --email (spec/18 MC-3); "" means no email confirmation.
func linkEmail(address string) (string, error) {
	if address == "" {
		return "", nil
	}
	a, err := mailconfirm.NormalizeAddress(strings.TrimSpace(address))
	if err != nil {
		return "", usageErr("--email: %q is not an address the mailer accepts (ASCII local@domain)", address)
	}
	return a, nil
}

// mailRefused explains a refused link with email: the server has no email confirmation (FailedPrecondition, MC-16).
func mailRefused(err error, address string) error {
	if address == "" {
		return err
	}
	if !errors.Is(err, sync.ErrSequence) {
		return err
	}
	return cliError("the server does not offer email confirmation (SYMBOLON_MAIL_CONFIRM and symbolon-mailer); " +
		"create the link without --email")
}

// emailNote is the reminder for a link with email (spec/18 MC-15): the code goes to that mailbox, so the link must
// travel another way.
func emailNote(address, who string) string {
	if address == "" {
		return ""
	}
	return "; the " + who + " must confirm " + address + " with a mailed code: do not send the link to that mailbox"
}

// emailColumn is the EMAIL column of the lists: "-" or codes sent and wrong codes.
func emailColumn(email bool, sent, wrong uint32) string {
	if !email {
		return "-"
	}
	return fmt.Sprintf("%d sent, %d wrong", sent, wrong)
}

// linkValues returns the values of the fields of a share link.
func linkValues(c sharelink.Content) []string {
	out := make([]string, 0, len(c.Fields))
	for _, f := range c.Fields {
		out = append(out, f.Value)
	}
	return out
}
