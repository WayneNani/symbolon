package main

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
)

// Request links (spec/18, docs/cli.md): someone without an account sends the user a secret through a link. create
// builds the terms, the sealed form and the state wrapped under AK, uploads them and prints the URL once; list and
// revoke manage the account's requests; inbox opens the pending submissions with the state and shows them as
// unconfirmed; accept imports one as a new item into the request's target vault and deletes it at the server;
// discard deletes one without importing. The link key and the password are never stored.

// requestLinkDefaults: 7 days, one submission (konzept 7.9).
const (
	defaultRequestLifetime    = "7d"
	defaultRequestSubmissions = 1
	// secretSuffix marks a concealed field in --field NAME:secret.
	secretSuffix = ":secret"
)

const requestLinkUsage = "request-link create|list|revoke|inbox|accept|discard"

func cmdRequestLink(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(requestLinkUsage)
	}
	switch args[0] {
	case "create":
		return requestLinkCreate(ctx, e, args[1:])
	case "list":
		return requestLinkList(ctx, e, args[1:])
	case "revoke":
		return requestLinkRevoke(ctx, e, args[1:])
	case "inbox":
		return requestLinkInbox(ctx, e, args[1:])
	case "accept":
		return requestLinkAccept(ctx, e, args[1:])
	case "discard":
		return requestLinkDiscard(ctx, e, args[1:])
	}
	return usageErr(requestLinkUsage)
}

// requestFields parses --field NAME or NAME:secret; without any field the request asks for one concealed "Secret".
func requestFields(specs []string) []requestlink.Field {
	if len(specs) == 0 {
		return []requestlink.Field{{Name: "Secret", Concealed: true}}
	}
	out := make([]requestlink.Field, 0, len(specs))
	for _, s := range specs {
		name, secret := strings.CutSuffix(s, secretSuffix)
		out = append(out, requestlink.Field{Name: norm.NFC.String(name), Concealed: secret})
	}
	return out
}

func requestLinkCreate(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "request-link create", "--purpose TEXT [--field NAME[:secret]]... [--vault V] [--expires 7d] "+
		"[--submissions 1] [--password] [--email ADDRESS]")
	purpose := fs.String("purpose", "", "what you ask for; shown to the submitter")
	var fields multi
	fs.Var(&fields, "field", "a field the submitter fills in; NAME:secret masks it (repeatable; default: one secret field)")
	vault := fs.String("vault", "", "target vault for accepted submissions (default: the personal vault)")
	expires := fs.String("expires", defaultRequestLifetime, "lifetime: 1m to 30d (e.g. 2h, 7d)")
	limit := fs.Uint64("submissions", defaultRequestSubmissions, "how many submissions the link accepts (1 to 10)")
	password := fs.Bool("password", false, "ask for a password the submitter needs as well (send it on another channel)")
	email := fs.String("email", "", "the submitter confirms this address with a mailed code (server-enforced, spec/18 §10)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("request-link create takes no arguments")
	}
	if *purpose == "" {
		return usageErr("request-link create needs --purpose")
	}
	lifetime, err := parseLifetime(*expires)
	if err != nil {
		return err
	}
	if *limit < 1 {
		return usageErr("--submissions must be between 1 and %d", requestlink.MaxSubmissions)
	}
	if *limit > requestlink.MaxSubmissions {
		return usageErr("--submissions must be between 1 and %d", requestlink.MaxSubmissions)
	}
	address, err := linkEmail(*email)
	if err != nil {
		return err
	}
	pw, err := sharePassword(e, *password)
	if err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	target, err := x.resolveVault(*vault)
	if err != nil {
		return err
	}
	now := e.clock()
	r, err := requestlink.Create(requestlink.Options{Purpose: norm.NFC.String(*purpose), Fields: requestFields(fields),
		Password: pw, Created: now, Expires: now + lifetime, MaxSubmissions: *limit, Vault: target, Email: address},
		requestlink.Owner{Account: x.d.Log().Account(), AK: x.d.AK(), Epoch: x.d.AKEpoch()})
	if err != nil {
		return err
	}
	if err := x.conn.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, r.Mail); err != nil {
		return mailRefused(err, address)
	}
	fmt.Fprintln(e.stdout, r.Link.URL(strings.TrimSuffix(x.f.Server, "/")))
	note := ""
	if pw != "" {
		note = "; the submitter also needs the password: send it on another channel (call, SMS)"
	}
	note += emailNote(address, "submitter")
	fmt.Fprintf(e.stderr, "Request link %s into %s: open until %s, at most %d submission(s)%s. The link is shown only "+
		"now. Submissions are not authenticated: anyone with the link can send something.\n", shortID(r.Link.ID),
		x.vaultName(target), time.Unix(int64(now+lifetime), 0).UTC().Format(time.RFC3339), *limit, note) //nolint:gosec // G115: Unix seconds
	return nil
}

func requestLinkList(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "request-link list", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("request-link list takes no arguments")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	links, err := x.conn.ListRequestLinks(ctx)
	if err != nil {
		return err
	}
	if len(links) == 0 {
		fmt.Fprintln(e.stdout, "No request links.")
		return nil
	}
	fmt.Fprintf(e.stdout, "%-12s  %-8s  %-9s  %-7s  %-6s  %-20s  %s\n", "ID", "STATE", "SUBMITTED", "PENDING", "FAILED",
		"EXPIRES", "EMAIL")
	for _, l := range links {
		fmt.Fprintf(e.stdout, "%-12s  %-8s  %-9s  %-7d  %-6d  %-20s  %s\n", l.ID.String()[:12], l.State,
			fmt.Sprintf("%d/%d", l.Submissions, l.MaxSubmissions), l.Pending, l.Failed, l.Expires.UTC().Format(time.RFC3339),
			emailColumn(l.Email, l.CodesSent, l.CodeFailures))
	}
	return nil
}

// findRequest resolves an id prefix of at least 8 hex digits among the account's requests.
func (x *device) findRequest(ctx context.Context, prefix string) (logs.ID, error) {
	if len(prefix) < 8 {
		return logs.ID{}, usageErr("name one request link by at least 8 hex digits of its id (request-link list)")
	}
	links, err := x.conn.ListRequestLinks(ctx)
	if err != nil {
		return logs.ID{}, err
	}
	var found []logs.ID
	for _, l := range links {
		if strings.HasPrefix(l.ID.String(), strings.ToLower(prefix)) {
			found = append(found, l.ID)
		}
	}
	switch len(found) {
	case 0:
		return logs.ID{}, cliError("no request link " + prefix)
	case 1:
		return found[0], nil
	}
	return logs.ID{}, cliError("the id prefix " + prefix + " is ambiguous")
}

func requestLinkRevoke(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "request-link revoke", "<id>")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name one request link by at least 8 hex digits of its id (request-link list)")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	id, err := x.findRequest(ctx, pos[0])
	if err != nil {
		return err
	}
	if err := x.conn.RevokeRequestLink(ctx, id); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Revoked request link %s. Pending submissions stay in the inbox. (A server that keeps "+
		"copies cannot be stopped by this; it still cannot read submissions.)\n", shortID(id))
	return nil
}

// openedRequest is a request's inbox as the requester's device opened it.
type openedRequest struct {
	id    logs.ID
	in    *requestlink.Inbox
	subs  []client.RequestSubmission
	vault logs.ID
}

// openRequest reads the inbox of a request from the server and opens its state with the account key (18 §5).
func (x *device) openRequest(ctx context.Context, id logs.ID) (*openedRequest, error) {
	state, subs, err := x.conn.RequestInbox(ctx, id)
	if err != nil {
		return nil, err
	}
	in, err := requestlink.OpenState(state, id, x.d.Log().Account(), x.d.AKOf)
	if err != nil {
		return nil, err
	}
	return &openedRequest{id: id, in: in, subs: subs, vault: in.Vault()}, nil
}

// printSubmission shows one submission: unconfirmed, concealed values masked unless reveal; a damaged one says so.
// dup names an earlier submission with the same encapsulated key (a replay by the server, 18 §6).
func printSubmission(e *env, r *openedRequest, s client.RequestSubmission, dup uint32, reveal bool) {
	fmt.Fprintf(e.stdout, "  #%d  received %s (unconfirmed: anyone with the link could have sent this)\n", s.Seq,
		s.Received.UTC().Format(time.RFC3339))
	if dup != 0 {
		fmt.Fprintf(e.stdout, "      duplicate of #%d (the server replayed a submission)\n", dup)
	}
	values, err := r.in.Open(s.Enc, s.Ct)
	if err != nil {
		fmt.Fprintln(e.stdout, "      damaged: it cannot be opened; discard it")
		return
	}
	for i, f := range r.in.Form().Fields {
		v := values[i]
		if f.Concealed {
			if !reveal {
				v = "•••••••• (--reveal)"
			}
		}
		fmt.Fprintf(e.stdout, "      %s: %s\n", f.Name, displaySafe(v))
	}
}

// displaySafe makes a submitted value safe for the terminal: a submitter is not authenticated (RL-3), so control
// characters (terminal escape sequences) and bidirectional formatting characters (which reorder what is shown) are
// printed as \uXXXX; line breaks and tabs stay. The imported item keeps the value unchanged.
func displaySafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unsafeRune(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// unsafeRune reports a control character other than line break and tab, or a bidirectional formatting character.
func unsafeRune(r rune) bool {
	if r == '\n' {
		return false
	}
	if r == '\t' {
		return false
	}
	if unicode.IsControl(r) {
		return true
	}
	return unicode.Is(unicode.Bidi_Control, r)
}

// duplicates maps each submission's seq to the seq of an earlier one with the same encapsulated key, or 0.
func duplicates(subs []client.RequestSubmission) map[uint32]uint32 {
	out := map[uint32]uint32{}
	for i, s := range subs {
		for _, t := range subs[:i] {
			if bytes.Equal(s.Enc, t.Enc) {
				out[s.Seq] = t.Seq
				break
			}
		}
	}
	return out
}

func requestLinkInbox(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "request-link inbox", "[<id>] [--reveal]")
	reveal := fs.Bool("reveal", false, "show concealed values")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageErr("name at most one request link")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	var ids []logs.ID
	if len(pos) == 1 {
		id, err := x.findRequest(ctx, pos[0])
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if len(pos) == 0 {
		links, err := x.conn.ListRequestLinks(ctx)
		if err != nil {
			return err
		}
		for _, l := range links {
			if l.Pending > 0 {
				ids = append(ids, l.ID)
			}
		}
	}
	shown := 0
	for _, id := range ids {
		r, err := x.openRequest(ctx, id)
		if err != nil {
			return err
		}
		if len(r.subs) == 0 {
			continue
		}
		shown++
		fmt.Fprintf(e.stdout, "Request %s %q → %s\n", shortID(id), r.in.Form().Purpose, x.vaultName(r.vault))
		dups := duplicates(r.subs)
		for _, s := range r.subs {
			printSubmission(e, r, s, dups[s.Seq], *reveal)
		}
	}
	if shown == 0 {
		fmt.Fprintln(e.stdout, "No pending submissions.")
	}
	return nil
}

// submissionArg parses <id>/<seq>: an id prefix of at least 8 hex digits and a submission number 1…10.
func submissionArg(s string) (string, uint32, error) {
	prefix, n, ok := strings.Cut(s, "/")
	if !ok {
		return "", 0, usageErr("name a submission as <id>/<number> (request-link inbox)")
	}
	seq, err := strconv.ParseUint(n, 10, 32)
	if err != nil {
		return "", 0, usageErr("name a submission as <id>/<number> (request-link inbox)")
	}
	if seq < 1 {
		return "", 0, usageErr("submission numbers are 1 to %d", requestlink.MaxSubmissions)
	}
	if seq > requestlink.MaxSubmissions {
		return "", 0, usageErr("submission numbers are 1 to %d", requestlink.MaxSubmissions)
	}
	return prefix, uint32(seq), nil
}

// findSubmission opens the request of an <id>/<seq> argument and returns it with the submission.
func (x *device) findSubmission(ctx context.Context, arg string) (*openedRequest, client.RequestSubmission, error) {
	prefix, seq, err := submissionArg(arg)
	if err != nil {
		return nil, client.RequestSubmission{}, err
	}
	id, err := x.findRequest(ctx, prefix)
	if err != nil {
		return nil, client.RequestSubmission{}, err
	}
	r, err := x.openRequest(ctx, id)
	if err != nil {
		return nil, client.RequestSubmission{}, err
	}
	for _, s := range r.subs {
		if s.Seq == seq {
			return r, s, nil
		}
	}
	return nil, client.RequestSubmission{}, cliError(fmt.Sprintf("request link %s has no pending submission #%d",
		shortID(id), seq))
}

// submissionItem builds the item of an accepted submission: a login titled after the purpose (or title), one field
// per non-empty value (concealed fields hidden), and a note on where it came from.
func submissionItem(r *openedRequest, s client.RequestSubmission, values []string, title string) *items.Plain {
	if title == "" {
		title = r.in.Form().Purpose
	}
	p := &items.Plain{Type: items.TypeLogin, Title: norm.NFC.String(title),
		Notes: fmt.Sprintf("Received through request link %s on %s. The sender is not confirmed.", shortID(r.id),
			s.Received.UTC().Format(time.RFC3339))}
	for i, f := range r.in.Form().Fields {
		if values[i] == "" {
			continue
		}
		kind := items.KindText
		if f.Concealed {
			kind = items.KindHidden
		}
		p.Fields = append(p.Fields, items.Field{Kind: kind, Label: f.Name, Value: values[i]})
	}
	return p
}

func requestLinkAccept(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "request-link accept", "<id>/<number> [--title T] [--reveal] [--yes]")
	title := fs.String("title", "", "title of the new item (default: the request's purpose)")
	reveal := fs.Bool("reveal", false, "show concealed values before importing")
	ok := fs.Bool("yes", false, "import without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name one submission as <id>/<number> (request-link inbox)")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	r, s, err := x.findSubmission(ctx, pos[0])
	if err != nil {
		return err
	}
	values, err := r.in.Open(s.Enc, s.Ct)
	if err != nil {
		return cliError("the submission is damaged and cannot be imported; discard it")
	}
	p := submissionItem(r, s, values, *title)
	if _, _, err := x.findItem(r.vault, p.Title); err == nil {
		return cliError("an item titled " + p.Title + " exists in " + x.vaultName(r.vault) + "; choose another with --title")
	}
	fmt.Fprintf(e.stdout, "Request %s %q\n", shortID(r.id), r.in.Form().Purpose)
	printSubmission(e, r, s, 0, *reveal)
	if !*ok {
		if !yes(e, fmt.Sprintf("Import it as the new item %q into %s? Check important values on another channel "+
			"first. [y/N] ", p.Title, x.vaultName(r.vault))) {
			return cliError("not imported")
		}
	}
	item := logs.NewID()
	if err := x.writeItem(ctx, r.vault, item, p); err != nil {
		return err
	}
	if err := x.conn.DeleteRequestSubmission(ctx, r.id, s.Seq); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Imported %q (%s) into %s and deleted the submission at the server.\n", p.Title, shortID(item),
		x.vaultName(r.vault))
	return nil
}

func requestLinkDiscard(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "request-link discard", "<id>/<number> [--yes]")
	ok := fs.Bool("yes", false, "discard without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name one submission as <id>/<number> (request-link inbox)")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	r, s, err := x.findSubmission(ctx, pos[0])
	if err != nil {
		return err
	}
	if !*ok {
		if !yes(e, fmt.Sprintf("Delete submission #%d of request %s without importing it? It cannot be restored. [y/N] ",
			s.Seq, shortID(r.id))) {
			return cliError("not discarded")
		}
	}
	if err := x.conn.DeleteRequestSubmission(ctx, r.id, s.Seq); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Discarded submission #%d of request %s.\n", s.Seq, shortID(r.id))
	return nil
}
