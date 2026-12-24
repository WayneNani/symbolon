package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/importworker"
)

// `symbolon import` (spec/11): the file is parsed by the sandboxed worker (import_worker.go); this process only
// reads the worker's stream under its limits, validates every item (IE-9), finds duplicates (IE-19) and writes.

const importUsage = "import <file> [--format auto|kdbx|1pux|bitwarden|csv|cxf|ppk|symbolon] [--vault V] [--dry-run] " +
	"[--key-file F] [--map prop=column,...] [--allow-duplicates] [--yes]"

// importBatch is the number of items written per head (04 SY-5: head records are at most 64 KiB).
const importBatch = 100

// streamLimits bound what the parent accepts from the worker (IE-5).
var streamLimits = importer.DefaultStreamLimits

type importFlags struct {
	format, vault, keyFile, mapping string
	dryRun, allowDup, yes           bool
}

func cmdImport(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "import", importUsage[len("import "):])
	var f importFlags
	fs.StringVar(&f.format, "format", importer.FormatAuto, "file format (auto detects it)")
	fs.StringVar(&f.vault, "vault", "", "target vault (default: the personal vault)")
	fs.StringVar(&f.keyFile, "key-file", "", "KeePass key file")
	fs.StringVar(&f.mapping, "map", "", "CSV columns: title=Name,username=Login,... (title, username, password, url, notes, totp, tags, folder, type)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "show what would be imported, write nothing")
	fs.BoolVar(&f.allowDup, "allow-duplicates", false, "import items with the same title, username and URL as an existing one")
	fs.BoolVar(&f.yes, "yes", false, "confirm an expensive key derivation of the file without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("%s", importUsage)
	}
	if f.format != importer.FormatAuto {
		if !slices.Contains(importer.Formats, f.format) {
			return usageErr("unknown format %q", f.format)
		}
	}
	m, err := parseMap(f.mapping)
	if err != nil {
		return err
	}
	res, level, err := importFile(ctx, e, pos[0], &f, m)
	if err != nil {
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
	plan, err := x.planImport(vault, res, f.allowDup)
	if err != nil {
		return err
	}
	printImport(e, res, plan, level, f.dryRun)
	if f.dryRun {
		return nil
	}
	if err := x.writable(); err != nil {
		return err
	}
	if err := x.writeImport(ctx, vault, plan.items); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Imported %d items into %s.\n", len(plan.items), x.vaultName(vault))
	return nil
}

// parseMap reads --map prop=column,... (column names may not contain commas).
func parseMap(s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	m := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, usageErr("--map takes prop=column pairs")
		}
		if !slices.Contains(importer.MapKeys, k) {
			return nil, usageErr("--map: unknown property %q", k)
		}
		m[k] = v
	}
	return m, nil
}

// importFile runs the worker until it returns a result: it asks for a password when the file needs one and for a
// confirmation of an expensive key derivation (IE-7).
func importFile(ctx context.Context, e *env, path string, f *importFlags, m map[string]string) (*importer.Result, string, error) {
	in, err := openRegular(path, importer.MaxInput)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = in.Close() }()
	var kf *os.File
	if f.keyFile != "" {
		if kf, err = openRegular(f.keyFile, importer.MaxKeyFile); err != nil {
			return nil, "", err
		}
		defer func() { _ = kf.Close() }()
	}
	format := f.format
	if format == importer.FormatAuto {
		head := make([]byte, importer.DetectSize)
		n, _ := io.ReadFull(in, head)
		format = importer.Detect(head[:n])
	}
	req := importworker.NewRequest(format)
	req.Map, req.KeyFile = m, kf != nil
	if format == importer.FormatKDBX {
		if err := askPassword(e, &req, "KeePass password (empty for a key file only): "); err != nil {
			return nil, "", err
		}
		req.UsePassword = req.UsePassword || kf == nil
	}
	for range 3 {
		sr, err := runWorkerProcess(ctx, in, kf, &req, streamLimits)
		if err != nil {
			return nil, "", err
		}
		var need *importer.NeedKDF
		switch {
		case sr.Err == nil:
			return sr.Result, sr.Isolation, nil
		case errors.Is(sr.Err, importer.ErrNeedPassword):
			if err := askPassword(e, &req, passwordPrompt(format)); err != nil {
				return nil, "", err
			}
			req.UsePassword = true
		case errors.As(sr.Err, &need):
			if err := confirmKDF(e, need.Cost, f.yes); err != nil {
				return nil, "", err
			}
			req.Allow(need.Cost)
		default:
			return nil, "", importError(format, sr.Err)
		}
	}
	return nil, "", cliError("the file still needs a password or a confirmation; giving up")
}

// passwordPrompt asks for the export code of an encrypted Symbolon export (05 EX-3), else for the file's password.
func passwordPrompt(format string) string {
	if format == importer.FormatSymbolon {
		return "Export code: "
	}
	return "Password of the file: "
}

// errExportCode: an encrypted export does not open with its code. Version 0.1 wrote exports that later versions do not
// read (spec/28 CM-5); from outside they look like a wrong code.
const errExportCode = cliError("the export code does not open this export: another code, a damaged file, or version " +
	"0.1 wrote it, whose format later versions do not read (then open it with 0.1: symbolon account export --open FILE " +
	"--out FILE.json, and import the JSON file)")

// importError names the export code where the file's password is the code of an encrypted Symbolon export.
func importError(format string, err error) error {
	if format == importer.FormatSymbolon {
		if errors.Is(err, importer.ErrPassword) {
			return errExportCode
		}
	}
	return err
}

// askPassword reads the file password at a hidden prompt.
func askPassword(e *env, req *workerRequest, prompt string) error {
	pw, err := e.secret(prompt)
	if err != nil {
		return err
	}
	req.Password = []byte(norm.NFC.String(pw))
	req.UsePassword = pw != ""
	return nil
}

// confirmKDF asks before an expensive key derivation (IE-7).
func confirmKDF(e *env, c importer.KDF, yes bool) error {
	cost := fmt.Sprintf("%s with %d iterations", c.Text(), c.Iterations) // never the worker's raw kind
	if c.Memory > 0 {
		cost += fmt.Sprintf(", %d MiB of memory and %d lanes", c.Memory>>10, c.Parallelism)
	}
	fmt.Fprintf(e.stderr, "The file asks for an expensive key derivation (%s). This may take minutes and much "+
		"memory.\n", cost)
	if yes {
		return nil
	}
	answer, err := e.line("Continue? [y/N] ")
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(answer), "y") {
		return cliError("not confirmed; nothing was imported")
	}
	return nil
}

// openRegular opens a regular file of at most limit bytes.
func openRegular(path string, limit int64) (*os.File, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	invariant(err) // fstat of an open file
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, usageErr("%s is not a regular file", path)
	}
	if st.Size() > limit {
		_ = f.Close()
		return nil, cliError(fmt.Sprintf("%s is larger than %d MiB", path, limit>>20))
	}
	return f, nil
}

// errWorker is the error of a worker that did not end with a complete, valid stream and exit status 0: it hit a
// resource limit (CPU time, memory, the timeout), crashed or broke the stream rules (IE-5, IE-6).
const errWorker cliError = "the import worker failed or hit a resource limit (CPU time, memory); nothing was imported"

// workerExe returns the path of the worker binary (the running executable).
var workerExe = os.Executable

// runWorkerProcess starts the worker on the file, sends the request and reads the stream (IE-1, IE-5).
func runWorkerProcess(ctx context.Context, in, keyFile *os.File, req *workerRequest, limits importer.StreamLimits,
) (*importer.StreamResult, error) {
	exe, err := workerExe()
	if err != nil {
		return nil, err
	}
	sr, err := importworker.Run(ctx, exe, in, keyFile, req, limits)
	if errors.Is(err, importworker.ErrWorker) {
		return nil, errWorker
	}
	return sr, err
}

// workerOutcome accepts the stream only if it was complete and valid and the worker exited with status 0.
func workerOutcome(sr *importer.StreamResult, readErr, waitErr error) (*importer.StreamResult, error) {
	sr, err := importworker.Outcome(sr, readErr, waitErr)
	if err != nil {
		return nil, errWorker
	}
	return sr, nil
}

// importPlan is what will be written and what not.
type importPlan struct {
	items      []importer.Item
	duplicates []string
}

// planImport drops duplicates of live items in the vault and of earlier items of the import (IE-19).
func (x *device) planImport(vault logs.ID, res *importer.Result, allowDup bool) (*importPlan, error) {
	es, err := x.entries(vault)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, en := range es {
		if listed(en.plain) {
			seen[dupKey(en.plain)] = true
		}
	}
	plan := &importPlan{}
	for _, it := range res.Items {
		k := dupKey(it.Plain)
		if seen[k] {
			if !allowDup {
				plan.duplicates = append(plan.duplicates, it.Plain.Title)
				continue
			}
		}
		seen[k] = true
		plan.items = append(plan.items, it)
	}
	return plan, nil
}

// dupKey is title, first username and first URL (IE-19).
func dupKey(p *items.Plain) string {
	url := ""
	if len(p.URLs) > 0 {
		url = p.URLs[0]
	}
	user := ""
	for _, f := range p.Fields {
		if f.Kind == items.KindUsername {
			user = f.Value
			break
		}
	}
	return p.Title + "\x00" + user + "\x00" + url
}

// printImport prints the summary (IE-19): counts, skips, duplicates, hints and the isolation level, never a value;
// a reduced level adds a warning (IE-3).
func printImport(e *env, res *importer.Result, plan *importPlan, level string, dry bool) {
	verb := "Importing"
	if dry {
		verb = "Dry run: would import"
	}
	counts := map[string]int{}
	atts := 0
	for _, it := range plan.items {
		counts[it.Plain.Type]++
		atts += len(it.Attachments)
	}
	var types []string
	for t, n := range counts {
		types = append(types, fmt.Sprintf("%d %s", n, t))
	}
	sort.Strings(types)
	fmt.Fprintf(e.stdout, "%s %d items (%s), %d attachments.\n", verb, len(plan.items), strings.Join(types, ", "), atts)
	for _, s := range res.Skips {
		what := "skipped"
		if s.Partial {
			what = "partly imported"
		}
		fmt.Fprintf(e.stdout, "  %s: %q: %s\n", what, s.Title, s.Code)
	}
	for _, d := range plan.duplicates {
		fmt.Fprintf(e.stdout, "  duplicate (not imported, --allow-duplicates imports it): %q\n", d)
	}
	for _, h := range res.Hints {
		hint := h.Code
		if h.Code == importer.HintLoad {
			hint += " " + quoteArg(h.Title)
		}
		fmt.Fprintf(e.stdout, "  hint: %q: %s\n", h.Title, hint)
	}
	fmt.Fprintf(e.stdout, "Parser isolation: %s.\n", level)
	if strings.HasPrefix(level, "reduced") {
		fmt.Fprintln(e.stderr, "symbolon: warning: the parser ran with reduced isolation (spec/11 IE-3); a file that "+
			"exploits a parser bug could have reached what is listed as not isolated")
	}
}

// quoteArg quotes a title for a shell command line.
func quoteArg(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// writeImport writes the items: those without attachments in batches of importBatch per head, the others one by
// one after their attachments were uploaded (IE-19, AT-6).
func (x *device) writeImport(ctx context.Context, vault logs.ID, list []importer.Item) error {
	now := x.e.clock()
	var batch []*items.Plain
	var unread devicelayer.Unread
	for _, it := range list {
		stampPassword(nil, it.Plain, now)
		if len(it.Attachments) > 0 {
			if err := unread.Next(x.writeWithAttachments(ctx, vault, it)); err != nil {
				return err
			}
			continue
		}
		batch = append(batch, it.Plain)
		if len(batch) == importBatch {
			if err := unread.Next(x.writeBatch(ctx, vault, batch)); err != nil {
				return err
			}
			batch = nil
		}
	}
	if len(batch) > 0 {
		return x.writeBatch(ctx, vault, batch) // it settles or repeats what was not read back
	}
	return unread.Err
}

// writeWithAttachments uploads the attachments of one new item and writes it.
func (x *device) writeWithAttachments(ctx context.Context, vault logs.ID, it importer.Item) error {
	return x.writeItemWith(ctx, vault, logs.NewID(), func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		p := *it.Plain
		p.Attachments = nil
		for _, a := range it.Attachments {
			ref, err := sync.UploadAttachment(ctx, x.conn, vault, k, a.Name, a.MediaType, uint64(len(a.Data)),
				bytes.NewReader(a.Data))
			if err != nil {
				return nil, err
			}
			p.Attachments = append(p.Attachments, *ref)
		}
		return &p, nil
	})
}

// writeBatch writes new items through one head. After a lost race (SY-3), and while the server or the new key of a
// rotation lags behind the log (05 RV-9), the vault is synced and the batch sealed again under fresh keys.
func (x *device) writeBatch(ctx context.Context, vault logs.ID, batch []*items.Plain) error {
	return x.layer().Write(ctx, vault, false, func() error { return x.tryBatch(ctx, vault, batch) })
}

func (x *device) tryBatch(ctx context.Context, vault logs.ID, batch []*items.Plain) error {
	if err := x.layer().PrepareWrite(ctx, vault); err != nil { // 05 RV-7: no new revision under the old key
		return err
	}
	pos, epoch := x.eng.Position(vault)
	tk, err := x.eng.Keys().TK(items.ID(vault), epoch)
	if err != nil {
		return err
	}
	st := x.eng.VaultState(vault)
	sealed := make([]*items.Sealed, 0, len(batch))
	for _, p := range batch {
		k := st.NextRevisionKey(items.ID(logs.NewID()))
		s, err := items.Seal(k, tk, x.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.eng.Author()}, p)
		if err != nil {
			return err
		}
		sealed = append(sealed, s)
	}
	step, err := x.eng.NextHead(vault, x.d.Identity(), sealed)
	if err != nil {
		return err
	}
	_, err = x.eng.WriteHead(ctx, vault, step, sealed)
	return err
}
