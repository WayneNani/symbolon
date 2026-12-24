package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/importworker"
)

// The import dialog of the desktop app (spec/11 IE-24, OI-103): the user picks a file in the system dialog, the app
// runs the worker of IE-1…IE-6 from its own binary (outside the app's lock), shows the summary of IE-19 and writes
// exactly the previewed items on the user's confirmation. The parsed items stay in memory only while the app is
// unlocked; locking drops them and closes the file.

// importBatch is the number of items written per head (04 SY-5), as the CLI.
const importBatch = 100

// importState is the file of an open import dialog. It is guarded by App.mu.
type importState struct {
	file    *os.File
	name    string
	format  string        // the detected format (IE-2)
	need    *importer.KDF // the cost the last worker reported (IE-7); a confirmation allows exactly this one
	preview *importPlan   // the plan of the last ready preview
}

// importPlan is what a ready preview showed and a commit writes.
type importPlan struct {
	vault    logs.ID
	allowDup bool
	items    []importer.Item
}

// ImportFile is the file the user picked.
type ImportFile struct {
	// Name is the file name without its directory.
	Name string `json:"name"`
	// Format is the detected format (IE-2), "" when nothing matched.
	Format string `json:"format"`
}

// ImportRequest asks for a preview.
type ImportRequest struct {
	// Format is "auto" (the detected one) or a format of IE-2.
	Format  string `json:"format"`
	VaultID string `json:"vaultId"`
	// Password is the file's password or the export code of a Symbolon export; null for none.
	Password        *string `json:"password"`
	AllowDuplicates bool    `json:"allowDuplicates"`
	// ConfirmKdf allows the key derivation cost the previous preview reported (IE-7).
	ConfirmKdf bool `json:"confirmKdf"`
}

// ImportKdf is the cost of an expensive key derivation (IE-7); no secret.
type ImportKdf struct {
	Kind        string `json:"kind"`
	Iterations  uint64 `json:"iterations"`
	MemoryMiB   uint64 `json:"memoryMiB"`
	Parallelism uint64 `json:"parallelism"`
}

// ImportTypeCount is the number of items of one type.
type ImportTypeCount struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

// ImportNote is a skip or a hint: the item's title and a code (importNoteCodes); never a value.
type ImportNote struct {
	Title   string `json:"title"`
	Code    string `json:"code"`
	Partial bool   `json:"partial"`
}

// ImportPreview is the answer to a preview: "ready" with the summary of IE-19, "password" (the file needs its
// password or export code; wrong after a refused one), "kdf" (the cost to confirm) or "failed" with the problem.
type ImportPreview struct {
	State         string            `json:"state"`
	Format        string            `json:"format"`
	WrongPassword bool              `json:"wrongPassword"`
	Kdf           *ImportKdf        `json:"kdf"`
	Problem       string            `json:"problem"`
	VaultID       string            `json:"vaultId"`
	Items         int               `json:"items"`
	Types         []ImportTypeCount `json:"types"`
	Attachments   int               `json:"attachments"`
	Skips         []ImportNote      `json:"skips"`
	Duplicates    []string          `json:"duplicates"`
	Hints         []ImportNote      `json:"hints"`
	Isolation     string            `json:"isolation"`
	// Reduced is true when the parser ran with reduced isolation (IE-3): the UI warns.
	Reduced bool `json:"reduced"`
}

// ImportResult is what a commit wrote.
type ImportResult struct {
	Imported int `json:"imported"`
	// Duplicates are items that became duplicates after the preview (another device wrote them) and were not
	// written.
	Duplicates int `json:"duplicates"`
}

// Preview states and problems of the contract.
const (
	importReady    = "ready"
	importPassword = "password"
	importKDF      = "kdf"
	importFailed   = "failed"
)

// importProblems maps the worker's errors to the problems of a failed preview; anything else is "format".
var importProblems = []struct {
	err  error
	code string
}{
	{importer.ErrUnsupported, "unsupported"},
	{importer.ErrTooLarge, "too-large"},
	{importer.ErrKDFLimit, "kdf-limit"},
	{importer.ErrRestricted, "restricted"},
}

// importNoteCodes are the codes of skips and hints the UI translates (importer's texts name CLI commands); an
// unknown text is "other".
var importNoteCodes = map[string]string{
	importer.SkipTrash: "trash", importer.SkipArchived: "archived", importer.SkipLimits: "limits",
	importer.SkipEmpty: "empty", importer.SkipType: "type", importer.SkipPasskeyNoKey: "passkey-no-key",
	importer.SkipPasskey: "passkey", importer.SkipSSHKey: "ssh-key", importer.SkipAttachment: "attachment",
	importer.SkipFile: "file", importer.SkipReference: "reference", importer.SkipCredential: "credential",
	importer.SkipTOTP: "totp", importer.SkipInvalid: "invalid", importer.HintLoad: "hint-load",
	importer.HintLifetime: "hint-lifetime", importer.HintKeyFile: "hint-key-file",
	importer.HintDestination: "hint-destination", importer.HintKeeAgentNoKey: "hint-keeagent-no-key",
}

func noteCode(text string) string {
	if c, ok := importNoteCodes[text]; ok {
		return c
	}
	return "other"
}

// dropImportLocked closes the file of the import dialog and drops its items; while a worker reads the file, the
// preview that started it closes it when the worker is done. a.mu is held.
func (a *App) dropImportLocked() {
	if a.imp == nil {
		return
	}
	if !a.importBusy {
		_ = a.imp.file.Close()
	}
	a.imp = nil
}

// chooseImportFile asks for the file in the system dialog (outside the lock), opens it (a regular file of at most
// 128 MiB, IE-1) and detects its format; nil when the user cancelled. A file chosen before is closed.
func (a *App) chooseImportFile() (*ImportFile, error) {
	seq, err := with(a, func(*session) (uint64, error) { return a.lockSeq, a.importIdle() })
	if err != nil {
		return nil, err
	}
	path, err := a.cfg.Dialogs.OpenFile("Datei importieren")
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, nil
	}
	f, err := importworker.OpenRegular(path, importer.MaxInput)
	if err != nil {
		return nil, CodeInvalid
	}
	format := importworker.Detect(f)
	name := norm.NFC.String(filepath.Base(path))
	chosen, err := with(a, func(*session) (*ImportFile, error) {
		if a.lockSeq != seq {
			return nil, CodeLocked // chosen before a lock: not for the session opened since
		}
		if err := a.importIdle(); err != nil {
			return nil, err
		}
		a.dropImportLocked()
		a.imp = &importState{file: f, name: name, format: format}
		return &ImportFile{Name: name, Format: format}, nil
	})
	if err != nil {
		_ = f.Close()
	}
	return chosen, err
}

// importIdle refuses while a worker runs and when the app has no worker binary. a.mu is held.
func (a *App) importIdle() error {
	if a.cfg.ImportWorker == "" {
		return CodeUnavailable
	}
	if a.importBusy {
		return CodeInvalid
	}
	return nil
}

// importRun is one worker run of a preview, prepared under the lock.
type importRun struct {
	s      *session
	imp    *importState
	vault  logs.ID
	format string
	dup    bool
	req    importworker.Request
}

// previewImport runs the worker on the chosen file and returns the summary (IE-19). The worker runs without the
// app's lock: the app stays usable, and a lock meanwhile discards the result.
func (a *App) previewImport(ctx context.Context, r ImportRequest) (ImportPreview, error) {
	run, err := with(a, func(s *session) (*importRun, error) { return a.startPreview(s, r) })
	if err != nil {
		return ImportPreview{}, err
	}
	defer clear(run.req.Password)
	sr, werr := importworker.Run(ctx, a.cfg.ImportWorker, run.imp.file, nil, &run.req, importer.DefaultStreamLimits)
	a.mu.Lock()
	a.importBusy = false
	if a.imp != run.imp {
		_ = run.imp.file.Close() // the dialog ended (a lock) while the worker read the file
	}
	a.mu.Unlock()
	return with(a, func(s *session) (ImportPreview, error) {
		if s != run.s {
			return ImportPreview{}, CodeLocked
		}
		if a.imp != run.imp {
			return ImportPreview{}, CodeNotFound
		}
		return a.finishPreview(run, sr, werr), nil
	})
}

// startPreview checks the request and builds the worker request. a.mu is held.
func (a *App) startPreview(s *session, r ImportRequest) (*importRun, error) {
	if err := a.importIdle(); err != nil {
		return nil, err
	}
	imp := a.imp
	if imp == nil {
		return nil, CodeNotFound
	}
	vault, ok := parseID(r.VaultID)
	if !ok {
		return nil, CodeNotFound
	}
	v, ok := s.vault(vault)
	if !ok {
		return nil, CodeNotFound
	}
	if !v.writable {
		return nil, CodeInvalid
	}
	format := r.Format
	if format == importer.FormatAuto {
		format = imp.format
	}
	if !slices.Contains(importer.Formats, format) {
		return nil, CodeInvalid
	}
	req := importworker.NewRequest(format)
	if r.ConfirmKdf {
		if imp.need == nil {
			return nil, CodeInvalid
		}
		req.Allow(*imp.need)
	}
	if r.Password != nil {
		req.Password, req.UsePassword = []byte(norm.NFC.String(*r.Password)), true
	}
	a.importBusy, imp.preview, imp.need = true, nil, nil
	return &importRun{s: s, imp: imp, vault: vault, format: format, dup: r.AllowDuplicates, req: req}, nil
}

// finishPreview turns the worker's stream into the answer and keeps the plan of a ready preview. a.mu is held.
func (a *App) finishPreview(run *importRun, sr *importer.StreamResult, werr error) ImportPreview {
	out := ImportPreview{Format: run.format, VaultID: run.vault.String(), Types: []ImportTypeCount{},
		Skips: []ImportNote{}, Duplicates: []string{}, Hints: []ImportNote{}}
	if werr != nil {
		out.State, out.Problem = importFailed, "worker"
		return out
	}
	var need *importer.NeedKDF
	switch {
	case sr.Err == nil:
	case errors.Is(sr.Err, importer.ErrNeedPassword):
		out.State = importPassword
		return out
	case errors.Is(sr.Err, importer.ErrPassword):
		out.State, out.WrongPassword = importPassword, true
		return out
	case errors.As(sr.Err, &need):
		run.imp.need = &need.Cost
		out.State = importKDF
		out.Kdf = &ImportKdf{Kind: need.Cost.Text(), Iterations: need.Cost.Iterations, MemoryMiB: need.Cost.Memory >> 10,
			Parallelism: need.Cost.Parallelism}
		return out
	default:
		out.State, out.Problem = importFailed, "format"
		for _, p := range importProblems {
			if errors.Is(sr.Err, p.err) {
				out.Problem = p.code
				break
			}
		}
		return out
	}
	plan := &importPlan{vault: run.vault, allowDup: run.dup}
	plan.items, out.Duplicates = run.s.planImport(run.vault, sr.Result.Items, plan.allowDup)
	run.imp.preview = plan
	out.State, out.Isolation = importReady, sr.Isolation
	out.Reduced = strings.HasPrefix(sr.Isolation, "reduced")
	counts := map[string]int{}
	for _, it := range plan.items {
		counts[it.Plain.Type]++
		out.Attachments += len(it.Attachments)
	}
	for t, n := range counts {
		out.Types = append(out.Types, ImportTypeCount{Type: t, Count: n})
	}
	slices.SortFunc(out.Types, func(x, y ImportTypeCount) int { return strings.Compare(x.Type, y.Type) })
	out.Items = len(plan.items)
	for _, n := range sr.Result.Skips {
		out.Skips = append(out.Skips, ImportNote{Title: n.Title, Code: noteCode(n.Code), Partial: n.Partial})
	}
	for _, n := range sr.Result.Hints {
		out.Hints = append(out.Hints, ImportNote{Title: n.Title, Code: noteCode(n.Code)})
	}
	return out
}

// planImport drops duplicates of live items in the vault and of earlier items of the import (IE-19); allowDup
// keeps them.
func (s *session) planImport(vault logs.ID, list []importer.Item, allowDup bool) ([]importer.Item, []string) {
	seen := map[string]bool{}
	for _, e := range s.entries {
		if e.vault == vault {
			if !inTrash(e) {
				seen[dupKey(e.plain)] = true
			}
		}
	}
	out, dups := []importer.Item{}, []string{}
	for _, it := range list {
		k := dupKey(it.Plain)
		if seen[k] {
			if !allowDup {
				dups = append(dups, it.Plain.Title)
				continue
			}
		}
		seen[k] = true
		out = append(out, it)
	}
	return out, dups
}

// dupKey is title, first username and first URL (IE-19).
func dupKey(p *items.Plain) string {
	url := ""
	if len(p.URLs) > 0 {
		url = p.URLs[0]
	}
	return p.Title + "\x00" + firstField(p, items.KindUsername) + "\x00" + url
}

// commitImport writes the items of the last ready preview into its vault (IE-19): those without attachments in
// batches of importBatch per head, the others one by one after their attachments were uploaded (AT-6). Items that
// became duplicates since the preview are not written. The dialog ends with the commit, also after a failure (a new
// preview skips what was written as duplicates).
func (a *App) commitImport(ctx context.Context, s *session) (ImportResult, error) {
	imp := a.imp
	if imp == nil {
		return ImportResult{}, CodeNotFound
	}
	if imp.preview == nil {
		return ImportResult{}, CodeNotFound
	}
	plan := imp.preview
	a.dropImportLocked()
	list, dups := s.planImport(plan.vault, plan.items, plan.allowDup)
	n, err := s.importItems(ctx, plan.vault, list)
	a.agentReloadLocked() // imported SSH keys change the keys of the agent
	if err != nil {
		return ImportResult{}, err
	}
	return ImportResult{Imported: n, Duplicates: len(dups)}, nil
}

// importItems writes the items and returns how many were written; the index is rebuilt in any case.
func (s *session) importItems(ctx context.Context, vault logs.ID, list []importer.Item) (int, error) {
	defer s.rebuild(s.vaults)
	v, ok := s.vault(vault)
	if !ok {
		return 0, CodeNotFound
	}
	if !v.writable {
		return 0, s.readOnly()
	}
	if err := s.syncVault(ctx, vault); err != nil {
		return 0, err
	}
	now := s.app.now()
	n := 0
	var batch []*items.Plain
	var unread devicelayer.Unread
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := unread.Next(s.writeBatch(ctx, vault, batch)); err != nil {
			return err
		}
		n += len(batch)
		batch = nil
		return nil
	}
	for _, it := range list {
		p := *it.Plain
		stampPassword(nil, &p, now)
		if len(it.Attachments) == 0 {
			batch = append(batch, &p)
			if len(batch) < importBatch {
				continue
			}
			if err := flush(); err != nil {
				return n, err
			}
			continue
		}
		if err := flush(); err != nil {
			return n, err
		}
		if err := unread.Next(s.writeWithAttachments(ctx, vault, &p, it.Attachments)); err != nil {
			return n, err
		}
		n++
	}
	if err := flush(); err != nil {
		return n, err
	}
	return n, unread.Err
}

// writeWithAttachments uploads the attachments of one new item and writes it.
func (s *session) writeWithAttachments(ctx context.Context, vault logs.ID, p *items.Plain, atts []importer.Attachment) error {
	return s.write(ctx, vault, logs.NewID, func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		q := *p
		q.Attachments = nil
		for _, a := range atts {
			ref, err := sync.UploadAttachment(ctx, s.conn, vault, k, a.Name, a.MediaType, uint64(len(a.Data)),
				bytes.NewReader(a.Data))
			if err != nil {
				return nil, err
			}
			q.Attachments = append(q.Attachments, *ref)
		}
		return &q, nil
	})
}

// writeBatch writes new items through one head. After a lost race (SY-3), and while the server or the new key of a
// rotation lags behind the log (05 RV-9), the vault is synced and the batch sealed again under fresh keys.
func (s *session) writeBatch(ctx context.Context, vault logs.ID, batch []*items.Plain) error {
	return s.layer().Write(ctx, vault, false, func() error { return s.tryBatch(ctx, vault, batch) })
}

func (s *session) tryBatch(ctx context.Context, vault logs.ID, batch []*items.Plain) error {
	if err := s.layer().PrepareWrite(ctx, vault); err != nil { // 05 RV-7: no new revision under the old key
		return err
	}
	pos, epoch := s.eng.Position(vault)
	tk, err := s.eng.Keys().TK(items.ID(vault), epoch)
	if err != nil {
		return err
	}
	st := s.eng.VaultState(vault)
	sealed := make([]*items.Sealed, 0, len(batch))
	for _, p := range batch {
		k := st.NextRevisionKey(items.ID(logs.NewID()))
		x, err := items.Seal(k, tk, s.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: s.eng.Author()}, p)
		if err != nil {
			return err
		}
		sealed = append(sealed, x)
	}
	step, err := s.eng.NextHead(vault, s.d.Identity(), sealed)
	if err != nil {
		return err
	}
	_, err = s.eng.WriteHead(ctx, vault, step, sealed)
	return err
}

// ChooseImportFile asks for the file to import in the system dialog and detects its format; null when the user
// cancelled (spec/11 IE-24). "invalid" for a file that is not a regular file of at most 128 MiB.
func (b *Bindings) ChooseImportFile() (*ImportFile, error) {
	return run(b, func(context.Context) (*ImportFile, error) { return b.app.chooseImportFile() })
}

// ImportPreview runs the sandboxed worker on the chosen file and returns the summary (IE-19), or what the file
// needs first: its password or export code, or the confirmation of an expensive key derivation (IE-7). Never a
// value of an item.
func (b *Bindings) ImportPreview(req ImportRequest) (ImportPreview, error) {
	return run(b, func(ctx context.Context) (ImportPreview, error) { return b.app.previewImport(ctx, req) })
}

// ImportCommit writes the items of the last ready preview and ends the dialog.
func (b *Bindings) ImportCommit() (ImportResult, error) {
	return on(b, func(ctx context.Context, s *session) (ImportResult, error) { return b.app.commitImport(ctx, s) })
}

// CancelImport ends the dialog: the file is closed and the parsed items are dropped.
func (b *Bindings) CancelImport() error {
	return do(b, func(context.Context) error {
		b.app.mu.Lock()
		defer b.app.mu.Unlock()
		if b.app.importBusy {
			return CodeInvalid
		}
		b.app.dropImportLocked()
		return nil
	})
}
