package vaultapp

import (
	"context"
	"errors"
	"io"
	"mime"
	"os"
	"path/filepath"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Dialogs are the native file dialogs (the Wails runtime in the desktop app). An empty path means the user
// cancelled. File contents never pass through the webview: the app reads and writes the files itself.
type Dialogs interface {
	// OpenFile asks for a file to attach.
	OpenFile(title string) (string, error)
	// SaveFile asks where to save an attachment; name is the suggested base name.
	SaveFile(title, name string) (string, error)
}

// maxAttachment is the app's size limit for one attachment, as in the CLI (AT-8: the server has a quota besides).
const maxAttachment = 256 << 20

// attachable reports whether items of a type may carry attachments (TOTP items may not, 04 §1).
func attachable(p *items.Plain) bool { return p.Type != items.TypeTOTP }

// addAttachment asks for a file, encrypts and uploads it in chunks under the next revision's key and writes that
// revision (AT-1, AT-6). Returns nil when the user cancelled. The dialog runs without the app's mutex; after a lock
// meanwhile its answer is discarded.
func (a *App) addAttachment(ctx context.Context, id string) (*AttachmentView, error) {
	seq, err := with(a, func(s *session) (uint64, error) {
		_, err := s.attachable(id)
		return a.lockSeq, err
	})
	if err != nil {
		return nil, err
	}
	path, err := a.cfg.Dialogs.OpenFile("Anhang hinzufügen")
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the file the user picked in the system dialog
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return online(a, ctx, func(ctx context.Context, s *session) (*AttachmentView, error) {
		if a.lockSeq != seq {
			return nil, CodeLocked
		}
		e, err := s.attachable(id) // again: the item may have changed while the dialog was open
		if err != nil {
			return nil, err
		}
		return s.attach(ctx, e, f, filepath.Base(path))
	})
}

// attachable returns a live item that may take one more attachment.
func (s *session) attachable(id string) (*entry, error) {
	e, err := s.item(id)
	if err != nil {
		return nil, err
	}
	if !attachable(e.plain) {
		return nil, CodeInvalid
	}
	if len(e.plain.Attachments) >= items.MaxAttachments {
		return nil, CodeInvalid
	}
	return e, nil
}

// attach uploads the regular file f under name (a base name) and writes the next revision with it.
func (s *session) attach(ctx context.Context, e *entry, f *os.File, base string) (*AttachmentView, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, CodeInvalid
	}
	if st.Size() > maxAttachment {
		return nil, CodeInvalid
	}
	name := norm.NFC.String(base)
	mt := mime.TypeByExtension(filepath.Ext(base))
	if mt == "" {
		mt = "application/octet-stream"
	}
	_ = s.layer().SyncVault(ctx, e.vault) // a lost race would upload twice; the write finds out what is wrong
	var added items.AttachmentRef
	err = s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		q, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		// Every attempt reads the file from the start (a lost race uploads again under the new revision key).
		r := io.NewSectionReader(f, 0, st.Size())
		ref, err := sync.UploadAttachment(ctx, s.conn, e.vault, k, name, norm.NFC.String(mt), uint64(st.Size()), r) //nolint:gosec // G115: a file size is not negative
		if err != nil {
			return nil, err
		}
		added = *ref
		q.Attachments = append(q.Attachments, *ref)
		return q, nil
	})
	if err != nil {
		return nil, err
	}
	return &AttachmentView{ID: logs.ID(added.ID).String(), Name: added.Name, MediaType: added.MediaType,
		Size: added.Length}, nil
}

// attachment returns an attachment of a live item.
func (s *session) attachment(id, attID string) (*entry, items.AttachmentRef, error) {
	e, err := s.item(id)
	if err != nil {
		return nil, items.AttachmentRef{}, err
	}
	aid, ok := parseID(attID)
	if !ok {
		return nil, items.AttachmentRef{}, CodeNotFound
	}
	for _, a := range e.plain.Attachments {
		if logs.ID(a.ID) == aid {
			return e, a, nil
		}
	}
	return nil, items.AttachmentRef{}, CodeNotFound
}

// savedRef is an attachment of a verified revision (the accepted one or an older one, HI-9).
type savedRef struct {
	vault logs.ID
	rev   *items.Revision
	ref   items.AttachmentRef
}

// saveAttachment asks where to save the attachment that find names, downloads and verifies every chunk into a
// temporary file next to the target and renames it only when all chunks verified (AT-10). Returns false when the user
// cancelled. The dialog runs without the app's mutex, and nothing but the file name waits with it: the keys stay with
// the session, find looks the attachment up again afterwards. After a lock meanwhile nothing is written.
func (a *App) saveAttachment(ctx context.Context, find func(ctx context.Context, s *session) (savedRef, error)) (bool,
	error) {
	type asked struct {
		name string
		seq  uint64
	}
	q, err := online(a, ctx, func(ctx context.Context, s *session) (asked, error) {
		r, err := find(ctx, s)
		return asked{name: filepath.Base(r.ref.Name), seq: a.lockSeq}, err
	})
	if err != nil {
		return false, err
	}
	path, err := a.cfg.Dialogs.SaveFile("Anhang speichern", q.name)
	if err != nil {
		return false, err
	}
	if path == "" {
		return false, nil
	}
	return online(a, ctx, func(ctx context.Context, s *session) (bool, error) {
		if a.lockSeq != q.seq {
			return false, CodeLocked
		}
		r, err := find(ctx, s)
		if err != nil {
			return false, err
		}
		return true, s.saveRef(ctx, r, path)
	})
}

// saveRef downloads an attachment to path.
func (s *session) saveRef(ctx context.Context, r savedRef, path string) error {
	return replaceFile(ctx, path, func(w io.Writer) error { return s.download(ctx, r.vault, r.rev, r.ref, w) })
}

// replaceFile fills a temporary file next to path with write and renames it to path when all is written. A lock ends the write
// and removes the temporary file.
func replaceFile(ctx context.Context, path string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".symbolon-download-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	werr := write(tmp)
	if err := errors.Join(werr, tmp.Close(), ctx.Err()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// download writes an attachment of a verified revision into w, verifying every chunk (AT-10).
func (s *session) download(ctx context.Context, vault logs.ID, rev *items.Revision, ref items.AttachmentRef,
	w io.Writer) error {
	return sync.DownloadAttachment(ctx, s.conn, vault, rev, &ref, w)
}

// removeAttachment writes a revision without the attachment; earlier revisions keep it (AT-11). The last attachment
// of a file item cannot be removed: the item schema requires one (04 §1, items.ErrInvalid when sealing).
func (s *session) removeAttachment(ctx context.Context, id, attID string) error {
	e, ref, err := s.attachment(id, attID)
	if err != nil {
		return err
	}
	return s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		return nextOf(k, cur, ref.ID)
	})
}
