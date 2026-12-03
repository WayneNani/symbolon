package mobile

import (
	"os"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Attachments (OI-89) with the rules of the desktop app (internal/vaultapp attachments.go, spec/04 AT-*). The
// Android app has no paths for the documents the user picks or creates (Storage Access Framework): it opens the
// document and passes its file descriptor (ParcelFileDescriptor.detachFd), which Go takes over and closes. File
// contents never pass through Kotlin.

// Attachment describes an attachment of an item (display data only).
type Attachment struct {
	ID        string
	Name      string
	MediaType string
	Size      int64
}

// AttachmentList is a list of attachments.
type AttachmentList struct{ v []Attachment }

// Len returns the number of attachments.
func (l *AttachmentList) Len() int { return len(l.v) }

// Get returns attachment i, nil if i is out of range.
func (l *AttachmentList) Get(i int) *Attachment { return get(l.v, i) }

func attachment(a vaultapp.AttachmentView) Attachment {
	return Attachment{ID: a.ID, Name: a.Name, MediaType: a.MediaType, Size: int64(a.Size)} //nolint:gosec // G115: at most 256 MiB
}

func attachmentList(in []vaultapp.AttachmentView) *AttachmentList {
	out := make([]Attachment, 0, len(in))
	for _, a := range in {
		out = append(out, attachment(a))
	}
	return &AttachmentList{v: out}
}

// fileOf takes over a file descriptor the app detached; a negative one is CodeInvalid.
func fileOf(fd int, name string) (*os.File, error) {
	if fd < 0 {
		return nil, vaultapp.CodeInvalid
	}
	return os.NewFile(uintptr(fd), name), nil
}

// AddAttachment attaches the document open as fd (read, a regular file of at most 256 MiB) to an item under the base
// name of name (the document's display name); the media type follows the name's extension. It closes fd.
func (x *App) AddAttachment(itemID string, fd int, name string) (*Attachment, error) {
	f, err := fileOf(fd, "attachment")
	if err != nil {
		return nil, err
	}
	a, err := x.m.AddAttachmentFile(itemID, f, name)
	if err != nil {
		return nil, err
	}
	v := attachment(*a)
	return &v, nil
}

// SaveAttachment writes an attachment of a live item into the document open as fd (write), after every chunk was
// downloaded and verified (AT-10). It closes fd. On an error the document may hold a partial copy: the app deletes
// the document it created.
func (x *App) SaveAttachment(itemID, attachmentID string, fd int) error {
	f, err := fileOf(fd, "download")
	if err != nil {
		return err
	}
	return x.m.SaveAttachmentFile(itemID, attachmentID, f)
}

// RemoveAttachment writes a revision without an attachment; earlier revisions keep it (AT-11). The last attachment of
// a file item cannot be removed.
func (x *App) RemoveAttachment(itemID, attachmentID string) error {
	return x.b.RemoveAttachment(itemID, attachmentID)
}
