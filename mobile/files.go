package mobile

import (
	"os"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Attachments (OI-89) with the rules of the desktop app (internal/vaultapp attachments.go, spec/04 AT-*). The
// Android app has no paths for the documents the user picks or creates (Storage Access Framework): it opens the
// document and passes its file descriptor (ParcelFileDescriptor.detachFd), which Go takes over and closes. File
// contents never pass through Kotlin.

// fileOf takes over a file descriptor the app detached; a negative one is CodeInvalid.
func fileOf(fd int, name string) (*os.File, error) {
	if fd < 0 {
		return nil, vaultapp.CodeInvalid
	}
	return os.NewFile(uintptr(fd), name), nil
}

// AddAttachment attaches the document open as fd (read, a regular file of at most 256 MiB) to an item under the base
// name of name (the document's display name); the media type follows the name's extension. It closes fd.
func (x *App) AddAttachment(itemID string, fd int, name string) (string, error) {
	f, err := fileOf(fd, "attachment")
	if err != nil {
		return "", err
	}
	return asJSON(x.m.AddAttachmentFile(itemID, f, name))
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

// RemovePasskey writes a revision without the passkey for the website (29); earlier revisions keep it, and a restore
// brings it back with the whole item (04 HI-8).
func (x *App) RemovePasskey(itemID string) error { return x.b.RemovePasskey(itemID) }
