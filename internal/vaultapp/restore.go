package vaultapp

import (
	"context"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Older versions of an item (spec 04 HI-8, HI-9; OI-61), as the CLI's `item restore --rev` and `item download --rev`:
// a version is taken only from the verified history window of a live item (HI-2); a version the server withholds
// is CodeWithheld (HI-4).

// version returns a live item and its verified revision rev.
func (s *session) version(ctx context.Context, id string, rev uint64) (*entry, *items.Revision, error) {
	e, err := s.item(id)
	if err != nil {
		return nil, nil, err
	}
	revs, _, err := s.revisions(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range revs {
		if r.Header.Rev == rev {
			return e, r, nil
		}
	}
	return nil, nil, CodeWithheld
}

// versionPlain returns the plaintext of a verified revision; one outside this client's schema is not used (IT-9).
func versionPlain(r *items.Revision) (*items.Plain, error) {
	p, err := r.Plain()
	if err != nil {
		return nil, CodeInvalid
	}
	if !p.Supported() {
		return nil, CodeInvalid
	}
	return p, nil
}

// restoreVersion writes the content of an earlier revision as the next revision (HI-8): live (also when the earlier
// one was in the trash), with its attachments carried over (AT-4, AT-11) and pw_changed following IT-14 against the
// current revision. The history stays as it is.
func (s *session) restoreVersion(ctx context.Context, id string, rev uint64) error {
	e, old, err := s.version(ctx, id, rev)
	if err != nil {
		return err
	}
	seen := e.rev.Header.Rev
	if rev == seen {
		return CodeInvalid // the current version
	}
	p, err := versionPlain(old)
	if err != nil {
		return err
	}
	now := s.app.now()
	return s.writeChecked(ctx, e.vault, e.item, e.rev.Triple(), func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur.Header.Rev != seen {
			return nil, errChanged // another device wrote in between: the user restores against what they saw
		}
		carried, err := k.CarryAttachments(old, p.Attachments)
		if err != nil {
			return nil, err
		}
		q := *p
		q.Attachments, q.PwChanged = carried, e.plain.PwChanged
		q.StampPassword(e.plain, now)
		q.TakenFrom(old, items.ID(s.d.Log().Account()))
		return &q, devicelayer.Restore(&q)
	})
}

func attachmentView(a items.AttachmentRef) AttachmentView {
	return AttachmentView{ID: logs.ID(a.ID).String(), Name: a.Name, MediaType: a.MediaType, Size: a.Length}
}

// versionAttachments lists the attachments of a verified revision (HI-9).
func (s *session) versionAttachments(ctx context.Context, id string, rev uint64) ([]AttachmentView, error) {
	_, r, err := s.version(ctx, id, rev)
	if err != nil {
		return nil, err
	}
	p, err := versionPlain(r)
	if err != nil {
		return nil, err
	}
	out := []AttachmentView{}
	for _, a := range p.Attachments {
		out = append(out, attachmentView(a))
	}
	return out, nil
}

// versionAttachment finds an attachment of a verified revision (HI-9).
func (s *session) versionAttachment(ctx context.Context, id string, rev uint64, attID string) (savedRef, error) {
	e, r, err := s.version(ctx, id, rev)
	if err != nil {
		return savedRef{}, err
	}
	p, err := versionPlain(r)
	if err != nil {
		return savedRef{}, err
	}
	aid, ok := parseID(attID)
	if !ok {
		return savedRef{}, CodeNotFound
	}
	for _, a := range p.Attachments {
		if logs.ID(a.ID) == aid {
			return savedRef{vault: e.vault, rev: r, ref: a}, nil
		}
	}
	return savedRef{}, CodeNotFound
}

// RestoreVersion writes an earlier verified version as a new version of a live item.
func (b *Bindings) RestoreVersion(itemID string, rev uint64) error {
	return b.write(func(ctx context.Context, s *session) error { return s.restoreVersion(ctx, itemID, rev) })
}

// GetVersionAttachments lists the attachments of a verified version.
func (b *Bindings) GetVersionAttachments(itemID string, rev uint64) ([]AttachmentView, error) {
	return on(b, func(ctx context.Context, s *session) ([]AttachmentView, error) {
		return s.versionAttachments(ctx, itemID, rev)
	})
}

// SaveVersionAttachment asks where to save an attachment of a verified version; false when cancelled.
func (b *Bindings) SaveVersionAttachment(itemID string, rev uint64, attachmentID string) (bool, error) {
	return run(b, func(ctx context.Context) (bool, error) {
		return b.app.saveAttachment(ctx, func(ctx context.Context, s *session) (savedRef, error) {
			return s.versionAttachment(ctx, itemID, rev, attachmentID)
		})
	})
}
