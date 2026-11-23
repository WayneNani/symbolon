package vaultapp

import (
	"context"
	"encoding/base32"
	"errors"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// buildFunc returns the plaintext of the next revision on top of the accepted revision cur (nil for a new item),
// sealed under k. It is called again after a lost race (SY-3).
type buildFunc func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error)

// write seals a new revision of an item and writes a head; after a lost race the vault is synced and the revision
// built and written once more. The index is rebuilt afterwards.
func (s *session) write(ctx context.Context, vault, item logs.ID, build buildFunc) error {
	v, ok := s.vault(vault)
	if !ok {
		return CodeNotFound
	}
	if !v.writable {
		return errNotWritable
	}
	var err error
	for range 2 {
		err = s.tryWrite(ctx, vault, item, build)
		if !errors.Is(err, sync.ErrConflict) {
			break
		}
		if _, serr := s.eng.SyncVault(ctx, vault); serr != nil {
			return serr
		}
	}
	if err != nil {
		return err
	}
	return s.rebuild(s.vaults)
}

func (s *session) tryWrite(ctx context.Context, vault, item logs.ID, build buildFunc) error {
	k := s.eng.VaultState(vault).NextRevisionKey(items.ID(item))
	var cur *items.Revision
	if k.Rev() > 0 {
		r, err := s.eng.Open(vault, item)
		if err != nil {
			return err
		}
		cur = r
	}
	p, err := build(k, cur)
	if err != nil {
		return err
	}
	pos, epoch := s.eng.Position(vault)
	tk, err := s.eng.Keys().TK(items.ID(vault), epoch)
	if err != nil {
		return err
	}
	sealed, err := items.Seal(k, tk, s.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos,
		Author: s.eng.Author()}, p)
	if err != nil {
		return err
	}
	step, err := s.eng.NextHead(vault, s.d.Identity(), []*items.Sealed{sealed})
	if err != nil {
		return err
	}
	_, err = s.eng.WriteHead(ctx, vault, step, []*items.Sealed{sealed})
	return err
}

// errChanged: the item changed between the UI's view and the write (the UI reloads).
var errChanged error = CodeNotFound

// current returns the plaintext of the accepted revision cur, which must exist and be supported.
func current(cur *items.Revision) (*items.Plain, error) {
	if cur == nil {
		return nil, errChanged
	}
	p, err := cur.Plain()
	if err != nil {
		return nil, CodeInvalid
	}
	return p, nil
}

// withAttachments returns q carrying the attachments of the accepted revision cur under k (AT-4), except those in
// drop.
func withAttachments(k *items.RevisionKey, cur *items.Revision, q *items.Plain, drop items.ID) (*items.Plain, error) {
	cp, err := current(cur)
	if err != nil {
		return nil, err
	}
	keep := slices.DeleteFunc(slices.Clone(cp.Attachments), func(a items.AttachmentRef) bool { return a.ID == drop })
	if len(keep) == 0 {
		q.Attachments = nil
		return q, nil
	}
	carried, err := k.CarryAttachments(cur, keep)
	if err != nil {
		return nil, err
	}
	q.Attachments = carried
	return q, nil
}

// noAttachment is an attachment id no attachment has (withAttachments keeps all).
var noAttachment items.ID

// create writes a new item from a draft.
func (s *session) create(ctx context.Context, vaultID string, d ItemDraft) (string, error) {
	vault, ok := parseID(vaultID)
	if !ok {
		return "", CodeNotFound
	}
	p, err := plainFromDraft(d, nil)
	if err != nil {
		return "", err
	}
	stampPassword(nil, p, s.app.now())
	item := logs.NewID()
	err = s.write(ctx, vault, item, func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur != nil {
			return nil, errChanged
		}
		return p, nil
	})
	if err != nil {
		return "", err
	}
	return itemID(key{vault: vault, item: item}), nil
}

// update writes a new revision of a live item from a draft; concealed values and the TOTP secret that the draft
// leaves out are kept, the attachments are carried over.
func (s *session) update(ctx context.Context, id string, d ItemDraft) error {
	e, err := s.item(id)
	if err != nil {
		return err
	}
	seen := e.rev.Header.Rev
	return s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur == nil {
			return nil, errChanged
		}
		if cur.Header.Rev != seen {
			return nil, errChanged // another device changed the item: the draft refers to fields the UI saw
		}
		old, err := current(cur)
		if err != nil {
			return nil, err
		}
		p, err := plainFromDraft(d, old)
		if err != nil {
			return nil, err
		}
		p.PwChanged = old.PwChanged
		stampPassword(passwords(old), p, s.app.now())
		return withAttachments(k, cur, p, noAttachment)
	})
}

// plainFromDraft builds a plaintext from a draft; old is the current plaintext of an update (nil for a new item).
// Text is normalised to NFC (EN-4); the schema is checked when sealing (items.ErrInvalid).
func plainFromDraft(d ItemDraft, old *items.Plain) (*items.Plain, error) {
	p := &items.Plain{Type: d.Type, Title: norm.NFC.String(strings.TrimSpace(d.Title)), Notes: norm.NFC.String(d.Notes)}
	for _, u := range d.URLs {
		if u = strings.TrimSpace(u); u != "" {
			p.URLs = append(p.URLs, norm.NFC.String(u))
		}
	}
	for _, t := range d.Tags {
		t = norm.NFC.String(strings.TrimSpace(t))
		if strings.HasPrefix(t, recordPrefix) {
			return nil, CodeInvalid // "symbolon:" tags mark directory records of the CLI
		}
		if t != "" {
			p.Tags = append(p.Tags, t)
		}
	}
	for _, f := range d.Fields {
		field, keep, err := draftField(f, old)
		if err != nil {
			return nil, err
		}
		if keep {
			p.Fields = append(p.Fields, field)
		}
	}
	totp, err := draftTOTP(d.TotpSecret, old)
	if err != nil {
		return nil, err
	}
	p.TOTP = totp
	if old != nil {
		p.Passkey = old.Passkey
	}
	return p, nil
}

// draftField returns the field of a draft field; keep is false for an empty field. A field without a value
// keeps the stored value of the existing field it names.
func draftField(f DraftField, old *items.Plain) (items.Field, bool, error) {
	out := items.Field{Kind: f.Kind}
	if f.Label != nil {
		out.Label = norm.NFC.String(strings.TrimSpace(*f.Label))
	}
	if f.Value != nil {
		out.Value = norm.NFC.String(*f.Value)
		return out, out.Value != "", nil
	}
	if f.ID == nil {
		return out, false, nil
	}
	if old == nil {
		return items.Field{}, false, CodeInvalid
	}
	_, idx, found := strings.Cut(*f.ID, ".")
	if !found {
		return items.Field{}, false, CodeInvalid
	}
	i, err := parseFieldIndex(idx, len(old.Fields))
	if err != nil {
		return items.Field{}, false, err
	}
	if old.Fields[i].Kind != f.Kind {
		return items.Field{}, false, CodeInvalid
	}
	out.Value = old.Fields[i].Value
	return out, true, nil
}

func parseFieldIndex(s string, n int) (int, error) {
	i, err := parseFieldID("0."+s, 0, n)
	if err != nil {
		return 0, CodeInvalid
	}
	return i, nil
}

// draftTOTP returns the TOTP configuration: nil secret keeps the stored one, "" removes it, else base32.
func draftTOTP(secret *string, old *items.Plain) (*items.TOTP, error) {
	if secret == nil {
		if old == nil {
			return nil, nil
		}
		return old.TOTP, nil
	}
	s := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(*secret))
	if s == "" {
		return nil, nil
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, CodeInvalid
	}
	t := &items.TOTP{Secret: b}
	if old != nil && old.TOTP != nil {
		t.Algorithm, t.Digits, t.Period = old.TOTP.Algorithm, old.TOTP.Digits, old.TOTP.Period
		t.Issuer, t.Account = old.TOTP.Issuer, old.TOTP.Account
	}
	return t, nil
}

// passwords returns the password values of a plaintext.
func passwords(p *items.Plain) []string {
	var out []string
	for _, f := range p.Fields {
		if f.Kind == items.KindPassword {
			out = append(out, f.Value)
		}
	}
	return out
}

// stampPassword sets pw_changed of a login whose passwords differ from old (IT-14).
func stampPassword(old []string, p *items.Plain, now uint64) {
	if p.Type != items.TypeLogin {
		return
	}
	if slices.Equal(old, passwords(p)) {
		return
	}
	p.PwChanged = now
}

// setTrashed moves a live item to the trash (TR-1) or restores a trashed one (TR-2).
func (s *session) setTrashed(ctx context.Context, id string, trash bool) error {
	e, err := s.anyItem(id)
	if err != nil {
		return err
	}
	if e.plain.InTrash() == trash {
		return CodeNotFound
	}
	now := max(s.app.now(), 1)
	return s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := current(cur)
		if err != nil {
			return nil, err
		}
		q := *cp
		q.Trashed = 0
		if trash {
			q.Trashed = now
		}
		return withAttachments(k, cur, &q, noAttachment)
	})
}

// purge deletes a trashed item for good (TR-4): a tombstone, then the server drops the older revisions (TR-5).
func (s *session) purge(ctx context.Context, id string) error {
	e, err := s.anyItem(id)
	if err != nil {
		return err
	}
	if !e.plain.InTrash() {
		return CodeNotFound // only items in the trash are purged
	}
	err = s.write(ctx, e.vault, e.item, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return &items.Plain{Type: items.TypeTombstone}, nil
	})
	if err != nil {
		return err
	}
	delete(s.favorites, e.key)
	t, _ := s.eng.VaultState(e.vault).Lookup(items.ID(e.item)) // just written
	return s.conn.PurgeItem(ctx, e.vault, e.item, t.Rev)
}

// setFavorite marks or unmarks a live item as favourite (device-local, 07 KS-8).
func (s *session) setFavorite(id string, on bool) error {
	e, err := s.item(id)
	if err != nil {
		return err
	}
	if on {
		if len(s.favorites) >= maxFavorites {
			return CodeInvalid
		}
		s.favorites[e.key] = true
	} else {
		delete(s.favorites, e.key)
	}
	return s.saveFavorites()
}
