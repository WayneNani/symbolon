package vaultapp

import (
	"cmp"
	"context"
	"encoding/base32"
	"errors"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// buildFunc returns the plaintext of the next revision on top of the accepted revision cur (nil for a new item),
// sealed under k. It is called again after a lost race (SY-3).
type buildFunc func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error)

// write seals a new revision of an item and writes a head. After a lost race (SY-3), and while the server or the new key
// of a rotation lags behind the log (05 RV-9), the vault is synced and the revision built and written again
// (devicelayer.Session.Write). The index is rebuilt afterwards; a vault that turned out to take no changes any more is
// shown as read-only. next returns the item to write in each attempt: a new item takes a fresh id per attempt. The blob
// of a lost attempt stays at the server unreferenced; it no longer blocks the revision (spec/04 SY-6, OI-77), the fresh
// id only keeps the lost attempt apart.
func (s *session) write(ctx context.Context, vault logs.ID, next func() logs.ID, build buildFunc) error {
	v, ok := s.vault(vault)
	if !ok {
		return CodeNotFound
	}
	if !v.writable {
		return s.readOnly()
	}
	// Sync first (keys included: another device may have rotated the vault): a revision sealed on a stale head
	// loses the race after its blob is stored and leaves an unreferenced blob at the server (spec/04 SY-3, OI-79).
	err := s.layer().Write(ctx, vault, true, func() error { return s.tryWrite(ctx, vault, next(), build) })
	if errors.Is(err, devicelayer.ErrWriteLost) {
		v.writable = false // until the next sync says more
		return err
	}
	if err != nil {
		return err
	}
	s.rebuild(s.vaults)
	return nil
}

// readOnly is why a vault that this session lists cannot be written: the device writes nowhere, or the account may not
// write there.
func (s *session) readOnly() error {
	if s.writable() != nil {
		return errNotWritable
	}
	return devicelayer.ErrWriteLost
}

// same returns the next function of an existing item.
func same(item logs.ID) func() logs.ID { return func() logs.ID { return item } }

func (s *session) tryWrite(ctx context.Context, vault, item logs.ID, build buildFunc) error {
	if err := s.layer().PrepareWrite(ctx, vault); err != nil { // 05 RV-7: no new revision under the old key
		return err
	}
	k := s.eng.VaultState(vault).NextRevisionKey(items.ID(item))
	var cur *items.Revision
	if k.Rev() > 0 {
		r, err := s.eng.Open(vault, item)
		invariant(err) // the accepted revision of a synced vault
		cur = r
	}
	p, err := build(k, cur)
	if err != nil {
		return err
	}
	pos, epoch := s.eng.Position(vault)
	tk, err := s.eng.Keys().TK(items.ID(vault), epoch)
	if err != nil {
		return err // a server that withholds the TK envelope of a new epoch (sync.ErrNoKey)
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

// nextOf returns a copy of the plaintext of the accepted revision cur for the next revision: its attachments,
// except drop, are carried over under k (AT-4). cur is nil only for a new item, which callers never pass here; an
// item another device turned into one this client does not support is not overwritten.
func nextOf(k *items.RevisionKey, cur *items.Revision, drop items.ID) (*items.Plain, error) {
	if cur == nil {
		return nil, errChanged
	}
	cp, err := cur.Plain()
	if err != nil {
		return nil, CodeInvalid
	}
	q := *cp
	keep := slices.DeleteFunc(slices.Clone(cp.Attachments), func(a items.AttachmentRef) bool { return a.ID == drop })
	q.Attachments = nil
	if len(keep) == 0 {
		return &q, nil
	}
	carried, err := k.CarryAttachments(cur, keep)
	if err != nil {
		return nil, err
	}
	q.Attachments = carried
	return &q, nil
}

// noAttachment is an attachment id no attachment has (nextOf keeps all).
var noAttachment items.ID

// create writes a new item from a draft.
func (s *session) create(ctx context.Context, vaultID string, d ItemDraft) (string, error) {
	vault, ok := parseID(vaultID)
	if !ok {
		return "", CodeNotFound
	}
	p, err := plainFromDraft(d, nil, 0)
	if err != nil {
		return "", err
	}
	stampPassword(nil, p, s.app.now())
	return s.add(ctx, vault, p)
}

// add writes a new item and returns its id, also with devicelayer.ErrSavedUnread.
func (s *session) add(ctx context.Context, vault logs.ID, p *items.Plain) (string, error) {
	var item logs.ID
	next := func() logs.ID { item = logs.NewID(); return item }
	err := s.write(ctx, vault, next, func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur != nil {
			return nil, errChanged
		}
		return p, nil
	})
	if stored(err) != nil {
		return "", err
	}
	return itemID(key{vault: vault, item: item}), err
}

// stored returns the error of a write that saved nothing, and nil also for a change that the server took but this device
// has not read back (devicelayer.ErrSavedUnread).
func stored(err error) error {
	if errors.Is(err, devicelayer.ErrSavedUnread) {
		return nil
	}
	return err
}

// update writes a new revision of a live item from a draft; concealed values and the TOTP secret that the draft
// leaves out are kept, the attachments are carried over.
func (s *session) update(ctx context.Context, id string, d ItemDraft) error {
	e, err := s.item(id)
	if s.lost(id) != nil {
		return devicelayer.ErrWriteLost
	}
	if err != nil {
		return err
	}
	seen := e.rev.Header.Rev
	return s.write(ctx, e.vault, same(e.item), func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur == nil {
			return nil, errChanged
		}
		if cur.Header.Rev != seen {
			return nil, errChanged // another device changed the item: the draft refers to fields the UI saw
		}
		old, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		p, err := plainFromDraft(d, old, seen)
		if err != nil {
			return nil, err
		}
		p.PwChanged, p.Attachments = old.PwChanged, old.Attachments
		stampPassword(passwords(old), p, s.app.now())
		return p, nil
	})
}

// lost returns the entry of an item that the user opened in a vault which this session does not read any more, or nil
// (keepLost).
func (s *session) lost(id string) *entry {
	k, _ := parseItemID(id) // the zero key names no item
	return s.former[k]
}

// keepLost remembers the entries that the user opened last of vaults that are not in the next index: the editor may be
// open with one while a sync finds the access gone, and SaveToPersonal needs the values that the draft leaves out. They
// are dropped when the vault comes back and at the lock.
func (s *session) keepLost(next []*vaultInfo) {
	for k := range s.former {
		if known(next, k.vault) {
			delete(s.former, k)
		}
	}
	for _, k := range s.recent {
		e, held := s.entries[k]
		if !held {
			continue
		}
		if !known(next, k.vault) {
			s.former[k] = e
		}
	}
}

// saveToPersonal writes a draft that a vault did not take as a new item of the personal vault, which only the user asks
// for (05 RV-9), and returns its id. id names the item that the draft changes, or is empty for a new one. The values that
// the draft leaves out come from the last revision that this device read. Attachments stay behind: their keys belong to
// the other vault. An item of a vault whose org forbids exports is not copied (13 PO-6).
func (s *session) saveToPersonal(ctx context.Context, id string, d ItemDraft) (string, error) {
	p, err := s.copyOf(id, d)
	if err != nil {
		return "", err
	}
	return s.add(ctx, s.personal(), p)
}

func (s *session) copyOf(id string, d ItemDraft) (*items.Plain, error) {
	if id == "" {
		p, err := plainFromDraft(d, nil, 0)
		if err != nil {
			return nil, err
		}
		stampPassword(nil, p, s.app.now())
		return p, nil
	}
	e := s.lost(id)
	if e == nil {
		var err error
		if e, err = s.item(id); err != nil {
			return nil, err
		}
	}
	policy, err := s.eng.HeldPolicy(e.vault)
	if err != nil {
		return nil, err
	}
	if policy != nil && !policy.Export {
		return nil, CodeNoCopies
	}
	p, err := plainFromDraft(d, e.plain, e.rev.Header.Rev)
	if err != nil {
		return nil, err
	}
	p.PwChanged = e.plain.PwChanged
	stampPassword(passwords(e.plain), p, s.app.now())
	return p, nil
}

// plainFromDraft builds a plaintext from a draft; old is the current plaintext of an update (nil for a new item).
// Text is normalised to NFC (EN-4); the schema is checked when sealing (items.ErrInvalid).
func plainFromDraft(d ItemDraft, old *items.Plain, rev uint64) (*items.Plain, error) {
	p := &items.Plain{Type: d.Type, Title: norm.NFC.String(strings.TrimSpace(d.Title)), Notes: norm.NFC.String(d.Notes)}
	if !p.Supported() {
		return nil, CodeInvalid // the UI writes only the known types (IT-9)
	}
	if p.IsTombstone() {
		return nil, CodeInvalid // deleting goes through the trash (TR-4)
	}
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
		field, keep, err := draftField(f, old, rev)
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
// keeps the stored value of the existing field it names, which must be a field of revision rev (the one the UI
// showed).
func draftField(f DraftField, old *items.Plain, rev uint64) (items.Field, bool, error) {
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
	i, err := parseFieldID(*f.ID, rev, len(old.Fields))
	if err != nil {
		return items.Field{}, false, CodeInvalid
	}
	if old.Fields[i].Kind != f.Kind {
		return items.Field{}, false, CodeInvalid
	}
	out.Value = old.Fields[i].Value
	return out, true, nil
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
	if old == nil {
		return t, nil
	}
	if o := old.TOTP; o != nil {
		t.Algorithm, t.Digits, t.Period, t.Issuer, t.Account = o.Algorithm, o.Digits, o.Period, o.Issuer, o.Account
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
	return s.write(ctx, e.vault, same(e.item), func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		q, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		q.Trashed = 0
		if trash {
			q.Trashed = now
		}
		return q, nil
	})
}

// purge deletes a trashed item for good (TR-4): a tombstone, then the server drops the older revisions (TR-5), also if this
// device could not read the tombstone back: nothing would ask for it later, since the item is in the trash no more.
func (s *session) purge(ctx context.Context, id string) error {
	e, err := s.anyItem(id)
	if err != nil {
		return err
	}
	if !e.plain.InTrash() {
		return CodeNotFound // only items in the trash are purged
	}
	var rev uint64
	err = s.write(ctx, e.vault, same(e.item), func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		rev = k.Rev()
		return &items.Plain{Type: items.TypeTombstone}, nil
	})
	if stored(err) != nil {
		return err
	}
	delete(s.favorites, e.key)
	dropped := s.conn.PurgeItem(ctx, e.vault, e.item, rev)
	return cmp.Or(err, dropped)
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
