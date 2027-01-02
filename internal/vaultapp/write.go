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

// write seals a new revision of an item and writes a head (devicelayer.Session.WriteItem).
func (s *session) write(ctx context.Context, vault, item logs.ID, build devicelayer.Build) error {
	return s.writeChecked(ctx, vault, item, items.Triple{}, build)
}

// writeChecked is write with devicelayer.Session.WriteChecked.
func (s *session) writeChecked(ctx context.Context, vault, item logs.ID, seen items.Triple, build devicelayer.Build) error {
	return s.writeTo(vault, func(l *devicelayer.Session) error { return l.WriteChecked(ctx, vault, item, seen, build) })
}

// writeTo runs fn, which changes an item of a vault. The index is rebuilt afterwards; a vault that turned out to take no changes
// any more is shown as read-only.
func (s *session) writeTo(vault logs.ID, fn func(l *devicelayer.Session) error) error {
	v, ok := s.vault(vault)
	if !ok {
		return CodeNotFound
	}
	if !v.writable {
		return s.readOnly()
	}
	err := fn(s.layer())
	if errors.Is(err, devicelayer.ErrWriteLost) {
		v.writable = false // until the next sync says more
		return err
	}
	if err != nil && !errors.Is(err, devicelayer.ErrNotDropped) {
		return err
	}
	s.rebuild(s.vaults)
	return err
}

// readOnly is why a vault that this session lists cannot be written: the device writes nowhere, or the account may not
// write there.
func (s *session) readOnly() error {
	if s.writable() != nil {
		return errNotWritable
	}
	return devicelayer.ErrWriteLost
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
	p.StampPassword(nil, s.app.now())
	return s.add(ctx, vault, p)
}

// add writes a new item and returns its id, also with devicelayer.ErrSavedUnread.
func (s *session) add(ctx context.Context, vault logs.ID, p *items.Plain) (string, error) {
	item := logs.NewID()
	err := s.write(ctx, vault, item, func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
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
	build := func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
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
		p.StampPassword(old, s.app.now())
		return p, nil
	}
	var checked items.Triple
	if d.Versions == seen+1 {
		checked = e.rev.Triple()
	}
	return s.writeChecked(ctx, e.vault, e.item, checked, build)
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
		p.StampPassword(nil, s.app.now())
		return p, nil
	}
	e := s.lost(id)
	if e == nil {
		var err error
		if e, err = s.item(id); err != nil {
			return nil, err
		}
	}
	if err := devicelayer.MayExport(s.eng, e.vault); err != nil {
		return nil, err
	}
	p, err := plainFromDraft(d, e.plain, e.rev.Header.Rev)
	if err != nil {
		return nil, err
	}
	p.PwChanged = e.plain.PwChanged
	p.StampPassword(e.plain, s.app.now())
	if d.Versions != e.rev.Header.Rev+1 { // not what the editor showed
		p.TakenFrom(e.rev, items.ID(s.d.Log().Account()))
	}
	return p, nil
}

// plainFromDraft builds a plaintext from a draft; old is the current plaintext of an update (nil for a new item).
// Text is normalised to NFC (EN-4); the schema is checked when sealing (items.ErrInvalid).
func plainFromDraft(d ItemDraft, old *items.Plain, rev uint64) (*items.Plain, error) {
	p := &items.Plain{Type: d.Type, Title: norm.NFC.String(strings.TrimSpace(d.Title)), Notes: norm.NFC.String(d.Notes),
		SignIn: draftWays(d.SignIn)}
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
		if strings.HasPrefix(t, items.RecordTag) {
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

// chosen returns the entries of the live items that the user selected; what went away since is left out.
func (s *session) chosen(itemIDs []string) ([]*entry, error) {
	var out []*entry
	for _, id := range itemIDs {
		k, _ := parseItemID(id) // the zero key names no item
		if e, ok := s.entries[k]; ok && !inTrash(e) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, CodeNotFound
	}
	return out, nil
}

// trash moves live items to the trash (TR-1), each vault through heads of its own. The machine of an agent record ends before
// (23 AG-5). It names what had to stay, or returns why if nothing could go.
func (s *session) trash(ctx context.Context, itemIDs []string) (TrashResult, error) {
	list, err := s.chosen(itemIDs)
	if err != nil {
		return TrashResult{}, err
	}
	out := TrashResult{Kept: []KeptItem{}}
	var failed, unread error
	keep := func(err error, es ...*entry) {
		failed = err
		for _, e := range es {
			out.Kept = append(out.Kept, KeptItem{ID: itemID(e.key), Title: s.titleOf(e.key), Code: string(codeOf(err))})
		}
	}
	for _, es := range byVault(list) {
		for batch := range slices.Chunk(es, devicelayer.PurgeBatch) {
			var going []*entry
			err := s.writeTo(batch[0].vault, func(l *devicelayer.Session) error {
				var ids []logs.ID
				for _, e := range batch {
					if !e.plain.Supported() {
						keep(CodeNotFound, e) // it is never written (IT-9)
					} else if err := l.EndAgent(ctx, s.conn, e.vault, e.item); err != nil {
						keep(err, e)
					} else {
						going, ids = append(going, e), append(ids, e.item)
					}
				}
				return l.Trash(ctx, batch[0].vault, ids, s.app.now())
			})
			switch {
			case stored(err) == nil:
				unread = cmp.Or(unread, err)
			case going == nil:
				keep(err, batch...) // the vault takes no changes
			default:
				keep(err, going...)
			}
		}
	}
	if len(out.Kept) == len(list) {
		return out, failed
	}
	if len(out.Kept) > 0 {
		return out, nil
	}
	return out, unread
}

// byVault splits entries by their vault, in the order of the first of each.
func byVault(list []*entry) [][]*entry {
	var out [][]*entry
	for _, e := range list {
		i := slices.IndexFunc(out, func(es []*entry) bool { return es[0].vault == e.vault })
		if i < 0 {
			out = append(out, []*entry{e})
			continue
		}
		out[i] = append(out[i], e)
	}
	return out
}

// restoreTrashed restores a trashed item (TR-2).
func (s *session) restoreTrashed(ctx context.Context, id string) error {
	e, err := s.anyItem(id)
	if err != nil {
		return err
	}
	if !inTrash(e) {
		return CodeNotFound
	}
	return s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		q, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		return q, devicelayer.Restore(q)
	})
}

// purge deletes a trashed item for good (devicelayer.Session.Purge).
func (s *session) purge(ctx context.Context, id string) error {
	e, err := s.anyItem(id)
	if err != nil {
		return err
	}
	if !e.plain.InTrash() {
		return CodeNotFound // only items in the trash are purged
	}
	return s.writeTo(e.vault, func(l *devicelayer.Session) error {
		return l.Purge(ctx, s.conn, e.vault, e.rev.Triple())
	})
}

// purgeExpired deletes for good what has been in the trash for 30 days (04 TR-3), in the vaults that this device may write, which
// leaves out those that stopped (HD-11), and that the sync which just ended brought up to date, all but failed. What does not
// work, as after a lost race, is due again at the next sync, so nobody hears of it.
func (s *session) purgeExpired(ctx context.Context, failed []logs.ID) {
	if s.reanchor {
		return // first the re-anchoring (reanchorPending)
	}
	due := map[logs.ID][]items.Triple{}
	for _, e := range s.entries {
		if e.plain.TrashExpired(s.app.now()) && s.vaultOf(e).writable && !slices.Contains(failed, e.vault) {
			due[e.vault] = append(due[e.vault], e.rev.Triple())
		}
	}
	for v, list := range due {
		_, _ = s.layer().PurgeExpired(ctx, s.conn, v, list[:min(len(list), devicelayer.PurgeBatch)])
	}
	if len(due) > 0 {
		s.rebuild(s.vaults)
	}
}
