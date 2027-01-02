package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
)

// Writing into a vault that changes at the same moment (04 SY-3, 05 RV-9). Another client can win the race for the next
// head; a removal lowers the role at the server before its entry is in the log; a new key can be in the log before the
// member can fetch it. All of these pass, so the write waits shortly, syncs and tries again. In every other case, and
// when they do not pass, nothing was saved, and the error says so: the caller keeps what the user entered. Only
// ErrSavedUnread is the opposite.

// ErrWriteLost: the vault takes no changes of this account any more: its log gives the account no right to write, or the
// server refuses it although the log does (a removal that has not reached the log). Nothing was saved.
var ErrWriteLost = errors.New("nothing was saved: this vault takes no changes from you any more")

// ErrKeyPending: the vault has a new key that this device cannot fetch yet. Nothing was saved.
var ErrKeyPending = errors.New("nothing was saved: this vault has a new key that has not reached this device yet")

// ErrNotSaved: other clients won every race for the next change of the vault. Nothing was saved.
var ErrNotSaved = errors.New("nothing was saved: others changed this vault again and again at the same moment")

// ErrSavedUnread: the server took the change (sync.SentError, which it wraps), but this device could not read the vault back
// afterwards. The change is saved: a caller that wrote it again, or kept the input to do so, would store it twice. The next
// sync shows it, or what is wrong with the vault.
var ErrSavedUnread = errors.New("the change is saved, but this device has not read it back yet")

// Unread follows several writes in a row, as of an import: a change that was only not read back does not end them, and a
// later one that was read back settles it, since the head chain is read as a whole.
type Unread struct {
	// Err is the ErrSavedUnread that no later write settled, or nil.
	Err error
}

// Next takes the result of a write and returns the error that ends the row.
func (u *Unread) Next(err error) error {
	u.Err = nil
	if errors.Is(err, ErrSavedUnread) {
		u.Err = err
		return nil
	}
	return err
}

// writePauses are the waits between the attempts of a write: long enough for the entry of a removal to follow the lowered
// role, short enough for somebody who waits for the answer.
var writePauses = []time.Duration{100 * time.Millisecond, 400 * time.Millisecond, time.Second, 2 * time.Second}

// headItems is the number of items written per head (04 SY-5: head records are at most 64 KiB).
const headItems = 100

// Build returns the plaintext of the next revision of an item, sealed under k on top of the accepted revision cur (nil
// for a new item). It is called again after a lost race.
type Build func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error)

// change is one item of a head to write. seen is the revision on which build answers for the mark of 04 IT-18, if any.
type change struct {
	item  logs.ID
	build Build
	seen  items.Triple
}

// WriteItem seals a new revision of item in vault and writes a head, on what this device synced last: the server refuses a
// head that does not follow the last one, or that contradicts an entry of the vault log (04 SY-3, SY-10).
func (s *Session) WriteItem(ctx context.Context, vault, item logs.ID, build Build) error {
	return s.WriteChecked(ctx, vault, item, items.Triple{}, build)
}

// WriteChecked is WriteItem for a build that takes nothing from the revision seen without a check, and says itself what is
// unchecked (04 IT-18): the user saved what the editor showed of seen, or replaces all of it by an older version. On top of any
// other revision it is WriteItem. Everything else belongs to WriteItem, which marks by itself.
func (s *Session) WriteChecked(ctx context.Context, vault, item logs.ID, seen items.Triple, build Build) error {
	return s.write(ctx, vault, func() error { return s.put(ctx, vault, []change{{item, build, seen}}) })
}

// WriteRecord writes the next revision of a record of the personal vault (04 IT-15). next looks the record up in the accepted
// state, anew in every attempt, and returns its item id (a fresh one without a record) and its plaintext, nil if it is right as
// it is: then nothing is written.
func (s *Session) WriteRecord(ctx context.Context, next func() (logs.ID, *items.Plain, error)) error {
	return s.write(ctx, s.Personal(), func() error {
		item, p, err := next()
		if p == nil {
			return err
		}
		return s.put(ctx, s.Personal(), []change{{item: item, build: func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
			return p, nil
		}}})
	})
}

// WriteImport writes the items of an import (11 IE-19), split into heads, with the attachments uploaded over conn. Every
// attempt takes fresh item ids.
func (s *Session) WriteImport(ctx context.Context, conn sync.AttachmentTransport, vault logs.ID, list []importer.Item,
	now uint64) error {
	var unread Unread
	for _, batch := range Heads(list, func(it importer.Item) bool { return len(it.Attachments) > 0 }) {
		if err := unread.Next(s.write(ctx, vault, func() error {
			changes := make([]change, 0, len(batch))
			for _, it := range batch {
				changes = append(changes, change{item: logs.NewID(), build: imported(ctx, conn, vault, it, now)})
			}
			return s.put(ctx, vault, changes)
		})); err != nil {
			return err
		}
	}
	return unread.Err
}

// Heads splits new items into those that one head holds each: an item with attachments has a head of its own, after their
// upload (AT-6), the others follow in batches of headItems.
func Heads[T any](list []T, attached func(T) bool) [][]T {
	var out [][]T
	var plain []T
	for _, it := range list {
		if attached(it) {
			out = append(out, []T{it})
			continue
		}
		plain = append(plain, it)
	}
	return slices.AppendSeq(out, slices.Chunk(plain, headItems))
}

func imported(ctx context.Context, conn sync.AttachmentTransport, vault logs.ID, it importer.Item, now uint64) Build {
	p := *it.Plain
	p.StampPassword(nil, now)
	files := make([]file, 0, len(it.Attachments))
	for _, a := range it.Attachments {
		files = append(files, file{a.Name, a.MediaType, uint64(len(a.Data)),
			func() (io.Reader, error) { return bytes.NewReader(a.Data), nil }})
	}
	return withFiles(ctx, conn, vault, p, files)
}

// file is the content of an attachment to upload.
type file struct {
	name, mediaType string
	length          uint64
	open            func() (io.Reader, error)
}

// withFiles uploads files and returns p, as the plaintext of a new item, with them as its only attachments.
func withFiles(ctx context.Context, conn sync.AttachmentTransport, vault logs.ID, p items.Plain, files []file) Build {
	return func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		q := p
		q.Attachments = nil
		for _, f := range files {
			r, err := f.open()
			if err != nil {
				return nil, err
			}
			ref, err := sync.UploadAttachment(ctx, conn, vault, k, f.name, f.mediaType, f.length, r)
			if err != nil {
				return nil, err
			}
			q.Attachments = append(q.Attachments, *ref)
		}
		return &q, nil
	}
}

// put is one attempt of a write: it seals the changes on the accepted head and writes the next one.
func (s *Session) put(ctx context.Context, vault logs.ID, changes []change) error {
	if err := s.PrepareWrite(ctx, vault); err != nil { // 05 RV-7: no new revision under the old key
		return err
	}
	return s.send(ctx, vault, changes)
}

// send is put in a vault for which PrepareWrite ran.
func (s *Session) send(ctx context.Context, vault logs.ID, changes []change) error {
	list, err := s.build(vault, changes)
	if err != nil {
		return err
	}
	_, err = s.seal(ctx, vault, list)
	return err
}

// built is a change with its plaintext.
type built struct {
	key   *items.RevisionKey
	plain *items.Plain
}

// build returns the plaintexts of the changes on top of the accepted state, with their attachments uploaded.
func (s *Session) build(vault logs.ID, changes []change) ([]built, error) {
	if _, _, _, err := s.position(vault); err != nil {
		return nil, err // before an upload that could not be sealed
	}
	list := make([]built, 0, len(changes))
	for _, c := range changes {
		k := s.Eng.VaultState(vault).NextRevisionKey(items.ID(c.item))
		var cur *items.Revision
		if k.Rev() > 0 {
			var err error
			if cur, err = s.Eng.Open(vault, c.item); err != nil {
				return nil, err
			}
		}
		p, err := c.build(k, cur)
		if err != nil {
			return nil, err
		}
		if cur != nil && cur.Triple() != c.seen {
			p.TakenFrom(cur, items.ID(s.D.Log().Account()))
		}
		list = append(list, built{k, p})
	}
	return list, nil
}

// position returns what new revisions of the vault are sealed with. A server that withholds the TK envelope of a new epoch
// makes it fail (sync.ErrNoKey).
func (s *Session) position(vault logs.ID) (items.LogRef, uint64, crypto.Secret, error) {
	pos, epoch := s.Eng.Position(vault)
	tk, err := s.Eng.Keys().TK(items.ID(vault), epoch)
	return pos, epoch, tk, err
}

// seal seals what build returned at the position the vault has now and writes the next head. Revisions that come with an error
// are those of a head that was sent or refused; without them nothing was sent.
func (s *Session) seal(ctx context.Context, vault logs.ID, list []built) ([]*items.Sealed, error) {
	pos, epoch, tk, err := s.position(vault)
	if err != nil {
		return nil, err
	}
	sealed := make([]*items.Sealed, 0, len(list))
	for _, b := range list {
		x, err := items.Seal(b.key, tk, s.D.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: s.Eng.Author()}, b.plain)
		if err != nil {
			return nil, err
		}
		sealed = append(sealed, x)
	}
	step, err := s.Eng.NextHead(vault, s.D.Identity(), sealed)
	if err != nil {
		return nil, err
	}
	_, err = s.Eng.WriteHead(ctx, vault, step, sealed)
	return sealed, err
}

// write runs attempt, which seals and uploads a change of the vault, until it does not fail for a passing reason (repeat).
// attempt is called only while the log lets the account write. Before each repetition the vault is synced with its keys.
func (s *Session) write(ctx context.Context, vault logs.ID, attempt func() error) error {
	return s.repeat(ctx, func(again bool) error {
		if again {
			if err := s.SyncVault(ctx, vault); err != nil {
				return refusedAs(err)
			}
		}
		if !s.writes(vault) {
			return ErrWriteLost
		}
		return attempt()
	})
}

// repeat runs try until it does not fail for a passing reason, at most once more than there are writePauses. A change that
// the server took is never repeated (ErrSavedUnread). Cancelling ctx ends the wait.
func (s *Session) repeat(ctx context.Context, try func(again bool) error) error {
	err := sentAs(try(false))
	for _, pause := range writePauses {
		if passing(err) == nil {
			return err
		}
		if err := s.Sleep(ctx, pause); err != nil {
			return err
		}
		err = sentAs(try(true))
	}
	return lasting(err)
}

// lasting returns the error of a write that is not repeated: with what it means if its reason would pass.
func lasting(err error) error {
	if kind := passing(err); kind != nil {
		return fmt.Errorf("%w (%w)", kind, err)
	}
	return err
}

// sentAs returns the error of an attempt, with ErrSavedUnread if the server took the change.
func sentAs(err error) error {
	var sent *sync.SentError
	if errors.As(err, &sent) {
		return fmt.Errorf("%w: %w", ErrSavedUnread, err)
	}
	return err
}

// refusedAs returns the error of a sync before a write. A server that serves a member that was removed no log answers
// sync.ErrNotFound: for a vault that this device writes to, that is a refusal.
func refusedAs(err error) error {
	if errors.Is(err, sync.ErrNotFound) {
		return fmt.Errorf("%w: %w", sync.ErrForbidden, err)
	}
	return err
}

// passing returns what a failed write means if its reason does not pass, or nil for an error that waiting does not change:
// a change that the server took, a rotation before the write that lost its own races (sync.RaceError), and a failure at the
// vault that an item comes from (SourceError).
func passing(err error) error {
	if errors.Is(err, ErrSavedUnread) {
		return nil
	}
	var source *SourceError
	if errors.As(err, &source) {
		return nil
	}
	var race *sync.RaceError
	if errors.As(err, &race) {
		return nil
	}
	for _, k := range []struct{ is, kind error }{
		{sync.ErrNoKey, ErrKeyPending},
		{sync.ErrForbidden, ErrWriteLost},
		{sync.ErrConflict, ErrNotSaved},
	} {
		if errors.Is(err, k.is) {
			return k.kind
		}
	}
	return nil
}

// SSHKeyItem returns the ssh-key item of a private key in OpenSSH form, its authorized_keys line and its passphrase, if any.
func SSHKeyItem(title, private, public, pass string) *items.Plain {
	p := &items.Plain{Type: items.TypeSSHKey, Title: norm.NFC.String(title), Fields: []items.Field{
		{Kind: items.KindSSHPrivateKey, Value: private}, {Kind: items.KindSSHPublicKey, Value: public}}}
	if pass != "" {
		p.Fields = append(p.Fields, items.Field{Kind: items.KindPassphrase, Value: pass})
	}
	return p
}

// SubmissionItem returns the item of an accepted submission of a request link (18 §5): a login titled title (else the
// request's purpose) with a field per non-empty value and a note on where it came from.
func SubmissionItem(request logs.ID, form requestlink.Form, received time.Time, values []string, title string) *items.Plain {
	if title == "" {
		title = form.Purpose
	}
	p := &items.Plain{Type: items.TypeLogin, Title: norm.NFC.String(title),
		Notes: fmt.Sprintf("Received through request link %s on %s. The sender is not confirmed.", request.String()[:8],
			received.UTC().Format(time.RFC3339))}
	for i, f := range form.Fields {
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
