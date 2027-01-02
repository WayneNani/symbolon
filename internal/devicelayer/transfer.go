package devicelayer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Moving and copying items to another vault (04 §5.1). The content is in the target, as far as the server proves it, before
// the source goes to its trash; whatever breaks off leaves it in at least one of them, and the same transfer again goes on.

// activeLimit bounds how long the chunks of one step keep the app unlocked (07 KS-5): a server could stretch them for hours.
const activeLimit = 30 * time.Minute

var (
	// ErrReplan: what the user agreed to no longer holds (04 MV-8). Somebody else reads the target, the source stopped, an item
	// got attachments or is none that can be moved, or the copy went away again. Show what the items are now and ask again.
	ErrReplan = errors.New("devicelayer: the vaults changed since the user was asked")
	// ErrSourceStopped: the items of a stopped vault are only copied, and only to a vault that nobody else reads (04 MV-6).
	ErrSourceStopped = errors.New("devicelayer: the vault is stopped: its items go only as copies to a vault of one's own")
)

// SourceError is a failure at the vault that the items come from, as opposed to the target.
type SourceError struct{ Err error }

func (e *SourceError) Error() string { return "the vault the items come from: " + e.Err.Error() }

func (e *SourceError) Unwrap() error { return e.Err }

// Transfer is one step of moving or copying items: one head in the target and, for a move, one in the source.
type Transfer struct {
	From, To logs.ID
	Items    []logs.ID // what Heads puts together
	Move     bool
	Shown    []logs.ID // the audience of To that the user saw (Audience)
	Stopped  bool      // the user saw that From is stopped (04 HD-11)
	// Stops reports whether the failed sync err of From stops it, and then loads what this device accepted before.
	Stops  func(ctx context.Context, err error) bool
	Chunks sync.AttachmentTransport
	Active func() // called for the chunks of attachments, up to activeLimit: the step is no idle time
	Now    uint64
}

// Place says where the content of an item is after a step.
type Place uint8

// The places. Only PlaceTarget is a finished move or copy.
const (
	PlaceSource  Place = iota // in the source: nothing was copied, or somebody changed or removed the copy right away
	PlaceTarget               // in the target; after a move the source is in the trash or gone
	PlaceBoth                 // in both: the move did not get to the source
	PlaceNewer                // in both, and the source was changed after it was copied
	PlaceUnknown              // in the source and probably in the target: the server's answer is missing
	PlaceGone                 // no live item of the source any more, and not copied by this step
)

// Transferred is the result for one item.
type Transferred struct {
	Item  logs.ID
	Copy  logs.ID // the item in the target, for PlaceTarget, PlaceBoth, PlaceNewer and PlaceUnknown
	Place Place
}

// Movable reports whether an item can be moved or copied (04 MV-7); nil is one that this client does not read.
func Movable(p *items.Plain) bool { return portable(p) && p.Type != items.TypeAgent }

// Audience returns the accounts and machines besides the own account that can read what is written to a vault now: its
// principals, and who was removed while the key is still the old one (05 RV-7).
func (s *Session) Audience(vault logs.ID) []logs.ID {
	l := s.Eng.VaultLog(vault)
	var out []logs.ID
	for _, p := range l.Active() {
		if p.ID != s.D.Log().Account() {
			out = append(out, p.ID)
		}
	}
	for _, e := range l.RevokedSinceRotate() {
		if id := logs.RevokedPrincipal(e); !slices.Contains(out, id) { // once, also after a second removal
			out = append(out, id)
		}
	}
	return out
}

// MayTransfer returns why items of from must not go to the vault to, from the copies of this device (04 MV-6):
// ErrExportForbidden, ErrSourceStopped or the error of a policy that this device does not meet.
func (s *Session) MayTransfer(from, to logs.ID, move, stopped bool) error {
	err := MayExport(s.Eng, from)
	if errors.Is(err, ErrExportForbidden) {
		if a, b := s.Eng.VaultLog(from).Owner().Org, s.Eng.VaultLog(to).Owner().Org; b != nil && a.Org == b.Org {
			err = nil
		}
	}
	if err != nil {
		return err
	}
	if stopped && (move || len(s.Audience(to)) > 0) {
		return ErrSourceStopped
	}
	return nil
}

// Transfer runs one step. The results stand for every item in the order of t.Items, also with an error.
func (s *Session) Transfer(ctx context.Context, t Transfer) ([]Transferred, error) {
	r := &transfer{Session: s, Transfer: t, out: make([]Transferred, len(t.Items)), source: make([]items.Triple, len(t.Items)),
		target: make([]items.Triple, len(t.Items))}
	seen := map[logs.ID]bool{}
	for i, id := range t.Items {
		r.out[i].Item = id
		seen[id] = true
	}
	if t.From == t.To || len(t.Items) > headItems || len(seen) < len(t.Items) {
		return r.out, sync.ErrInvalid
	}
	if err := s.Writable(); err != nil {
		return r.out, err
	}
	until := time.Now().Add(activeLimit)
	r.Chunks = counted{t.Chunks, func() {
		if time.Now().Before(until) {
			t.Active()
		}
	}}
	err := s.repeat(ctx, func(bool) error {
		if err := r.fetch(ctx); err != nil {
			return err
		}
		return r.copy(ctx)
	})
	if err != nil {
		return r.out, err
	}
	var done []int
	err = s.repeat(ctx, func(again bool) error {
		if again {
			if err := r.fetch(ctx); err != nil {
				return err
			}
		}
		var err error
		done, err = r.trash(ctx)
		return err
	})
	if len(done) > 0 {
		err = cmp.Or(err, r.confirm(ctx, done))
	}
	return r.out, err
}

// counted calls active after every chunk.
type counted struct {
	sync.AttachmentTransport
	active func()
}

func (c counted) PutChunk(ctx context.Context, vault, item, att logs.ID, index uint64, chunk []byte) error {
	defer c.active()
	return c.AttachmentTransport.PutChunk(ctx, vault, item, att, index, chunk)
}

func (c counted) GetChunk(ctx context.Context, vault, att logs.ID, index uint64) ([]byte, error) {
	defer c.active()
	return c.AttachmentTransport.GetChunk(ctx, vault, att, index)
}

// transfer is a running step. source and target are the revisions of out that were copied and their copies.
type transfer struct {
	*Session
	Transfer
	out            []Transferred
	source, target []items.Triple
}

// fetch syncs both vaults, with one request if nothing is new (04 MV-9). Nothing may still be answered from it later.
func (r *transfer) fetch(ctx context.Context) error {
	end, err := r.Eng.AheadVaults(ctx, r.To, r.From)
	if err != nil {
		return err
	}
	err = refusedAs(r.SyncVault(ctx, r.To))
	var source error
	if err == nil {
		source = r.SyncVault(ctx, r.From)
	}
	end()
	if source == nil {
		return err
	}
	if !r.Stops(ctx, source) {
		return &SourceError{refusedAs(source)}
	}
	if !r.Stopped {
		return &SourceError{fmt.Errorf("%w: %w", ErrReplan, source)}
	}
	return nil
}

// admit settles the target and checks, on the state fetched last, who may write and who reads (04 MV-6, MV-8).
func (r *transfer) admit(ctx context.Context) error {
	if err := r.PrepareWrite(ctx, r.To); err != nil {
		return err
	}
	if !r.writes(r.To) {
		return ErrWriteLost
	}
	if err := r.MayTransfer(r.From, r.To, r.Move, r.Stopped); err != nil {
		return &SourceError{err}
	}
	if r.Move && !r.writes(r.From) {
		return &SourceError{ErrWriteLost}
	}
	for _, id := range r.Audience(r.To) {
		if !slices.Contains(r.Shown, id) {
			return ErrReplan
		}
	}
	return nil
}

// copy is one attempt to bring every item into the target.
func (r *transfer) copy(ctx context.Context) error {
	if err := r.admit(ctx); err != nil {
		return err
	}
	changes, of, err := r.choose(ctx)
	if len(changes) == 0 {
		return err
	}
	list, err := r.build(r.To, changes)
	if err != nil {
		return err
	}
	if len(list[0].plain.Attachments) > 0 { // the only item; its upload took a while
		if err := r.fetch(ctx); err != nil {
			return err
		}
		if err := r.admit(ctx); err != nil {
			return err
		}
		if t, _ := r.Eng.VaultState(r.From).Lookup(items.ID(r.Items[0])); t != r.source[0] {
			return fmt.Errorf("%w: the item was changed while its attachments were copied", sync.ErrConflict)
		}
	}
	sealed, err := r.seal(ctx, r.To, list)
	place := r.copied()
	if err != nil {
		place = PlaceSource
		if unanswered(err) {
			place = PlaceUnknown
		}
	}
	if place != PlaceSource {
		for n, x := range sealed { // none if nothing was sent
			i := of[n]
			r.target[i], r.out[i].Copy, r.out[i].Place = x.Triple(), changes[n].item, place
		}
	}
	return err
}

// copied returns where an item is once its copy is in the target.
func (r *transfer) copied() Place {
	if r.Move {
		return PlaceBoth
	}
	return PlaceTarget
}

// unanswered reports whether a head that failed with err can be at the server all the same: only a refusal and the checks
// before it have an error of the core.
func unanswered(err error) bool {
	var sent *sync.SentError
	if errors.As(err, &sent) || errors.Is(err, sync.ErrNotStored) {
		return true
	}
	var s sync.Error
	var l logs.Error
	var i items.Error
	var a account.Error
	return !errors.As(err, &s) && !errors.As(err, &l) && !errors.As(err, &i) && !errors.As(err, &a)
}

// choose looks at every item anew: it notes those that are gone and those whose copy is there (04 MV-4), and returns the
// copies to write, each with the index of its item; none with an error.
func (r *transfer) choose(ctx context.Context) (changes []change, of []int, err error) {
	there := r.Eng.OpenAll(r.To, r.Eng.VaultState(r.To).Triples())
	for i := range r.out {
		o := &r.out[i]
		*o = Transferred{Item: o.Item}
		rev, err := r.Eng.Open(r.From, o.Item)
		if errors.Is(err, sync.ErrNotFound) {
			o.Place = PlaceGone
			continue
		}
		p := plainOf(rev)
		if !live(p) {
			o.Place = PlaceGone
			continue
		}
		if !Movable(p) {
			return nil, nil, ErrReplan // no plan names it (04 MV-7)
		}
		r.source[i] = rev.Triple()
		if len(p.Attachments) > 0 {
			if len(r.out) > 1 {
				return nil, nil, ErrReplan // it needs a head of its own
			}
		} else if j := slices.IndexFunc(there, func(t items.Opened) bool { return rev.SameContent(t.Rev) }); j >= 0 {
			r.target[i] = there[j].Rev.Triple()
			o.Copy, o.Place = logs.ID(r.target[i].Item), r.copied()
			there = slices.Delete(there, j, j+1) // for one item only
			continue
		}
		changes, of = append(changes, change{item: logs.NewID(), build: r.copyOf(ctx, rev, p)}), append(of, i)
	}
	return changes, of, nil
}

// plainOf returns the content of a revision, nil if this client does not read it.
func plainOf(rev *items.Revision) *items.Plain {
	if rev == nil {
		return nil
	}
	p, _ := rev.Plain()
	return p
}

// live reports whether an item is neither purged nor in the trash; one that this client does not read counts as live.
func live(p *items.Plain) bool { return p == nil || !p.IsTombstone() && !p.InTrash() }

// copyOf returns the new item with the content of rev, whose attachments are encrypted anew (04 MV-1, MV-5).
func (r *transfer) copyOf(ctx context.Context, rev *items.Revision, p *items.Plain) Build {
	files := make([]file, 0, len(p.Attachments))
	for _, a := range p.Attachments {
		files = append(files, file{a.Name, a.MediaType, a.Length, func() (io.Reader, error) {
			src, err := sync.NewAttachmentReader(ctx, r.Chunks, r.From, rev, &a)
			if err != nil {
				return nil, &SourceError{err}
			}
			return sourceReader{src}, nil
		}})
	}
	p.TakenFrom(rev, items.ID(r.D.Log().Account()))
	return withFiles(ctx, r.Chunks, r.To, *p, files)
}

// sourceReader marks the errors of a source.
type sourceReader struct{ io.Reader }

func (r sourceReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil { // no end: nobody reads beyond the length of the attachment
		err = &SourceError{err}
	}
	return n, err
}

// trash is one attempt to move to the trash of the source what is in both vaults. It takes only the revision that was copied
// (04 MV-3), and only while the target holds the copy as it was written or found (MV-2). It returns the indexes of what went.
func (r *transfer) trash(ctx context.Context) (done []int, err error) {
	if !slices.ContainsFunc(r.out, func(o Transferred) bool { return o.Place == PlaceBoth }) {
		return nil, nil
	}
	if err := r.PrepareWrite(ctx, r.From); err != nil {
		return nil, err
	}
	if !r.writes(r.From) {
		return nil, ErrWriteLost
	}
	var changes []change
	for i := range r.out {
		o := &r.out[i]
		if o.Place != PlaceBoth {
			continue
		}
		if t, _ := r.Eng.VaultState(r.To).Lookup(items.ID(o.Copy)); t != r.target[i] {
			*o = Transferred{Item: o.Item}
			continue
		}
		if t, _ := r.Eng.VaultState(r.From).Lookup(items.ID(o.Item)); t != r.source[i] {
			rev, _ := r.Eng.Open(r.From, o.Item)
			o.Place = PlaceTarget
			if live(plainOf(rev)) {
				o.Place = PlaceNewer
			}
			continue
		}
		changes = append(changes, change{item: o.Item, build: trashed(r.Now)})
		done = append(done, i)
	}
	if len(changes) == 0 {
		return nil, nil
	}
	err = r.send(ctx, r.From, changes)
	var sent *sync.SentError
	if err != nil && !errors.As(err, &sent) {
		return nil, err
	}
	for _, i := range done {
		r.out[i].Place = PlaceTarget
	}
	return done, err
}

// confirm syncs the target once more after the items done went to the trash of the source: at the same moment somebody may have
// put the copy in the trash, most of all by moving it back, which would leave the content in two trashes (04 MV-2). What the
// target does not hold for certain comes back in the source. Until then the copy counts as there if the sync failed.
func (r *transfer) confirm(ctx context.Context, done []int) error {
	end, failed := r.Eng.AheadVaults(ctx, r.To) // one request (04 MV-9)
	if failed == nil {
		failed = refusedAs(r.SyncVault(ctx, r.To))
		end()
	}
	place := PlaceUnknown
	if failed == nil {
		place = PlaceSource
		done = slices.DeleteFunc(done, func(i int) bool { return r.holds(r.To, r.out[i].Copy) })
		for _, i := range done {
			r.out[i] = Transferred{Item: r.out[i].Item, Place: PlaceGone}
		}
	}
	if len(done) == 0 {
		return nil
	}
	var back []int // live in the source after the write, whether this device read it back or not
	err := r.write(ctx, r.From, func() error {
		var changes []change
		back = nil
		for _, i := range done {
			switch t, _ := r.Eng.VaultState(r.From).Lookup(items.ID(r.out[i].Item)); {
			case t == r.source[i]:
				return sync.ErrConflict // the head with the trash was not read back
			case t.Rev == r.source[i].Rev+1: // as this step left it
				restored := revised(func(p *items.Plain) { p.Trashed = 0 })
				changes, back = append(changes, change{item: r.out[i].Item, build: restored}), append(back, i)
			case r.holds(r.From, r.out[i].Item): // somebody else was first
				back = append(back, i)
			}
		}
		if len(changes) == 0 {
			return nil
		}
		return r.put(ctx, r.From, changes)
	})
	if err == nil || errors.Is(err, ErrSavedUnread) {
		for _, i := range back {
			r.out[i].Place = place
		}
	}
	return cmp.Or(failed, err, ErrReplan)
}

// holds reports whether an item is live in the accepted state of a vault, with its content at hand.
func (r *transfer) holds(vault, item logs.ID) bool {
	rev, err := r.Eng.Open(vault, item)
	if err != nil {
		return false
	}
	return live(plainOf(rev))
}

// trashed puts an item in the trash (04 TR-1).
func trashed(now uint64) Build {
	return revised(func(p *items.Plain) { p.Trashed = max(now, 1) })
}

// revised returns the item with a change and the same attachments.
func revised(change func(p *items.Plain)) Build {
	return func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := cur.Plain()
		if err != nil {
			return nil, err
		}
		change(p)
		p.Attachments, err = k.CarryAttachments(cur, p.Attachments)
		return p, err
	}
}
