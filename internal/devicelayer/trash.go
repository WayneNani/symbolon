package devicelayer

import (
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Deleting for good (04 TR-3…TR-5), for the CLI and the apps.

// Purger is what a purge needs of the server.
type Purger interface {
	Machines
	// PurgeItem drops the revisions of an item below rev and its attachments (TR-5).
	PurgeItem(ctx context.Context, vault, item logs.ID, rev uint64) error
}

// ErrNotDropped: an item is deleted, but the server still holds its older revisions, and nothing asks for them again (OI-62).
var ErrNotDropped = errors.New("the item is deleted, but the server did not drop its older revisions")

// Trash moves items of a vault to the trash through one head (TR-1), at most PurgeBatch. What is in the trash or gone by then
// stays as it is. The caller ended the machines of agent records before (EndAgent).
func (s *Session) Trash(ctx context.Context, vault logs.ID, list []logs.ID, now uint64) error {
	return s.write(ctx, vault, func() error {
		changes := make([]change, 0, len(list))
		for _, id := range list {
			rev, err := s.Eng.Open(vault, id)
			if errors.Is(err, sync.ErrNotFound) || !live(plainOf(rev)) {
				continue
			}
			changes = append(changes, change{item: id, build: trashed(now)})
		}
		if len(changes) == 0 {
			return nil
		}
		return s.put(ctx, vault, changes)
	})
}

// Purge deletes an item for good (TR-4), a live agent record with its machine (EndAgent). One that another device changed since
// the caller saw it, perhaps restored, stays (ErrItemChanged).
func (s *Session) Purge(ctx context.Context, conn Purger, vault logs.ID, it items.Triple) error {
	if err := s.Writable(); err != nil {
		return err
	}
	if err := s.EndAgent(ctx, conn, vault, logs.ID(it.Item)); err != nil {
		return err
	}
	return s.bury(ctx, conn, vault, []items.Triple{it}, func(attempt func() error) error { return s.write(ctx, vault, attempt) })
}

// PurgeBatch is how many items Trash and PurgeExpired take at most.
const PurgeBatch = headItems

// PurgeExpired purges items of a vault that are due (TR-3, items.Plain.TrashExpired), all through one head, and returns how many.
// It makes one attempt: what loses the race for the head is due again the next time.
func (s *Session) PurgeExpired(ctx context.Context, conn Purger, vault logs.ID, due []items.Triple) (int, error) {
	if err := s.Writable(); err != nil {
		return 0, err
	}
	if !s.writes(vault) {
		return 0, ErrWriteLost
	}
	err := s.bury(ctx, conn, vault, due, func(attempt func() error) error { return lasting(sentAs(attempt())) })
	if err != nil && !errors.Is(err, ErrSavedUnread) && !errors.Is(err, ErrNotDropped) {
		return 0, err
	}
	return len(due), err
}

// bury writes the tombstones of list through one head with run, then the server drops the older revisions, also if this device
// could not read the head back, since nothing asks for it later.
func (s *Session) bury(ctx context.Context, conn Purger, vault logs.ID, list []items.Triple, run func(attempt func() error) error) error {
	revs := make([]uint64, len(list))
	changes := make([]change, 0, len(list))
	for i, it := range list {
		changes = append(changes, change{item: logs.ID(it.Item), build: func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
			if cur == nil || cur.Triple() != it {
				return nil, ErrItemChanged
			}
			revs[i] = k.Rev()
			return &items.Plain{Type: items.TypeTombstone}, nil
		}})
	}
	err := run(func() error { return s.put(ctx, vault, changes) })
	if err != nil && !errors.Is(err, ErrSavedUnread) {
		return err
	}
	for i, it := range list {
		if dropped := conn.PurgeItem(ctx, vault, logs.ID(it.Item), revs[i]); dropped != nil {
			return errors.Join(err, fmt.Errorf("%w: %w", ErrNotDropped, dropped))
		}
	}
	return err
}
