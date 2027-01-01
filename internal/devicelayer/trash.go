package devicelayer

import (
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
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

// SeenItem is an item of the trash as the caller read it.
type SeenItem struct {
	items.Triple
	Plain *items.Plain
}

// Purge deletes an item for good (TR-4). One that another device changed meanwhile, perhaps restored, stays (ErrItemChanged).
// vaults are those with the account's agent records (EndPurged).
func (s *Session) Purge(ctx context.Context, conn Purger, vaults []logs.ID, vault logs.ID, it SeenItem) error {
	if err := s.Writable(); err != nil {
		return err
	}
	if err := s.EndPurged(ctx, conn, vaults, it.Plain); err != nil {
		return err
	}
	return s.bury(ctx, conn, vault, []SeenItem{it}, func(attempt func() error) error { return s.write(ctx, vault, attempt) })
}

// PurgeBatch is how many items PurgeExpired takes at most.
const PurgeBatch = importBatch

// PurgeExpired purges items of a vault that are due (TR-3, items.Plain.TrashExpired), all through one head, and returns how many.
// It makes one attempt: what loses the race for the head is due again the next time. An agent record whose machine could not be
// ended stays as well.
func (s *Session) PurgeExpired(ctx context.Context, conn Purger, vaults []logs.ID, vault logs.ID, due []SeenItem) (int, error) {
	if err := s.Writable(); err != nil {
		return 0, err
	}
	if !s.writes(vault) {
		return 0, ErrWriteLost
	}
	var kept error
	list := make([]SeenItem, 0, len(due))
	for _, it := range due {
		if err := s.EndPurged(ctx, conn, vaults, it.Plain); err != nil {
			kept = err
			continue
		}
		list = append(list, it)
	}
	if len(list) == 0 {
		return 0, kept
	}
	err := s.bury(ctx, conn, vault, list, func(attempt func() error) error { return lasting(sentAs(attempt())) })
	if err != nil && !errors.Is(err, ErrSavedUnread) && !errors.Is(err, ErrNotDropped) {
		return 0, err
	}
	return len(list), errors.Join(err, kept)
}

// bury writes the tombstones of list through one head with run, then the server drops the older revisions, also if this device
// could not read the head back, since nothing asks for it later.
func (s *Session) bury(ctx context.Context, conn Purger, vault logs.ID, list []SeenItem, run func(attempt func() error) error) error {
	revs := make([]uint64, len(list))
	changes := make([]change, 0, len(list))
	for i, it := range list {
		changes = append(changes, change{logs.ID(it.Item), func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
			if cur == nil || cur.Triple() != it.Triple {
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
