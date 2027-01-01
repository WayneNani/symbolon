package vaultapp

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// The favourites (04 IT-17) are one record of the personal vault, so that every device of the account has them and no other
// member of a shared vault sees them. The index keeps what the record names, also items that this session does not read.

const maxFavorites = 1000

// favoritesRecord returns the record that counts, the one with the lowest item id, or nil.
func (s *session) favoritesRecord() *entry {
	for _, e := range s.read(s.personal()) {
		if slices.Contains(e.plain.Tags, devicelayer.TagFavorites) {
			return e
		}
	}
	return nil
}

// favoritesIn returns the items that a record names; what is no id is none.
func favoritesIn(record *entry) map[key]bool {
	out := map[key]bool{}
	if record == nil {
		return out
	}
	for _, f := range record.plain.Fields {
		for _, id := range strings.Fields(f.Value) {
			if k, err := parseItemID(f.Label + ":" + id); err == nil {
				out[k] = true
			}
		}
	}
	return out
}

// favoritesPlain returns the record that names favs: a field per vault with its sorted item ids.
func favoritesPlain(favs map[key]bool) *items.Plain {
	ids := map[string][]string{}
	for k := range favs {
		ids[k.vault.String()] = append(ids[k.vault.String()], k.item.String())
	}
	fields := map[string]string{}
	for v, l := range ids {
		slices.Sort(l)
		fields[v] = strings.Join(l, " ")
	}
	return devicelayer.NewRecord(devicelayer.TagFavorites, "Favorites", fields)
}

// setFavorites marks or unmarks live items. It writes at most one revision, and only the favourites of the index change: a
// star is no reason to check the passwords again. If the vault got more than that revision, the whole index follows.
func (s *session) setFavorites(ctx context.Context, ids []string, on bool) error {
	keys := make([]key, 0, len(ids))
	for _, id := range ids {
		e, err := s.item(id)
		if err != nil {
			return err
		}
		keys = append(keys, e.key)
	}
	if on {
		return s.changeFavorites(ctx, keys, nil)
	}
	return s.changeFavorites(ctx, nil, keys)
}

func (s *session) changeFavorites(ctx context.Context, add, remove []key) error {
	if err := s.writable(); err != nil {
		return err
	}
	pv := s.personal()
	before, _ := s.eng.VaultState(pv).Head()
	var own uint64
	if err := s.layer().WriteRecord(ctx, func() (logs.ID, *items.Plain, error) {
		own = 0
		record := s.favoritesRecord()
		favs, err := s.markFavorites(favoritesIn(record), add, remove)
		if favs == nil {
			return logs.ID{}, nil, err
		}
		own = 1
		if record == nil {
			return logs.NewID(), favoritesPlain(favs), nil
		}
		return record.item, favoritesPlain(favs), nil
	}); err != nil {
		return err
	}
	if after, _ := s.eng.VaultState(pv).Head(); after.Seq != before.Seq+own {
		s.rebuild(s.vaults)
		return nil
	}
	s.favorites = favoritesIn(s.favoritesRecord())
	return nil
}

// markFavorites applies a change to favs, or returns nil if it changes nothing. With a change go the items that were deleted
// for good; ids of vaults that the account does not have any more go only when a limit is reached, since a server can hide a
// vault for a while.
func (s *session) markFavorites(favs map[key]bool, add, remove []key) (map[key]bool, error) {
	next := maps.Clone(favs)
	for _, k := range add {
		next[k] = true
	}
	for _, k := range remove {
		delete(next, k)
	}
	if maps.Equal(next, favs) {
		return nil, nil
	}
	maps.DeleteFunc(next, func(k key, _ bool) bool { return s.purged(k) })
	if fitFavorites(next) {
		return next, nil
	}
	maps.DeleteFunc(next, func(k key, _ bool) bool {
		return !known(s.vaults, k.vault) && !slices.Contains(s.unsynced, k.vault) && !slices.Contains(s.pending, k.vault)
	})
	if fitFavorites(next) {
		return next, nil
	}
	return nil, CodeInvalid
}

// fitFavorites reports whether a record holds favs (04 IT-12, IT-17).
func fitFavorites(favs map[key]bool) bool {
	vaults := map[logs.ID]bool{}
	for k := range favs {
		vaults[k.vault] = true
	}
	return len(favs) <= maxFavorites && len(vaults) <= items.MaxFields
}

// purged reports whether an item of a vault in the index was deleted for good.
func (s *session) purged(k key) bool {
	if !known(s.vaults, k.vault) {
		return false
	}
	t, _ := s.eng.VaultState(k.vault).Lookup(items.ID(k.item))
	e, opened := s.opened[t.Blob]
	return opened && e == nil
}
