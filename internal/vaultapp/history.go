package vaultapp

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/sync"
)

// revisions returns the accepted revision of a live item and the verified previous ones inside the history window,
// newest first (HI-2, HI-3); withheld reports versions the server did not serve (HI-4).
func (s *session) revisions(ctx context.Context, id string) ([]*items.Revision, bool, error) {
	e, err := s.item(id)
	if err != nil {
		return nil, false, err
	}
	cur, older, err := s.eng.History(ctx, e.vault, e.item, items.HistoryDepth)
	withheld := errors.Is(err, sync.ErrMissing)
	if err != nil {
		if !withheld {
			return nil, false, err
		}
	}
	return append([]*items.Revision{cur}, older...), withheld, nil
}

// history describes the versions of an item.
func (s *session) history(ctx context.Context, id string) (ItemHistory, error) {
	revs, withheld, err := s.revisions(ctx, id)
	if err != nil {
		return ItemHistory{}, err
	}
	h := ItemHistory{Versions: []VersionSummary{}, Withheld: withheld}
	for i, r := range revs {
		v := VersionSummary{Rev: r.Header.Rev, By: s.modification(r).By, Change: "changed", ChangedPaths: []string{},
			Current: i == 0}
		if i+1 < len(revs) {
			v.Change, v.ChangedPaths = change(revs[i+1], r)
		} else if r.Header.Rev == 0 {
			v.Change = "created"
		}
		h.Versions = append(h.Versions, v)
	}
	return h, nil
}

// change names what a revision did against the previous one and the paths it changed.
func change(older, newer *items.Revision) (string, []string) {
	a, aerr := older.Plain()
	b, berr := newer.Plain()
	if errors.Join(aerr, berr) != nil {
		return "changed", []string{}
	}
	paths := []string{}
	for _, c := range items.Diff(a, b) {
		p := diffPath(c.Path)
		if !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if a.InTrash() == b.InTrash() {
		return "changed", paths
	}
	if b.InTrash() {
		return "trashed", paths
	}
	return "restored", paths
}

// diffPath maps a path of items.Diff to the DiffPath of the contract ("field:<label or kind>" is "field", "signin:<kind>" is
// "signin").
func diffPath(p string) string {
	path, _, _ := strings.Cut(p, ":")
	return path
}

// changes returns the diff from version from to version to of an item, computed here from two verified
// plaintexts (HI-6, never by a server), and the two plaintexts.
func (s *session) changes(ctx context.Context, id string, from, to uint64) ([]items.Change, *items.Plain, *items.Plain, error) {
	revs, _, err := s.revisions(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	a, err := plainOf(revs, from)
	if err != nil {
		return nil, nil, nil, err
	}
	b, err := plainOf(revs, to)
	if err != nil {
		return nil, nil, nil, err
	}
	return items.Diff(a, b), a, b, nil
}

// plainOf returns the plaintext of revision rev among revs; a revision outside them is withheld or too old.
func plainOf(revs []*items.Revision, rev uint64) (*items.Plain, error) {
	for _, r := range revs {
		if r.Header.Rev != rev {
			continue
		}
		p, err := r.Plain()
		if err != nil {
			return nil, CodeInvalid
		}
		return p, nil
	}
	return nil, CodeWithheld
}

// diff returns the changes without secret values (HI-7).
func (s *session) diff(ctx context.Context, id string, from, to uint64) ([]DiffEntry, error) {
	cs, a, b, err := s.changes(ctx, id, from, to)
	if err != nil {
		return nil, err
	}
	out := []DiffEntry{}
	for i, c := range cs {
		d := DiffEntry{ID: strconv.Itoa(i), Path: diffPath(c.Path), Kind: c.Kind, Secret: c.Secret}
		if d.Path == "field" {
			d.FieldKind, d.Label = fieldOf(strings.TrimPrefix(c.Path, "field:"), a, b)
		}
		if way, ok := strings.CutPrefix(c.Path, "signin:"); ok {
			d.FieldKind = &way
		}
		if !hidden(c) {
			d.Old, d.New = values(c)
		}
		out = append(out, d)
	}
	return out, nil
}

// hidden reports whether a change's values are never part of a diff list: secret values (revealed on request),
// TOTP, passkey, SSH agent rules and agent record (never shown) and the trash marker (a time, shown as the change kind).
func hidden(c items.Change) bool {
	if c.Secret {
		return true
	}
	return c.Path == "trashed"
}

// values returns the display values of a change: old is null for an added value, new for a removed one.
func values(c items.Change) (*string, *string) {
	switch c.Kind {
	case items.Added:
		return nil, ptr(c.New)
	case items.Removed:
		return ptr(c.Old), nil
	}
	return ptr(c.Old), ptr(c.New)
}

// fieldOf returns the kind and the user label of the field a diff path names ("<label or kind>"), looked up in both
// plaintexts.
func fieldOf(name string, a, b *items.Plain) (*string, *string) {
	for _, p := range []*items.Plain{a, b} {
		for _, f := range p.Fields {
			if f.Label == name {
				return ptr(f.Kind), ptr(name)
			}
		}
	}
	return ptr(name), nil
}

// revealDiff returns the values of one secret change on an explicit user action (HI-7); the values of TOTP,
// passkey, SSH agent rules and agent record are not in the diff.
func (s *session) revealDiff(ctx context.Context, id string, from, to uint64, entry string) (DiffValues, error) {
	cs, _, _, err := s.changes(ctx, id, from, to)
	if err != nil {
		return DiffValues{}, err
	}
	i, err := strconv.Atoi(entry)
	if err != nil {
		return DiffValues{}, CodeNotFound
	}
	if i < 0 {
		return DiffValues{}, CodeNotFound
	}
	if i >= len(cs) {
		return DiffValues{}, CodeNotFound
	}
	c := cs[i]
	switch c.Path {
	case "totp", "passkey", "ssh", "agent":
		return DiffValues{}, CodeInvalid
	}
	o, n := values(c)
	return DiffValues{Old: o, New: n}, nil
}
